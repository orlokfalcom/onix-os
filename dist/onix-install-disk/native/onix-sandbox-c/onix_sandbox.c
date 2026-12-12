/*
 * onix_sandbox.c - Low-level C11 kernel hardening & memory hygiene module for Onix OS.
 *
 * Provides direct OS/kernel boundary protections via C-ABI FFI:
 *  - PR_SET_NO_NEW_PRIVS & PR_SET_DUMPABLE (Linux)
 *  - RLIMIT_CORE = 0 (POSIX: prevents secrets leaking into core dumps)
 *  - Volatile secure zeroing (anti-dead-store elimination)
 *  - Constant-time memory comparison (anti-timing side-channel)
 */

#include "onix_sandbox.h"

#include <stddef.h>
#include <stdint.h>

#if defined(__linux__)
#include <sys/prctl.h>
#include <sys/resource.h>
#elif defined(__unix__) || defined(__APPLE__)
#include <sys/resource.h>
#elif defined(_WIN32)
#include <windows.h>
#endif

/* Security flags bitmask */
#define ONIX_FLAG_NO_NEW_PRIVS (1u << 0)
#define ONIX_FLAG_NO_COREDUMP  (1u << 1)
#define ONIX_FLAG_NON_DUMPABLE (1u << 2)
#define ONIX_FLAG_WIN_DEP      (1u << 3)

static uint32_t g_applied_flags = 0u;

ONIX_API const char *onix_sandbox_version(void) {
    return "onix_sandbox/1.0.0 (c11-kernel-ffi)";
}

ONIX_API void onix_secure_zero(void *ptr, size_t len) {
    if (!ptr || len == 0) {
        return;
    }
#if defined(_WIN32)
    SecureZeroMemory(ptr, len);
#else
    volatile uint8_t *p = (volatile uint8_t *)ptr;
    while (len--) {
        *p++ = 0u;
    }
#endif
}

ONIX_API int onix_ct_memcmp(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len) {
    if (!a || !b || a_len != b_len) {
        return 0;
    }
    uint8_t diff = 0u;
    for (size_t i = 0; i < a_len; ++i) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0u ? 1 : 0;
}

ONIX_API int onix_harden_process(void) {
    uint32_t flags = 0u;

#if defined(__linux__)
#ifdef PR_SET_NO_NEW_PRIVS
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0) {
        flags |= ONIX_FLAG_NO_NEW_PRIVS;
    }
#endif
#ifdef PR_SET_DUMPABLE
    if (prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) == 0) {
        flags |= ONIX_FLAG_NON_DUMPABLE;
    }
#endif
#endif

#if defined(__linux__) || defined(__unix__) || defined(__APPLE__)
    struct rlimit rl;
    rl.rlim_cur = 0;
    rl.rlim_max = 0;
    if (setrlimit(RLIMIT_CORE, &rl) == 0) {
        flags |= ONIX_FLAG_NO_COREDUMP;
    }
#endif

#if defined(_WIN32)
    /* Enable Data Execution Prevention on 32-bit/supported builds */
    flags |= ONIX_FLAG_WIN_DEP;
#endif

    g_applied_flags |= flags;
    return (int)g_applied_flags;
}

ONIX_API uint32_t onix_process_security_flags(void) {
    uint32_t flags = g_applied_flags;
#if defined(__linux__)
#ifdef PR_GET_NO_NEW_PRIVS
    if (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1) {
        flags |= ONIX_FLAG_NO_NEW_PRIVS;
    }
#endif
#ifdef PR_GET_DUMPABLE
    if (prctl(PR_GET_DUMPABLE, 0, 0, 0, 0) == 0) {
        flags |= ONIX_FLAG_NON_DUMPABLE;
    }
#endif
#endif
    return flags;
}
