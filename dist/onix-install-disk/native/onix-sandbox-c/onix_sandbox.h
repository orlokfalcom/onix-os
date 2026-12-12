#ifndef ONIX_SANDBOX_H
#define ONIX_SANDBOX_H

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#define ONIX_API __declspec(dllexport)
#else
#define ONIX_API __attribute__((visibility("default")))
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Returns library version string. */
ONIX_API const char *onix_sandbox_version(void);

/*
 * Hardens the current process at the OS/kernel boundary:
 *  - Linux: prctl(PR_SET_NO_NEW_PRIVS, 1), prctl(PR_SET_DUMPABLE, 0), RLIMIT_CORE=0
 *  - POSIX: RLIMIT_CORE=0
 *  - Windows: SetProcessDEPPolicy (when supported) + structured status bitmask
 * Returns bitmask of applied protections (>= 0), or negative on fatal error.
 */
ONIX_API int onix_harden_process(void);

/* Securely zeroes sensitive memory without compiler dead-store elimination. */
ONIX_API void onix_secure_zero(void *ptr, size_t len);

/* Constant-time byte comparison (returns 1 if equal, 0 otherwise). */
ONIX_API int onix_ct_memcmp(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len);

/* Reports kernel/process hardening flags currently active (bitmask). */
ONIX_API uint32_t onix_process_security_flags(void);

#ifdef __cplusplus
}
#endif

#endif /* ONIX_SANDBOX_H */
