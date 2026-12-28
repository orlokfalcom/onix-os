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

/* Bitmask flags reported by onix_harden_process / onix_process_security_flags */
#define ONIX_FLAG_NO_NEW_PRIVS     (1u << 0)
#define ONIX_FLAG_NO_COREDUMP      (1u << 1)
#define ONIX_FLAG_NON_DUMPABLE     (1u << 2)
#define ONIX_FLAG_WIN_DEP          (1u << 3)
#define ONIX_FLAG_WIN_MITIGATIONS  (1u << 4)
#define ONIX_FLAG_SECCOMP_BPF      (1u << 5)
#define ONIX_FLAG_LANDLOCK_LSM     (1u << 6)
#define ONIX_FLAG_MLOCK_SUPPORT    (1u << 7)

/* Returns library version string. */
ONIX_API const char *onix_sandbox_version(void);

/*
 * Hardens the current process at the OS/kernel boundary:
 *  - Linux: PR_SET_NO_NEW_PRIVS, PR_SET_DUMPABLE=0, RLIMIT_CORE=0, Seccomp-BPF guard
 *  - POSIX: RLIMIT_CORE=0
 *  - Windows: SetProcessDEPPolicy + SetProcessMitigationPolicy (StrictHandle,
 *             ExtensionPointDisable, ImageLoad) via dynamic kernel32 lookup
 * Returns bitmask of applied protections (>= 0).
 */
ONIX_API int onix_harden_process(void);

/*
 * Installs a safe Seccomp-BPF denylist on Linux (x86_64/aarch64) blocking
 * high-risk kernel syscalls (ptrace, kexec_load, init_module, bpf, mount, reboot...).
 * Returns 1 if active, 0 if unsupported on current platform/kernel, <0 on error.
 */
ONIX_API int onix_apply_seccomp_guard(void);

/*
 * Confines filesystem access using Linux Landlock LSM (Linux 5.13+, unprivileged).
 * `ro_paths` and `rw_paths` are colon-separated (':') path lists (may be NULL/empty).
 * Returns 1 if applied, 0 if Landlock unavailable/non-Linux, <0 on error.
 */
ONIX_API int onix_apply_landlock(const char *ro_paths, const char *rw_paths);

/* Pins sensitive memory pages into RAM (mlock/VirtualLock + MADV_DONTDUMP). Returns 1 on success. */
ONIX_API int onix_mlock_buffer(void *ptr, size_t len);

/* Securely zeroes sensitive memory and unlocks pinned pages. */
ONIX_API void onix_munlock_zero(void *ptr, size_t len);

/* Securely zeroes sensitive memory without compiler dead-store elimination. */
ONIX_API void onix_secure_zero(void *ptr, size_t len);

/* Constant-time byte comparison (returns 1 if equal, 0 otherwise). */
ONIX_API int onix_ct_memcmp(const uint8_t *a, size_t a_len, const uint8_t *b, size_t b_len);

/* Reports kernel/process hardening flags currently active (bitmask). */
ONIX_API uint32_t onix_process_security_flags(void);

/* Applies domain-scoped POSIX resource limits (max_open_files, max_mem_mb). Returns 1 on success. */
ONIX_API int onix_apply_domain_rlimits(uint32_t max_open_files, uint32_t max_mem_mb);

/* Formats a human-readable comma-separated summary of active flags into out_buf. */
ONIX_API int onix_describe_flags(uint32_t flags, char *out_buf, size_t out_len);

#ifdef __cplusplus
}
#endif

#endif /* ONIX_SANDBOX_H */
