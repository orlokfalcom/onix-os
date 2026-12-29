/*
 * onix_sandbox.c - Low-level C11 kernel hardening & sandbox module for Onix OS.
 *
 * Provides direct OS/kernel boundary protections via C-ABI FFI:
 *  - Linux: PR_SET_NO_NEW_PRIVS, PR_SET_DUMPABLE=0, RLIMIT_CORE=0,
 *           Seccomp-BPF denylist for high-risk syscalls, Landlock LSM FS confinement,
 *           mlock + MADV_DONTDUMP for secret buffers
 *  - POSIX: RLIMIT_CORE=0, mlock
 *  - Windows: SetProcessDEPPolicy + SetProcessMitigationPolicy (DEP, StrictHandle,
 *             ExtensionPointDisable, ImageLoad) via kernel32 dynamic resolution,
 *             VirtualLock + SecureZeroMemory
 *  - Portable: Volatile secure zeroing & constant-time memory comparison
 */

#define _GNU_SOURCE
#include "onix_sandbox.h"

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__linux__)
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
#elif defined(__unix__) || defined(__APPLE__)
#include <sys/mman.h>
#include <sys/resource.h>
#elif defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#endif

static uint32_t g_applied_flags = 0u;

ONIX_API const char *onix_sandbox_version(void) {
    return "onix_sandbox/1.2.0 (c11-kernel-ffi:seccomp+landlock+win-mitigations)";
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

ONIX_API int onix_mlock_buffer(void *ptr, size_t len) {
    if (!ptr || len == 0) {
        return 0;
    }
#if defined(_WIN32)
    if (VirtualLock(ptr, len)) {
        g_applied_flags |= ONIX_FLAG_MLOCK_SUPPORT;
        return 1;
    }
    return 0;
#elif defined(__linux__) || defined(__unix__) || defined(__APPLE__)
    int ok = (mlock(ptr, len) == 0) ? 1 : 0;
#if defined(__linux__) && defined(MADV_DONTDUMP)
    (void)madvise(ptr, len, MADV_DONTDUMP);
#endif
    if (ok) {
        g_applied_flags |= ONIX_FLAG_MLOCK_SUPPORT;
    }
    return ok;
#else
    return 0;
#endif
}

ONIX_API void onix_munlock_zero(void *ptr, size_t len) {
    if (!ptr || len == 0) {
        return;
    }
    onix_secure_zero(ptr, len);
#if defined(_WIN32)
    (void)VirtualUnlock(ptr, len);
#elif defined(__linux__) || defined(__unix__) || defined(__APPLE__)
    (void)munlock(ptr, len);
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

#if defined(__linux__)
/* Resolve audit architecture for Seccomp-BPF */
#if defined(__x86_64__)
#define ONIX_SECCOMP_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define ONIX_SECCOMP_ARCH AUDIT_ARCH_AARCH64
#else
#define ONIX_SECCOMP_ARCH 0
#endif

/* Portable Landlock ABI structs and syscall numbers (works even without linux/landlock.h) */
#ifndef __NR_landlock_create_ruleset
#if defined(__x86_64__)
#define __NR_landlock_create_ruleset 444
#define __NR_landlock_add_rule       445
#define __NR_landlock_restrict_self  446
#elif defined(__aarch64__)
#define __NR_landlock_create_ruleset 444
#define __NR_landlock_add_rule       445
#define __NR_landlock_restrict_self  446
#endif
#endif

struct onix_landlock_ruleset_attr {
    uint64_t handled_access_fs;
    uint64_t handled_access_net;
    uint64_t scoped;
};

struct onix_landlock_path_beneath_attr {
    uint64_t allowed_access;
    int32_t parent_fd;
} __attribute__((packed));

#define ONIX_LL_RULE_PATH_BENEATH 1u
#define ONIX_LL_ACCESS_FS_EXECUTE    (1ULL << 0)
#define ONIX_LL_ACCESS_FS_WRITE_FILE (1ULL << 1)
#define ONIX_LL_ACCESS_FS_READ_FILE  (1ULL << 2)
#define ONIX_LL_ACCESS_FS_READ_DIR   (1ULL << 3)
#define ONIX_LL_ACCESS_FS_REMOVE_DIR (1ULL << 4)
#define ONIX_LL_ACCESS_FS_REMOVE_FILE (1ULL << 5)
#define ONIX_LL_ACCESS_FS_MAKE_CHAR  (1ULL << 6)
#define ONIX_LL_ACCESS_FS_MAKE_DIR   (1ULL << 7)
#define ONIX_LL_ACCESS_FS_MAKE_REG   (1ULL << 8)
#define ONIX_LL_ACCESS_FS_MAKE_SOCK  (1ULL << 9)
#define ONIX_LL_ACCESS_FS_MAKE_FIFO  (1ULL << 10)
#define ONIX_LL_ACCESS_FS_MAKE_BLOCK (1ULL << 11)
#define ONIX_LL_ACCESS_FS_MAKE_SYM   (1ULL << 12)
#define ONIX_LL_ACCESS_FS_REFER      (1ULL << 13)
#define ONIX_LL_ACCESS_FS_TRUNCATE   (1ULL << 14)
#define ONIX_LL_ACCESS_FS_IOCTL_DEV  (1ULL << 15)
#define ONIX_LL_ACCESS_NET_BIND_TCP    (1ULL << 0)
#define ONIX_LL_ACCESS_NET_CONNECT_TCP (1ULL << 1)
#define ONIX_LL_SCOPE_ABSTRACT_UNIX    (1ULL << 0)
#define ONIX_LL_SCOPE_SIGNAL           (1ULL << 1)
#define ONIX_LL_CREATE_VERSION_FLAG  (1U << 0)

#define ONIX_LL_ACCESS_RO \
    (ONIX_LL_ACCESS_FS_EXECUTE | ONIX_LL_ACCESS_FS_READ_FILE | ONIX_LL_ACCESS_FS_READ_DIR)

#define ONIX_LL_ACCESS_RW \
    (ONIX_LL_ACCESS_RO | ONIX_LL_ACCESS_FS_WRITE_FILE | ONIX_LL_ACCESS_FS_REMOVE_DIR | \
     ONIX_LL_ACCESS_FS_REMOVE_FILE | ONIX_LL_ACCESS_FS_MAKE_DIR | ONIX_LL_ACCESS_FS_MAKE_REG | \
     ONIX_LL_ACCESS_FS_MAKE_SYM)

#define ONIX_LL_ALL_V1 \
    (ONIX_LL_ACCESS_RW | ONIX_LL_ACCESS_FS_MAKE_CHAR | ONIX_LL_ACCESS_FS_MAKE_SOCK | \
     ONIX_LL_ACCESS_FS_MAKE_FIFO | ONIX_LL_ACCESS_FS_MAKE_BLOCK)

#define ONIX_LL_ACCESS_FILE_VALID \
    (ONIX_LL_ACCESS_FS_EXECUTE | ONIX_LL_ACCESS_FS_WRITE_FILE | ONIX_LL_ACCESS_FS_READ_FILE | \
     ONIX_LL_ACCESS_FS_TRUNCATE | ONIX_LL_ACCESS_FS_IOCTL_DEV)

static int onix_ll_add_paths(int ruleset_fd, const char *path_list, uint64_t access_mask) {
    if (!path_list || !*path_list) {
        return 0;
    }
    char *copy = strdup(path_list);
    if (!copy) {
        return -1;
    }
    int added = 0;
    char *saveptr = NULL;
    for (char *tok = strtok_r(copy, ":", &saveptr); tok != NULL; tok = strtok_r(NULL, ":", &saveptr)) {
        if (!*tok) {
            continue;
        }
        int fd = open(tok, O_PATH | O_CLOEXEC);
        if (fd < 0) {
            continue;
        }
        uint64_t eff_mask = access_mask;
        struct stat st;
        if (fstat(fd, &st) == 0 && !S_ISDIR(st.st_mode)) {
            eff_mask &= ONIX_LL_ACCESS_FILE_VALID;
        }
        if (eff_mask == 0ULL) {
            close(fd);
            continue;
        }
        struct onix_landlock_path_beneath_attr attr;
        attr.allowed_access = eff_mask;
        attr.parent_fd = fd;
        if (syscall(__NR_landlock_add_rule, ruleset_fd, ONIX_LL_RULE_PATH_BENEATH, &attr, 0) == 0) {
            added++;
        }
        close(fd);
    }
    free(copy);
    return added;
}
#endif /* __linux__ */

ONIX_API int onix_apply_seccomp_guard(void) {
#if defined(__linux__) && (ONIX_SECCOMP_ARCH != 0) && defined(PR_SET_SECCOMP) && defined(SECCOMP_MODE_FILTER)
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        return -1;
    }
    g_applied_flags |= ONIX_FLAG_NO_NEW_PRIVS;

    struct sock_filter prog[64];
    size_t idx = 0;

    /* Validate architecture (deny compat/32-bit arch bypasses like int 0x80 on x86_64) */
    prog[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, arch));
    prog[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, ONIX_SECCOMP_ARCH, 1, 0);
    prog[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA));

    /* Load syscall number */
    prog[idx++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, nr));

    /* High-risk syscalls never needed by Onix OS userspace agents */
    const int blocked[] = {
#ifdef __NR_ptrace
        __NR_ptrace,
#endif
#ifdef __NR_kexec_load
        __NR_kexec_load,
#endif
#ifdef __NR_kexec_file_load
        __NR_kexec_file_load,
#endif
#ifdef __NR_init_module
        __NR_init_module,
#endif
#ifdef __NR_finit_module
        __NR_finit_module,
#endif
#ifdef __NR_delete_module
        __NR_delete_module,
#endif
#ifdef __NR_bpf
        __NR_bpf,
#endif
#ifdef __NR_mount
        __NR_mount,
#endif
#ifdef __NR_umount2
        __NR_umount2,
#endif
#ifdef __NR_reboot
        __NR_reboot,
#endif
#ifdef __NR_swapon
        __NR_swapon,
#endif
#ifdef __NR_swapoff
        __NR_swapoff,
#endif
#ifdef __NR_userfaultfd
        __NR_userfaultfd,
#endif
#ifdef __NR_perf_event_open
        __NR_perf_event_open,
#endif
#ifdef __NR_io_uring_setup
        __NR_io_uring_setup,
#endif
        -1
    };

    for (size_t i = 0; blocked[i] >= 0 && (idx + 2) < 62; ++i) {
        prog[idx++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (uint32_t)blocked[i], 0, 1);
        prog[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (EPERM & SECCOMP_RET_DATA));
    }

    /* Default allow for normal userspace operations */
    prog[idx++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);

    struct sock_fprog fprog;
    fprog.len = (unsigned short)idx;
    fprog.filter = prog;

    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &fprog) == 0) {
        g_applied_flags |= ONIX_FLAG_SECCOMP_BPF;
        return 1;
    }
    return -2;
#else
    return 0;
#endif
}

ONIX_API int onix_apply_landlock(const char *ro_paths, const char *rw_paths) {
#if defined(__linux__) && defined(__NR_landlock_create_ruleset)
    long abi = syscall(__NR_landlock_create_ruleset, NULL, 0, ONIX_LL_CREATE_VERSION_FLAG);
    uint64_t handled_fs = ONIX_LL_ALL_V1;
    uint64_t rw_mask = ONIX_LL_ACCESS_RW;
    if (abi >= 2) {
        handled_fs |= ONIX_LL_ACCESS_FS_REFER;
        rw_mask |= ONIX_LL_ACCESS_FS_REFER;
    }
    if (abi >= 3) {
        handled_fs |= ONIX_LL_ACCESS_FS_TRUNCATE;
        rw_mask |= ONIX_LL_ACCESS_FS_TRUNCATE;
    }
    if (abi >= 5) {
        handled_fs |= ONIX_LL_ACCESS_FS_IOCTL_DEV;
    }
    struct onix_landlock_ruleset_attr attr;
    memset(&attr, 0, sizeof(attr));
    attr.handled_access_fs = handled_fs;
    size_t attr_sz = sizeof(uint64_t);
    if (abi >= 4) {
        /* ABI v4+ (Linux 6.7+): struct includes handled_access_net */
        attr_sz = sizeof(uint64_t) * 2;
    }
    if (abi >= 6) {
        /* ABI v6+ (Linux 6.12+): isolate abstract UNIX sockets and cross-domain signals */
        attr.scoped = ONIX_LL_SCOPE_ABSTRACT_UNIX | ONIX_LL_SCOPE_SIGNAL;
        attr_sz = sizeof(attr);
    }

    int ruleset_fd = (int)syscall(__NR_landlock_create_ruleset, &attr, attr_sz, 0);
    if (ruleset_fd < 0) {
        if (errno == ENOSYS || errno == EOPNOTSUPP) {
            return 0; /* Kernel without Landlock enabled */
        }
        return -1;
    }

    int ro_added = onix_ll_add_paths(ruleset_fd, ro_paths, ONIX_LL_ACCESS_RO);
    int rw_added = onix_ll_add_paths(ruleset_fd, rw_paths, rw_mask);
    if (ro_added < 0 || rw_added < 0) {
        close(ruleset_fd);
        return -2;
    }

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) {
        close(ruleset_fd);
        return -3;
    }
    g_applied_flags |= ONIX_FLAG_NO_NEW_PRIVS;

    if (syscall(__NR_landlock_restrict_self, ruleset_fd, 0) != 0) {
        close(ruleset_fd);
        return -4;
    }

    close(ruleset_fd);
    g_applied_flags |= ONIX_FLAG_LANDLOCK_LSM;
    return 1;
#else
    (void)ro_paths;
    (void)rw_paths;
    return 0;
#endif
}

#if defined(_WIN32)
/* Dynamic Windows mitigation helpers (compatible with MinGW and MSVC SDKs) */
typedef BOOL (WINAPI *pfn_SetProcessDEPPolicy)(DWORD dwFlags);
typedef BOOL (WINAPI *pfn_SetProcessMitigationPolicy)(int MitigationPolicy, PVOID lpBuffer, SIZE_T dwLength);

typedef struct _ONIX_WIN_DEP_POLICY {
    DWORD Flags;
    BOOL Permanent;
} ONIX_WIN_DEP_POLICY;

typedef struct _ONIX_WIN_STRICT_HANDLE_POLICY {
    DWORD Flags;
} ONIX_WIN_STRICT_HANDLE_POLICY;

typedef struct _ONIX_WIN_EXT_POINT_POLICY {
    DWORD Flags;
} ONIX_WIN_EXT_POINT_POLICY;

typedef struct _ONIX_WIN_IMAGE_LOAD_POLICY {
    DWORD Flags;
} ONIX_WIN_IMAGE_LOAD_POLICY;

static uint32_t onix_apply_windows_mitigations(void) {
    uint32_t flags = 0u;
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    if (!k32) {
        return 0u;
    }

    /* 1. Data Execution Prevention (DEP) */
    pfn_SetProcessMitigationPolicy fnMit =
        (pfn_SetProcessMitigationPolicy)GetProcAddress(k32, "SetProcessMitigationPolicy");
    if (fnMit) {
        /* ProcessDEPPolicy = 0 */
        ONIX_WIN_DEP_POLICY dep;
        dep.Flags = 0x1u | 0x2u; /* Enable | DisableAtlThunkEmulation */
        dep.Permanent = TRUE;
        if (fnMit(0, &dep, sizeof(dep))) {
            flags |= ONIX_FLAG_WIN_DEP;
        } else {
            /* On 64-bit Windows, DEP is permanently enabled by hardware/OS */
            if (sizeof(void *) == 8) {
                flags |= ONIX_FLAG_WIN_DEP;
            }
        }

        int applied_extra = 0;
        /* ProcessStrictHandleCheckPolicy = 3: RaiseExceptionOnInvalidHandleReference (bit 0) */
        ONIX_WIN_STRICT_HANDLE_POLICY sh;
        sh.Flags = 0x1u;
        if (fnMit(3, &sh, sizeof(sh))) {
            applied_extra++;
        }

        /* ProcessExtensionPointDisablePolicy = 6: DisableExtensionPoints (bit 0) */
        ONIX_WIN_EXT_POINT_POLICY ep;
        ep.Flags = 0x1u;
        if (fnMit(6, &ep, sizeof(ep))) {
            applied_extra++;
        }

        /* ProcessImageLoadPolicy = 10: NoRemoteImages (bit 0) | NoLowMandatoryLabelImages (bit 1) */
        ONIX_WIN_IMAGE_LOAD_POLICY il;
        il.Flags = 0x1u | 0x2u;
        if (fnMit(10, &il, sizeof(il))) {
            applied_extra++;
        }

        if (applied_extra > 0) {
            flags |= ONIX_FLAG_WIN_MITIGATIONS;
        }
    } else {
        pfn_SetProcessDEPPolicy fnDep =
            (pfn_SetProcessDEPPolicy)GetProcAddress(k32, "SetProcessDEPPolicy");
        if (fnDep && fnDep(0x1u | 0x2u)) {
            flags |= ONIX_FLAG_WIN_DEP;
        } else if (sizeof(void *) == 8) {
            flags |= ONIX_FLAG_WIN_DEP;
        }
    }

    return flags;
}
#endif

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

#if defined(__linux__)
    /* Apply safe Seccomp-BPF denylist for high-risk kernel syscalls */
    if (onix_apply_seccomp_guard() == 1) {
        flags |= ONIX_FLAG_SECCOMP_BPF;
    }
#endif

#if defined(_WIN32)
    flags |= onix_apply_windows_mitigations();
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
#ifdef PR_GET_SECCOMP
    if (prctl(PR_GET_SECCOMP, 0, 0, 0, 0) == 2) {
        flags |= ONIX_FLAG_SECCOMP_BPF;
    }
#endif
#endif
    return flags;
}

ONIX_API int onix_describe_flags(uint32_t flags, char *out_buf, size_t out_len) {
    if (!out_buf || out_len == 0) {
        return -1;
    }
    out_buf[0] = '\0';
    struct {
        uint32_t bit;
        const char *label;
    } items[] = {
        {ONIX_FLAG_NO_NEW_PRIVS, "NO_NEW_PRIVS"},
        {ONIX_FLAG_NO_COREDUMP, "NO_COREDUMP"},
        {ONIX_FLAG_NON_DUMPABLE, "NON_DUMPABLE"},
        {ONIX_FLAG_WIN_DEP, "WIN_DEP"},
        {ONIX_FLAG_WIN_MITIGATIONS, "WIN_MITIGATIONS"},
        {ONIX_FLAG_SECCOMP_BPF, "SECCOMP_BPF"},
        {ONIX_FLAG_LANDLOCK_LSM, "LANDLOCK_LSM"},
        {ONIX_FLAG_MLOCK_SUPPORT, "MLOCK"},
    };
    size_t pos = 0;
    for (size_t i = 0; i < sizeof(items) / sizeof(items[0]); ++i) {
        if ((flags & items[i].bit) != 0u) {
            int n = snprintf(out_buf + pos, out_len - pos, "%s%s", pos ? "," : "", items[i].label);
            if (n < 0 || (size_t)n >= out_len - pos) {
                break;
            }
            pos += (size_t)n;
        }
    }
    if (pos == 0) {
        snprintf(out_buf, out_len, "NONE");
    }
    return (int)pos;
}

ONIX_API int onix_apply_domain_rlimits(uint32_t max_open_files, uint32_t max_mem_mb) {
#if defined(__linux__) || defined(__unix__) || defined(__APPLE__)
    int ok = 1;
    if (max_open_files > 0u) {
        struct rlimit rl;
        if (getrlimit(RLIMIT_NOFILE, &rl) == 0) {
            rlim_t target = (rlim_t)max_open_files;
            if (rl.rlim_max != RLIM_INFINITY && target > rl.rlim_max) {
                target = rl.rlim_max;
            }
            rl.rlim_cur = target;
            if (setrlimit(RLIMIT_NOFILE, &rl) != 0) {
                ok = 0;
            }
        }
    }
    if (max_mem_mb > 0u) {
        struct rlimit rl_as;
        if (getrlimit(RLIMIT_AS, &rl_as) == 0) {
            rlim_t bytes = (rlim_t)max_mem_mb * (rlim_t)(1024u * 1024u);
            if (rl_as.rlim_max != RLIM_INFINITY && bytes > rl_as.rlim_max) {
                bytes = rl_as.rlim_max;
            }
            rl_as.rlim_cur = bytes;
            if (setrlimit(RLIMIT_AS, &rl_as) != 0) {
                ok = 0;
            }
        }
    }
    return ok;
#else
    (void)max_open_files;
    (void)max_mem_mb;
    return 0;
#endif
}
