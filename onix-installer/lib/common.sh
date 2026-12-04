#!/usr/bin/env bash
# Helpers comuns, log colorido, log em arquivo e trap de cleanup.

set -euo pipefail

# Cores (desativadas automaticamente fora de TTY)
if [ -t 1 ]; then
    C_RESET='\033[0m'
    C_INFO='\033[1;34m'
    C_OK='\033[1;32m'
    C_WARN='\033[1;33m'
    C_ERR='\033[1;31m'
else
    C_RESET=''
    C_INFO=''
    C_OK=''
    C_WARN=''
    C_ERR=''
fi

INSTALL_LOG="${INSTALL_LOG:-/var/log/onix-install.log}"
MOUNT_ROOT="${MOUNT_ROOT:-/mnt/onix-root}"
ACTIVE_SWAP_DEV=""
CLEANUP_REGISTERED=0

_ts() {
    date -u +"%Y-%m-%dT%H:%M:%SZ"
}

_write_log() {
    local level="$1"
    shift
    local msg="$*"
    local line
    line="$(_ts) [${level}] ${msg}"
    if [ -n "${INSTALL_LOG}" ]; then
        local log_dir
        log_dir="$(dirname "${INSTALL_LOG}")"
        if [ -w "${log_dir}" ] || [ -w "${INSTALL_LOG}" ]; then
            printf '%s\n' "${line}" >> "${INSTALL_LOG}" 2>/dev/null || true
        fi
    fi
}

log_info() {
    printf '%b[INFO]%b %s\n' "${C_INFO}" "${C_RESET}" "$*"
    _write_log "INFO" "$*"
}

log_ok() {
    printf '%b[OK]%b   %s\n' "${C_OK}" "${C_RESET}" "$*"
    _write_log "OK" "$*"
}

log_warn() {
    printf '%b[AVISO]%b %s\n' "${C_WARN}" "${C_RESET}" "$*" >&2
    _write_log "WARN" "$*"
}

log_err() {
    printf '%b[ERRO]%b %s\n' "${C_ERR}" "${C_RESET}" "$*" >&2
    _write_log "ERROR" "$*"
}

die() {
    log_err "$*"
    exit 1
}

require_cmd() {
    local cmd="$1"
    command -v "${cmd}" >/dev/null 2>&1 || die "Comando obrigatorio nao encontrado: ${cmd}"
}

# Resolve nome da particao N (1..4) para discos /dev/sdX, /dev/nvme0n1 ou /dev/loop0
part_dev() {
    local disk="$1"
    local num="$2"
    if [[ "${disk}" =~ [0-9]$ ]]; then
        printf '%sp%s\n' "${disk}" "${num}"
    else
        printf '%s%s\n' "${disk}" "${num}"
    fi
}

# Executa comando de escrita no disco registrando no log (respeita DRY_RUN)
run_disk_cmd() {
    if [ "${DRY_RUN:-0}" -eq 1 ]; then
        log_info "[DRY-RUN] $*"
        return 0
    fi
    _write_log "DISK_WRITE" "$*"
    "$@"
}

# Desmonta chroot, subdiretorios e swap em ordem reversa com seguranca
cleanup_mounts() {
    local rc=$?
    set +e
    if [ -n "${ACTIVE_SWAP_DEV:-}" ]; then
        swapoff "${ACTIVE_SWAP_DEV}" 2>/dev/null || true
        ACTIVE_SWAP_DEV=""
    fi

    if [ -d "${MOUNT_ROOT}" ]; then
        local target
        for target in \
            "${MOUNT_ROOT}/dev/pts" \
            "${MOUNT_ROOT}/dev" \
            "${MOUNT_ROOT}/proc" \
            "${MOUNT_ROOT}/sys" \
            "${MOUNT_ROOT}/run" \
            "${MOUNT_ROOT}/boot/efi" \
            "${MOUNT_ROOT}/var/onix" \
            "${MOUNT_ROOT}"; do
            if mountpoint -q "${target}" 2>/dev/null; then
                umount -l "${target}" 2>/dev/null || umount "${target}" 2>/dev/null || true
            fi
        done
    fi

    if [ "${rc}" -ne 0 ]; then
        _write_log "EXIT" "Instalador encerrado com erro (codigo ${rc})"
    fi
    return "${rc}"
}

register_cleanup_trap() {
    if [ "${CLEANUP_REGISTERED}" -eq 0 ]; then
        trap cleanup_mounts ERR EXIT
        CLEANUP_REGISTERED=1
    fi
}
