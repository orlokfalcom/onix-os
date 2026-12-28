#!/usr/bin/env bash
# Helpers comuns: log colorido/estruturado, lock exclusivo, retry com backoff,
# diagnostico de erro com linha/comando e trap seguro de cleanup.

set -euo pipefail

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

INSTALLER_VERSION="1.2.0"
INSTALL_LOG="${INSTALL_LOG:-/var/log/onix-install.log}"
MOUNT_ROOT="${MOUNT_ROOT:-/mnt/onix-root}"
LOCK_DIR="${LOCK_DIR:-/run/onix-install.lock}"
ACTIVE_SWAP_DEV=""
LOCK_ACQUIRED=0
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

# Lock atomico via mkdir (portavel em qualquer ambiente live POSIX)
acquire_lock() {
    local lock_path="${1:-${LOCK_DIR}}"
    local parent
    parent="$(dirname "${lock_path}")"
    if [ ! -w "${parent}" ]; then
        lock_path="/tmp/onix-install.lock"
    fi
    LOCK_DIR="${lock_path}"
    if mkdir "${LOCK_DIR}" 2>/dev/null; then
        printf '%s\n' "$$" > "${LOCK_DIR}/pid" 2>/dev/null || true
        LOCK_ACQUIRED=1
        return 0
    fi
    local old_pid=""
    [ -f "${LOCK_DIR}/pid" ] && old_pid="$(cat "${LOCK_DIR}/pid" 2>/dev/null || true)"
    die "Outra instancia do instalador ja esta em execucao (lock: ${LOCK_DIR}, pid: ${old_pid:-?})."
}

release_lock() {
    if [ "${LOCK_ACQUIRED}" -eq 1 ] && [ -d "${LOCK_DIR}" ]; then
        rm -rf "${LOCK_DIR}" 2>/dev/null || true
        LOCK_ACQUIRED=0
    fi
}

# Executa comando com retentativas e backoff exponencial (rede/mirrors)
# Uso: retry_cmd <tentativas> <espera_inicial_s> <comando...>
retry_cmd() {
    local max_attempts="$1"
    local delay="$2"
    shift 2
    local attempt=1
    while true; do
        if "$@"; then
            return 0
        fi
        if [ "${attempt}" -ge "${max_attempts}" ]; then
            log_err "Falha definitiva apos ${max_attempts} tentativa(s): $*"
            return 1
        fi
        log_warn "Tentativa ${attempt}/${max_attempts} falhou para '$*'. Aguardando ${delay}s..."
        sleep "${delay}"
        attempt=$((attempt + 1))
        delay=$((delay * 2))
    done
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

# Executa uma fase medindo duracao em segundos
run_phase() {
    local label="$1"
    shift
    local t0 t1 dt
    t0="$(date +%s)"
    "$@"
    t1="$(date +%s)"
    dt=$((t1 - t0))
    _write_log "TIMING" "${label}: ${dt}s"
}

_on_err() {
    local rc=$?
    local line="${1:-?}"
    local cmd="${2:-?}"
    log_err "Falha inesperada na linha ${line} (codigo ${rc}): ${cmd}"
}

# Desmonta chroot, subdiretorios, swap e libera lock em ordem reversa
cleanup_mounts() {
    local rc=$?
    set +e
    sync 2>/dev/null || true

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
                umount "${target}" 2>/dev/null || umount -l "${target}" 2>/dev/null || true
            fi
        done
    fi

    if [ -n "${ACTIVE_LUKS_MAPPER:-}" ] && [ -e "/dev/mapper/${ACTIVE_LUKS_MAPPER}" ]; then
        cryptsetup close "${ACTIVE_LUKS_MAPPER}" 2>/dev/null || true
        ACTIVE_LUKS_MAPPER=""
    fi

    release_lock

    if [ "${rc}" -ne 0 ]; then
        _write_log "EXIT" "Instalador encerrado com erro (codigo ${rc})"
    fi
    return "${rc}"
}

register_cleanup_trap() {
    if [ "${CLEANUP_REGISTERED}" -eq 0 ]; then
        trap '_on_err "${LINENO}" "${BASH_COMMAND}"' ERR
        trap cleanup_mounts EXIT
        CLEANUP_REGISTERED=1
    fi
}
