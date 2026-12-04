#!/usr/bin/env bash
# Particionamento (sfdisk), formatacao e montagem do disco alvo.

set -euo pipefail

# Variaveis de dispositivos resolvidas apos particionar
PART_EFI=""
PART_SWAP=""
PART_ROOT=""
PART_ONIX=""

partition_resolve_devices() {
    local disk="$1"
    local idx=1
    PART_EFI="$(part_dev "${disk}" "${idx}")"
    idx=$((idx + 1))

    PART_SWAP=""
    if [ "${PLAN_HAS_SWAP}" -eq 1 ]; then
        PART_SWAP="$(part_dev "${disk}" "${idx}")"
        idx=$((idx + 1))
    fi

    PART_ROOT="$(part_dev "${disk}" "${idx}")"
    idx=$((idx + 1))

    PART_ONIX=""
    if [ "${PLAN_HAS_ONIX}" -eq 1 ]; then
        PART_ONIX="$(part_dev "${disk}" "${idx}")"
    fi
}

partition_apply() {
    local disk="$1"
    local preserve_onix="${2:-0}"

    partition_resolve_devices "${disk}"

    if [ "${preserve_onix}" -eq 1 ]; then
        log_info "Modo --preserve-onix: mantendo tabela GPT e particao ONIX (${PART_ONIX:-nenhuma}) intactas."
        if [ ! -b "${PART_EFI}" ] || [ ! -b "${PART_ROOT}" ]; then
            die "--preserve-onix exige particoes EFI (${PART_EFI}) e ROOT (${PART_ROOT}) ja existentes."
        fi
    else
        log_info "Aplicando tabela GPT em ${disk} via sfdisk --wipe=always..."
        local script_content
        script_content="$(sizing_emit_sfdisk)"
        if [ "${DRY_RUN:-0}" -eq 1 ]; then
            log_info "[DRY-RUN] sfdisk --wipe=always ${disk} <<"
            printf '%s\n' "${script_content}"
        else
            if command -v wipefs >/dev/null 2>&1; then
                _write_log "DISK_WRITE" "wipefs -a ${disk}"
                wipefs -a "${disk}" >/dev/null 2>&1 || true
            fi
            _write_log "DISK_WRITE" "sfdisk --wipe=always ${disk}"
            printf '%s\n' "${script_content}" | sfdisk --wipe=always "${disk}"
            partprobe "${disk}" || true
            if command -v udevadm >/dev/null 2>&1; then
                udevadm settle || true
            fi
            sleep 1
        fi
    fi

    # Hook futuro (secao 12): LUKS antes do mkfs quando --encrypt for implementado
    if [ "${ENCRYPT_ROOT:-0}" -eq 1 ]; then
        die "Hook --encrypt (LUKS) reservado para extensao futura (secao 12)."
    fi

    log_info "Formatando EFI (${PART_EFI}) como FAT32..."
    run_disk_cmd mkfs.vfat -F 32 -n EFI "${PART_EFI}"

    if [ -n "${PART_SWAP}" ]; then
        log_info "Formatando SWAP (${PART_SWAP})..."
        run_disk_cmd mkswap -L SWAP "${PART_SWAP}"
        if [ "${DRY_RUN:-0}" -eq 0 ]; then
            swapon "${PART_SWAP}"
            ACTIVE_SWAP_DEV="${PART_SWAP}"
        fi
    fi

    log_info "Formatando ROOT (${PART_ROOT}) como ext4..."
    run_disk_cmd mkfs.ext4 -F -L ROOT "${PART_ROOT}"

    if [ -n "${PART_ONIX}" ]; then
        if [ "${preserve_onix}" -eq 1 ]; then
            log_ok "Preservando particao ONIX (${PART_ONIX}) sem formatar."
        else
            log_info "Formatando ONIX (${PART_ONIX}) como ext4..."
            run_disk_cmd mkfs.ext4 -F -L ONIX "${PART_ONIX}"
        fi
    fi

    log_ok "Particionamento e formatacao concluidos."
}

partition_mount_all() {
    log_info "Montando sistema alvo em ${MOUNT_ROOT}..."
    run_disk_cmd mkdir -p "${MOUNT_ROOT}"
    run_disk_cmd mount "${PART_ROOT}" "${MOUNT_ROOT}"

    run_disk_cmd mkdir -p "${MOUNT_ROOT}/boot/efi"
    run_disk_cmd mount "${PART_EFI}" "${MOUNT_ROOT}/boot/efi"

    run_disk_cmd mkdir -p "${MOUNT_ROOT}${ONIX_DATA_DIR}"
    if [ -n "${PART_ONIX}" ]; then
        run_disk_cmd mount "${PART_ONIX}" "${MOUNT_ROOT}${ONIX_DATA_DIR}"
    fi

    log_ok "Particoes montadas em ${MOUNT_ROOT}."
}
