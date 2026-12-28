#!/usr/bin/env bash
# Suporte a instalacao como segundo sistema operacional (Dual-Boot)
# compativel com Windows (7/8/10/11, UEFI/BIOS) e qualquer distro Linux.
#
# Principios de seguranca do Dual-Boot:
# - NUNCA apaga a tabela de particoes existente do disco
# - NUNCA formata a particao EFI compartilhada (--efi-part)
# - Recusa formatar particoes NTFS (evita apagar C: do Windows por engano)
# - Configura GRUB com os-prober para listar Onix OS + Windows + outros Linux

set -euo pipefail

dualboot_detect_firmware() {
    if [ -d /sys/firmware/efi ]; then
        printf 'uefi\n'
    else
        printf 'bios\n'
    fi
}

dualboot_validate_parts() {
    local root_part="${1:-}"
    local efi_part="${2:-}"
    local bios_mode="${3:-0}"
    local force_ntfs="${4:-0}"

    if [ -z "${root_part}" ]; then
        die "Modo --dual-boot exige --root-part <particao> (ex.: /dev/sda5 ou /dev/nvme0n1p5)."
    fi
    if [ ! -b "${root_part}" ]; then
        die "Trava dual-boot: --root-part '${root_part}' nao e uma particao valida."
    fi

    safety_refuse_root_disk "${root_part}"
    safety_refuse_mounted_or_swap "${root_part}"

    # Protecao contra formatacao acidental de particao Windows (NTFS)
    if command -v blkid >/dev/null 2>&1; then
        local fstype
        fstype="$(blkid -s TYPE -o value "${root_part}" 2>/dev/null || true)"
        if [ "${fstype}" = "ntfs" ] && [ "${force_ntfs}" -eq 0 ]; then
            die "Trava dual-boot: '${root_part}' contem sistema de arquivos NTFS (provavel Windows). Crie uma particao Linux separada ou use --force-format-root."
        fi
    fi

    if [ "${bios_mode}" -eq 0 ]; then
        if [ -z "${efi_part}" ]; then
            die "Modo --dual-boot em UEFI exige --efi-part <particao_efi_existente> (ou use --bios para sistemas Legacy)."
        fi
        if [ ! -b "${efi_part}" ]; then
            die "Trava dual-boot: --efi-part '${efi_part}' nao e um dispositivo de bloco valido."
        fi
        if [ "${efi_part}" = "${root_part}" ]; then
            die "Trava dual-boot: --efi-part e --root-part nao podem ser a mesma particao."
        fi
        if command -v blkid >/dev/null 2>&1; then
            local efi_fs
            efi_fs="$(blkid -s TYPE -o value "${efi_part}" 2>/dev/null || true)"
            if [ -n "${efi_fs}" ] && [ "${efi_fs}" != "vfat" ]; then
                die "Trava dual-boot: --efi-part '${efi_part}' nao e vfat/FAT32 (encontrado: ${efi_fs})."
            fi
        fi
    fi

    log_ok "Travas de seguranca dual-boot aprovadas (root=${root_part}, efi=${efi_part:-BIOS})."
}

dualboot_detect_existing_oses() {
    local efi_part="${1:-}"
    local found=()

    if [ -n "${efi_part}" ] && [ -b "${efi_part}" ] && [ "${EUID:-$(id -u)}" -eq 0 ]; then
        local tmp_efi="/tmp/onix-efi-probe-$$"
        mkdir -p "${tmp_efi}"
        if mount -o ro "${efi_part}" "${tmp_efi}" 2>/dev/null; then
            [ -f "${tmp_efi}/EFI/Microsoft/Boot/bootmgfw.efi" ] && found+=("Windows Boot Manager (UEFI)")
            [ -d "${tmp_efi}/EFI/ubuntu" ] && found+=("Ubuntu")
            [ -d "${tmp_efi}/EFI/debian" ] && found+=("Debian")
            [ -d "${tmp_efi}/EFI/fedora" ] && found+=("Fedora")
            [ -d "${tmp_efi}/EFI/arch" ] && found+=("Arch Linux")
            [ -d "${tmp_efi}/EFI/parrot" ] && found+=("Parrot OS")
            umount "${tmp_efi}" 2>/dev/null || true
        fi
        rmdir "${tmp_efi}" 2>/dev/null || true
    fi

    if [ "${#found[@]}" -eq 0 ]; then
        echo "  (nenhum bootloader previo detectado na sondagem rapida; os-prober fara varredura completa)"
    else
        local os
        for os in "${found[@]}"; do
            echo "  [PRESERVADO] ${os}"
        done
    fi
}

dualboot_print_plan() {
    local root_part="$1"
    local efi_part="${2:-}"
    local swap_part="${3:-}"
    local onix_part="${4:-}"
    local bios_mode="${5:-0}"

    echo "------------------------------------------------------------"
    echo " Plano de Instalacao Dual-Boot (Segundo Sistema Operacional)"
    echo " Firmware: $([ "${bios_mode}" -eq 1 ] && echo 'BIOS/Legacy' || echo 'UEFI')"
    echo "------------------------------------------------------------"
    echo "  ROOT (FORMATADA ext4)     : ${root_part} -> /"
    if [ "${bios_mode}" -eq 0 ]; then
        echo "  EFI  (PRESERVADA, s/mkfs) : ${efi_part} -> /boot/efi"
    fi
    [ -n "${swap_part}" ] && echo "  SWAP (reutilizada)        : ${swap_part} -> swap"
    [ -n "${onix_part}" ] && echo "  ONIX (particao dedicada)  : ${onix_part} -> ${ONIX_DATA_DIR}"
    echo "  Demais particoes (Windows/Linux): INTACTAS"
    echo "------------------------------------------------------------"
    echo " Sistemas detectados para preservacao no menu GRUB:"
    dualboot_detect_existing_oses "${efi_part}"
    echo "------------------------------------------------------------"
}

dualboot_prepare_and_mount() {
    local root_part="$1"
    local efi_part="${2:-}"
    local swap_part="${3:-}"
    local onix_part="${4:-}"
    local preserve_onix="${5:-0}"

    PART_ROOT="${root_part}"
    PART_EFI="${efi_part}"
    PART_SWAP="${swap_part}"
    PART_ONIX="${onix_part}"
    PLAN_TIER="dual-boot"

    if [ "${ENCRYPT_ROOT:-0}" -eq 1 ]; then
        crypto_format_and_open_root "${PART_ROOT}" "${LUKS_PASSPHRASE:-}"
    fi

    log_info "Formatando apenas a particao ROOT (${PART_ROOT}) como ext4..."
    run_disk_cmd mkfs.ext4 -F -L ONIX_ROOT "${PART_ROOT}"

    if [ -n "${PART_ONIX}" ] && [ "${preserve_onix}" -eq 0 ]; then
        log_info "Formatando particao dedicada ONIX (${PART_ONIX}) como ext4..."
        run_disk_cmd mkfs.ext4 -F -L ONIX "${PART_ONIX}"
    elif [ -n "${PART_ONIX}" ]; then
        log_ok "Preservando particao ONIX (${PART_ONIX}) sem formatar."
    fi

    log_info "Montando particao ROOT em ${MOUNT_ROOT}..."
    run_disk_cmd mkdir -p "${MOUNT_ROOT}"
    run_disk_cmd mount "${PART_ROOT}" "${MOUNT_ROOT}"

    if [ -n "${PART_EFI}" ]; then
        log_ok "Montando EFI compartilhada (${PART_EFI}) SEM formatar..."
        run_disk_cmd mkdir -p "${MOUNT_ROOT}/boot/efi"
        run_disk_cmd mount "${PART_EFI}" "${MOUNT_ROOT}/boot/efi"
    fi

    run_disk_cmd mkdir -p "${MOUNT_ROOT}${ONIX_DATA_DIR}"
    if [ -n "${PART_ONIX}" ]; then
        run_disk_cmd mount "${PART_ONIX}" "${MOUNT_ROOT}${ONIX_DATA_DIR}"
    fi
}

# Configura compatibilidade de relogio RTC quando em dual-boot com Windows
dualboot_configure_windows_rtc() {
    log_info "Configurando RTC em hora local (/etc/adjtime) para compatibilidade com Windows..."
    cat > "${MOUNT_ROOT}/etc/adjtime" <<'EOF'
0.0 0 0.0
0
LOCAL
EOF
}

# Gera configuracao GRUB com os-prober habilitado para menu multi-SO
dualboot_configure_grub_defaults() {
    local grub_def="$1"
    [ -f "${grub_def}" ] || touch "${grub_def}"

    if grep -q '^GRUB_TIMEOUT=' "${grub_def}"; then
        sed -i 's/^GRUB_TIMEOUT=.*/GRUB_TIMEOUT=8/' "${grub_def}"
    else
        echo 'GRUB_TIMEOUT=8' >> "${grub_def}"
    fi

    if grep -q '^#*GRUB_DISABLE_OS_PROBER=' "${grub_def}"; then
        sed -i 's/^#*GRUB_DISABLE_OS_PROBER=.*/GRUB_DISABLE_OS_PROBER=false/' "${grub_def}"
    else
        echo 'GRUB_DISABLE_OS_PROBER=false' >> "${grub_def}"
    fi
}
