#!/usr/bin/env bash
# Instalacao do bootloader GRUB (UEFI dedicado, UEFI Secure Boot, Dual-Boot e BIOS/Legacy)
# com parametros avancados de endurecimento do kernel (KSPP/CIS/LSM).

set -euo pipefail

bootloader_install() {
    local disk="${1:-}"
    local bios_mode="${2:-0}"
    local dual_boot="${3:-0}"
    local secure_boot="${4:-0}"
    local encrypt_root="${5:-0}"
    local harden_kernel="${6:-1}"

    local cmdline
    cmdline="$(bootloader_build_cmdline "${harden_kernel}")"

    local grub_def="${MOUNT_ROOT}/etc/default/grub"
    if [ -f "${grub_def}" ]; then
        if grep -q '^GRUB_DISTRIBUTOR=' "${grub_def}"; then
            sed -i 's/^GRUB_DISTRIBUTOR=.*/GRUB_DISTRIBUTOR="Onix OS"/' "${grub_def}"
        else
            echo 'GRUB_DISTRIBUTOR="Onix OS"' >> "${grub_def}"
        fi
        if [ "${dual_boot}" -eq 1 ]; then
            dualboot_configure_grub_defaults "${grub_def}"
        else
            sed -i 's/^GRUB_TIMEOUT=.*/GRUB_TIMEOUT=2/' "${grub_def}" || true
        fi
        if grep -q '^GRUB_CMDLINE_LINUX=' "${grub_def}"; then
            sed -i "s|^GRUB_CMDLINE_LINUX=.*|GRUB_CMDLINE_LINUX=\"${cmdline}\"|" "${grub_def}" || true
        else
            echo "GRUB_CMDLINE_LINUX=\"${cmdline}\"" >> "${grub_def}"
        fi
        if [ "${encrypt_root}" -eq 1 ]; then
            if grep -q '^#*GRUB_ENABLE_CRYPTODISK=' "${grub_def}"; then
                sed -i 's/^#*GRUB_ENABLE_CRYPTODISK=.*/GRUB_ENABLE_CRYPTODISK=y/' "${grub_def}"
            else
                echo 'GRUB_ENABLE_CRYPTODISK=y' >> "${grub_def}"
            fi
        fi
    fi

    if [ "${bios_mode}" -eq 1 ]; then
        local target_mbr="${disk}"
        if [ -z "${target_mbr}" ] && [ -n "${PART_ROOT_RAW:-${PART_ROOT:-}}" ]; then
            target_mbr="$(_resolve_base_disk "${PART_ROOT_RAW:-${PART_ROOT}}")"
        fi
        [ -n "${target_mbr}" ] || die "Modo --bios exige disco alvo para gravar GRUB no MBR."
        log_info "Instalando GRUB BIOS/Legacy (i386-pc) em ${target_mbr}..."
        chroot "${MOUNT_ROOT}" /bin/bash -c "
            set -euo pipefail
            grub-install --target=i386-pc '${target_mbr}'
            grub-mkconfig -o /boot/grub/grub.cfg
        "
        bootloader_verify 1 "${dual_boot}" 0
        log_ok "GRUB BIOS/Legacy instalado e verificado."
        return 0
    fi

    local sb_flag="--no-uefi-secure-boot"
    if [ "${secure_boot}" -eq 1 ]; then
        sb_flag="--uefi-secure-boot"
        log_info "Cadeia UEFI Secure Boot habilitada (shim-signed -> grub-efi-amd64-signed)."
    fi

    if [ "${dual_boot}" -eq 1 ]; then
        log_info "Instalando GRUB EFI em modo dual-boot (--bootloader-id=ONIX, ${sb_flag})..."
        chroot "${MOUNT_ROOT}" /bin/bash -c "
            set -euo pipefail
            grub-install --target=x86_64-efi --efi-directory=/boot/efi --bootloader-id=ONIX ${sb_flag}
            grub-mkconfig -o /boot/grub/grub.cfg
        "
    else
        log_info "Instalando GRUB EFI (--removable, ${sb_flag}) em ${MOUNT_ROOT}/boot/efi..."
        chroot "${MOUNT_ROOT}" /bin/bash -c "
            set -euo pipefail
            grub-install --target=x86_64-efi --efi-directory=/boot/efi --bootloader-id=ONIX --removable --no-nvram ${sb_flag}
            grub-mkconfig -o /boot/grub/grub.cfg
        "
    fi

    bootloader_verify 0 "${dual_boot}" "${secure_boot}"
    log_ok "Bootloader GRUB EFI instalado e verificado com sucesso."
}

# Verificacao pos-instalacao antes de desmontar o disco
bootloader_verify() {
    local bios_mode="${1:-0}"
    local dual_boot="${2:-0}"
    local secure_boot="${3:-0}"
    log_info "Verificando artefatos criticos de boot e sistema em ${MOUNT_ROOT}..."
    [ -s "${MOUNT_ROOT}/etc/fstab" ] || die "Pos-verificacao falhou: /etc/fstab ausente ou vazio."
    [ -s "${MOUNT_ROOT}/boot/grub/grub.cfg" ] || die "Pos-verificacao falhou: /boot/grub/grub.cfg ausente."
    [ -f "${MOUNT_ROOT}${ONIX_TARGET_DIR}/main.py" ] || die "Pos-verificacao falhou: ${ONIX_TARGET_DIR}/main.py ausente."
    [ -L "${MOUNT_ROOT}/etc/systemd/system/multi-user.target.wants/onix-os.service" ] \
        || die "Pos-verificacao falhou: onix-os.service nao habilitado."
    if [ "${ENCRYPT_ROOT:-0}" -eq 1 ]; then
        [ -s "${MOUNT_ROOT}/etc/crypttab" ] || die "Pos-verificacao falhou: /etc/crypttab ausente em modo --encrypt."
    fi
    if [ "${bios_mode}" -eq 0 ]; then
        if [ "${dual_boot}" -eq 1 ]; then
            if [ "${secure_boot}" -eq 1 ]; then
                [ -s "${MOUNT_ROOT}/boot/efi/EFI/ONIX/shimx64.efi" ] \
                    || die "Pos-verificacao Secure Boot falhou: EFI/ONIX/shimx64.efi ausente."
            else
                [ -s "${MOUNT_ROOT}/boot/efi/EFI/ONIX/grubx64.efi" ] \
                    || die "Pos-verificacao falhou: EFI/ONIX/grubx64.efi ausente em /boot/efi."
            fi
        else
            [ -s "${MOUNT_ROOT}/boot/efi/EFI/BOOT/BOOTX64.EFI" ] \
                || die "Pos-verificacao falhou: BOOTX64.EFI ausente em /boot/efi."
        fi
    fi
    log_ok "Pos-verificacao de boot e integridade aprovada."
}
