#!/usr/bin/env bash
# Instalacao do bootloader GRUB (UEFI --removable + grub-mkconfig).

set -euo pipefail

bootloader_install() {
    local disk="$1"
    local bios_mode="${2:-0}"

    # Hook futuro (secao 12): BIOS/Legacy fallback
    if [ "${bios_mode}" -eq 1 ]; then
        log_warn "Modo BIOS/Legacy (extensao futura): grub-install --target=i386-pc ${disk}"
        chroot "${MOUNT_ROOT}" /bin/bash -c "
            set -euo pipefail
            grub-install --target=i386-pc '${disk}'
            grub-mkconfig -o /boot/grub/grub.cfg
        "
        log_ok "GRUB BIOS instalado."
        return 0
    fi

    # Configuracao enxuta do GRUB (timeout curto + suporte serial para QEMU/testes)
    if [ -f "${MOUNT_ROOT}/etc/default/grub" ]; then
        sed -i 's/^GRUB_TIMEOUT=.*/GRUB_TIMEOUT=2/' "${MOUNT_ROOT}/etc/default/grub" || true
        if ! grep -q '^GRUB_CMDLINE_LINUX=' "${MOUNT_ROOT}/etc/default/grub"; then
            echo 'GRUB_CMDLINE_LINUX="console=tty0 console=ttyS0,115200n8"' >> "${MOUNT_ROOT}/etc/default/grub"
        else
            sed -i 's/^GRUB_CMDLINE_LINUX=.*/GRUB_CMDLINE_LINUX="console=tty0 console=ttyS0,115200n8"/' "${MOUNT_ROOT}/etc/default/grub" || true
        fi
    fi

    log_info "Instalando GRUB EFI (--removable) em ${MOUNT_ROOT}/boot/efi..."
    chroot "${MOUNT_ROOT}" /bin/bash -c "
        set -euo pipefail
        grub-install --target=x86_64-efi --efi-directory=/boot/efi --bootloader-id=ONIX --removable --no-nvram
        grub-mkconfig -o /boot/grub/grub.cfg
    "
    bootloader_verify "${bios_mode}"
    log_ok "Bootloader GRUB EFI instalado e verificado com sucesso."
}

# Verificacao pos-instalacao antes de desmontar o disco
bootloader_verify() {
    local bios_mode="${1:-0}"
    log_info "Verificando artefatos criticos de boot e sistema em ${MOUNT_ROOT}..."
    [ -s "${MOUNT_ROOT}/etc/fstab" ] || die "Pos-verificacao falhou: /etc/fstab ausente ou vazio."
    [ -s "${MOUNT_ROOT}/boot/grub/grub.cfg" ] || die "Pos-verificacao falhou: /boot/grub/grub.cfg ausente."
    [ -f "${MOUNT_ROOT}${ONIX_TARGET_DIR}/main.py" ] || die "Pos-verificacao falhou: ${ONIX_TARGET_DIR}/main.py ausente."
    [ -L "${MOUNT_ROOT}/etc/systemd/system/multi-user.target.wants/onix-os.service" ] \
        || die "Pos-verificacao falhou: onix-os.service nao habilitado."
    if [ "${bios_mode}" -eq 0 ]; then
        [ -s "${MOUNT_ROOT}/boot/efi/EFI/BOOT/BOOTX64.EFI" ] \
            || die "Pos-verificacao falhou: BOOTX64.EFI ausente em /boot/efi."
    fi
    log_ok "Pos-verificacao de boot e integridade aprovada."
}
