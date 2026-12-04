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
    log_ok "Bootloader GRUB EFI instalado com sucesso."
}
