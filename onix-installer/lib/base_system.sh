#!/usr/bin/env bash
# Instalacao do sistema base Debian minimo (debootstrap + pacotes + fstab + rede).

set -euo pipefail

base_mount_pseudo_fs() {
    local root="${MOUNT_ROOT}"
    for fs in dev dev/pts proc sys run; do
        mkdir -p "${root}/${fs}"
    done
    mount --bind /dev "${root}/dev"
    mount --bind /dev/pts "${root}/dev/pts"
    mount -t proc proc "${root}/proc"
    mount -t sysfs sysfs "${root}/sys"
    mount --bind /run "${root}/run"
}

base_generate_fstab() {
    local fstab="${MOUNT_ROOT}/etc/fstab"
    local uuid_root uuid_efi uuid_swap uuid_onix

    uuid_root="$(blkid -s UUID -o value "${PART_ROOT}")"

    {
        echo "# /etc/fstab gerado automaticamente pelo instalador do Onix OS"
        if [ "${ENCRYPT_ROOT:-0}" -eq 1 ]; then
            echo "/dev/mapper/${LUKS_MAPPER_NAME}  /          ext4  errors=remount-ro            0  1"
        else
            echo "UUID=${uuid_root}  /          ext4  errors=remount-ro            0  1"
        fi
        if [ -n "${PART_EFI}" ]; then
            uuid_efi="$(blkid -s UUID -o value "${PART_EFI}")"
            echo "UUID=${uuid_efi}   /boot/efi  vfat  umask=0077,nodev,nosuid,noexec  0  2"
        fi
        if [ -n "${PART_SWAP}" ]; then
            uuid_swap="$(blkid -s UUID -o value "${PART_SWAP}")"
            echo "UUID=${uuid_swap}  none       swap  sw                           0  0"
        fi
        if [ -n "${PART_ONIX}" ]; then
            uuid_onix="$(blkid -s UUID -o value "${PART_ONIX}")"
            echo "UUID=${uuid_onix}  ${ONIX_DATA_DIR}  ext4  defaults,noatime,nodev,nosuid  0  2"
        fi
        echo "tmpfs  /tmp      tmpfs  defaults,noatime,nosuid,nodev,noexec,mode=1777  0  0"
        echo "tmpfs  /dev/shm  tmpfs  defaults,noatime,nosuid,nodev,noexec            0  0"
    } > "${fstab}"

    log_ok "Arquivo /etc/fstab gerado com UUIDs reais."
}

base_configure_system() {
    local hostname_val="$1"
    local tz_val="$2"
    local include_firmware="${3:-0}"
    local dual_boot="${4:-0}"
    local bios_mode="${5:-0}"
    local blue_team="${6:-0}"
    local encrypt_root="${7:-0}"
    local secure_boot="${8:-0}"

    log_info "Configurando hostname (${hostname_val}), timezone (${tz_val}) e rede DHCP..."
    printf '%s\n' "${hostname_val}" > "${MOUNT_ROOT}/etc/hostname"
    cat > "${MOUNT_ROOT}/etc/hosts" <<EOF
127.0.0.1   localhost
127.0.1.1   ${hostname_val}
::1         localhost ip6-localhost ip6-loopback
EOF

    # Fontes APT deterministicas
    local components="main"
    if [ "${include_firmware}" -eq 1 ]; then
        components="main contrib non-free non-free-firmware"
    fi
    cat > "${MOUNT_ROOT}/etc/apt/sources.list" <<EOF
deb ${DEBIAN_MIRROR} ${DEBIAN_SUITE} ${components}
deb ${DEBIAN_MIRROR} ${DEBIAN_SUITE}-updates ${components}
deb http://security.debian.org/debian-security ${DEBIAN_SUITE}-security ${components}
EOF

    # Rede via systemd-networkd (DHCP ou IP estatico) + DNS-over-TLS
    network_write_config "${MOUNT_ROOT}" "${STATIC_IP:-}" "${STATIC_GATEWAY:-}" "${STATIC_DNS:-}" 1

    # Proxy HTTP/HTTPS opcional para APT no chroot
    if [ -n "${HTTP_PROXY_URL:-}" ]; then
        mkdir -p "${MOUNT_ROOT}/etc/apt/apt.conf.d"
        cat > "${MOUNT_ROOT}/etc/apt/apt.conf.d/99-onix-proxy" <<EOF
Acquire::http::Proxy "${HTTP_PROXY_URL}";
Acquire::https::Proxy "${HTTP_PROXY_URL}";
EOF
    fi

    # Copia resolv.conf temporario para apt no chroot
    if [ -r /etc/resolv.conf ]; then
        cp -L /etc/resolv.conf "${MOUNT_ROOT}/etc/resolv.conf" || true
    fi

    local pkgs=("${BASE_PACKAGES[@]}")
    if [ "${include_firmware}" -eq 1 ]; then
        pkgs+=("${FIRMWARE_PACKAGES[@]}")
    fi
    if [ "${dual_boot}" -eq 1 ]; then
        pkgs+=("${DUALBOOT_PACKAGES[@]}")
    fi
    if [ "${blue_team}" -eq 1 ]; then
        pkgs+=("${BLUETEAM_PACKAGES[@]}")
    fi
    if [ "${encrypt_root}" -eq 1 ]; then
        pkgs+=("${ENCRYPT_PACKAGES[@]}")
    fi
    if [ "${secure_boot}" -eq 1 ]; then
        pkgs+=("${SECUREBOOT_PACKAGES[@]}")
    fi
    if [ "${ENABLE_ZRAM:-0}" -eq 1 ]; then
        pkgs+=("${ZRAM_PACKAGES[@]}")
    fi
    if [ -n "${SSH_PUBKEY_FILE:-}" ]; then
        pkgs+=("${SSH_PACKAGES[@]}")
    fi
    pkgs+=("${RESOLVED_PACKAGES[@]}")
    if [ "${bios_mode}" -eq 1 ]; then
        # Substitui grub-efi-amd64 por grub-pc em sistemas BIOS/Legacy
        local filtered=() p
        for p in "${pkgs[@]}"; do
            [ "${p}" = "grub-efi-amd64" ] || filtered+=("${p}")
        done
        pkgs=("${filtered[@]}" "${BIOS_GRUB_PACKAGES[@]}")
    fi

    log_info "Instalando pacotes base no chroot (${#pkgs[@]} pacotes)..."
    retry_cmd 3 4 chroot "${MOUNT_ROOT}" /usr/bin/env DEBIAN_FRONTEND=noninteractive /bin/bash -c "
        set -euo pipefail
        apt-get update
        apt-get install -y --no-install-recommends ${pkgs[*]}
        ln -sf /usr/share/zoneinfo/${tz_val} /etc/localtime
        printf '%s\n' '${tz_val}' > /etc/timezone
        sed -i 's/^# *${LOCALE_DEFAULT}/${LOCALE_DEFAULT}/' /etc/locale.gen || true
        grep -q '^${LOCALE_DEFAULT} ' /etc/locale.gen || echo '${LOCALE_DEFAULT} UTF-8' >> /etc/locale.gen
        locale-gen || true
        update-locale LANG=${LOCALE_DEFAULT} || true
        systemctl enable systemd-networkd.service || true
        apt-get clean
        rm -rf /var/lib/apt/lists/*
    "

    if [ "${blue_team}" -eq 1 ]; then
        log_info "Ativando defesa Blue Team (UFW bloqueio padrao de entrada + Fail2Ban)..."
        chroot "${MOUNT_ROOT}" /bin/bash -c "
            set -euo pipefail
            ufw default deny incoming || true
            ufw default allow outgoing || true
            systemctl enable ufw.service || true
            systemctl enable fail2ban.service || true
        "
        log_ok "Pacotes Blue Team (ufw, fail2ban, lynis) instalados e configurados."
    fi

    if [ "${encrypt_root}" -eq 1 ]; then
        crypto_write_crypttab "${MOUNT_ROOT}" "${PART_ROOT_RAW}" "${LUKS_MAPPER_NAME}"
        crypto_configure_initramfs "${MOUNT_ROOT}"
    fi

    if [ "${encrypt_root}" -eq 1 ] || [ "${secure_boot}" -eq 1 ]; then
        secureboot_install_tpm_helper "${MOUNT_ROOT}"
    fi

    if [ "${ENABLE_ZRAM:-0}" -eq 1 ]; then
        zram_configure "${MOUNT_ROOT}"
    fi

    # Trunca /etc/machine-id para regeneracao limpa no primeiro boot (secao 7.4)
    : > "${MOUNT_ROOT}/etc/machine-id"
    log_ok "Sistema base Debian configurado."
}

base_install() {
    local hostname_val="$1"
    local tz_val="$2"
    local include_firmware="${3:-0}"
    local dual_boot="${4:-0}"
    local bios_mode="${5:-0}"
    local blue_team="${6:-0}"
    local encrypt_root="${7:-0}"
    local secure_boot="${8:-0}"

    log_info "Executando debootstrap (${DEBIAN_SUITE} / ${DEBIAN_ARCH}) em ${MOUNT_ROOT}..."
    retry_cmd 3 5 run_disk_cmd debootstrap --arch="${DEBIAN_ARCH}" --variant=minbase \
        "${DEBIAN_SUITE}" "${MOUNT_ROOT}" "${DEBIAN_MIRROR}"

    base_mount_pseudo_fs
    base_generate_fstab
    base_configure_system "${hostname_val}" "${tz_val}" "${include_firmware}" "${dual_boot}" "${bios_mode}" "${blue_team}" "${encrypt_root}" "${secure_boot}"
}
