#!/usr/bin/env bash
# Configuracao avancada de rede (DHCP / IP estatico / DNS-over-TLS / proxy),
# SSH endurecido por chave publica e zram swap para o sistema alvo.

set -euo pipefail

network_validate_cidr() {
    local cidr="${1:-}"
    if [[ ! "${cidr}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}/([0-9]|[12][0-9]|3[0-2])$ ]]; then
        die "IP estatico invalido (use CIDR IPv4, ex.: 192.168.1.50/24): '${cidr}'"
    fi
}

network_validate_ipv4() {
    local ip="${1:-}"
    if [[ ! "${ip}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
        die "Endereco IPv4 invalido: '${ip}'"
    fi
}

network_write_config() {
    local mount_root="${1:-${MOUNT_ROOT}}"
    local static_ip="${2:-}"
    local gateway="${3:-}"
    local dns_list="${4:-}"
    local enable_dot="${5:-1}"

    mkdir -p "${mount_root}/etc/systemd/network"
    if [ -n "${static_ip}" ]; then
        network_validate_cidr "${static_ip}"
        [ -n "${gateway}" ] && network_validate_ipv4 "${gateway}"
        {
            echo "[Match]"
            echo "Name=en* eth*"
            echo ""
            echo "[Network]"
            echo "Address=${static_ip}"
            [ -n "${gateway}" ] && echo "Gateway=${gateway}"
            if [ -n "${dns_list}" ]; then
                local dns
                for dns in ${dns_list//,/ }; do
                    network_validate_ipv4 "${dns}"
                    echo "DNS=${dns}"
                done
            fi
        } > "${mount_root}/etc/systemd/network/20-wired.network"
        log_ok "Rede estatica configurada (${static_ip}, gw=${gateway:-auto})."
    else
        cat > "${mount_root}/etc/systemd/network/20-wired.network" <<'EOF'
[Match]
Name=en* eth*

[Network]
DHCP=yes
EOF
    fi

    if [ "${enable_dot}" -eq 1 ]; then
        mkdir -p "${mount_root}/etc/systemd/resolved.conf.d"
        cat > "${mount_root}/etc/systemd/resolved.conf.d/99-onix-dot.conf" <<'EOF'
[Resolve]
DNSOverTLS=opportunistic
DNSSEC=allow-downgrade
EOF
        log_ok "DNS-over-TLS oportunista configurado em /etc/systemd/resolved.conf.d/99-onix-dot.conf."
    fi
}

ssh_install_hardened_key() {
    local mount_root="${1:-${MOUNT_ROOT}}"
    local pubkey_file="${2:-}"
    local onix_user="${3:-${ONIX_USER}}"
    local blue_team="${4:-0}"

    [ -n "${pubkey_file}" ] || return 0
    [ -r "${pubkey_file}" ] || die "Arquivo de chave publica SSH ilegivel: ${pubkey_file}"
    if ! grep -qE '^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp256|sk-ssh-ed25519@openssh\.com) ' "${pubkey_file}"; then
        die "Chave publica SSH invalida em ${pubkey_file} (esperado formato OpenSSH .pub)."
    fi

    mkdir -p "${mount_root}/home/${onix_user}/.ssh"
    cp "${pubkey_file}" "${mount_root}/home/${onix_user}/.ssh/authorized_keys"
    chmod 700 "${mount_root}/home/${onix_user}/.ssh"
    chmod 600 "${mount_root}/home/${onix_user}/.ssh/authorized_keys"

    mkdir -p "${mount_root}/etc/ssh/sshd_config.d"
    cat > "${mount_root}/etc/ssh/sshd_config.d/99-onix-hardening.conf" <<EOF
# Endurecimento SSH Zero-Trust do Onix OS
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AllowUsers ${onix_user}
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding no
MaxAuthTries 3
ClientAliveInterval 300
ClientAliveCountMax 2
EOF
    chmod 644 "${mount_root}/etc/ssh/sshd_config.d/99-onix-hardening.conf"

    if [ -d "${mount_root}/etc/systemd" ] && [ "${DRY_RUN:-0}" -eq 0 ] && [ -x "${mount_root}/usr/sbin/sshd" ]; then
        chroot "${mount_root}" /bin/bash -c "
            set -euo pipefail
            chown -R '${onix_user}:${onix_user}' '/home/${onix_user}/.ssh'
            systemctl enable ssh.service || true
        "
        if [ "${blue_team}" -eq 1 ]; then
            chroot "${mount_root}" /bin/bash -c "ufw allow 22/tcp >/dev/null 2>&1 || true"
        fi
    fi
    log_ok "SSH endurecido (somente chave publica para '${onix_user}', sem senha/root)."
}

zram_configure() {
    local mount_root="${1:-${MOUNT_ROOT}}"
    mkdir -p "${mount_root}/etc/default"
    cat > "${mount_root}/etc/default/zramswap" <<'EOF'
# Onix OS - Swap comprimido em memoria (ZRAM)
ALGO=zstd
PERCENT=25
PRIORITY=100
EOF
    log_ok "Configuracao ZRAM (zstd, 25% RAM) criada em /etc/default/zramswap."
}
