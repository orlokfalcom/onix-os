#!/usr/bin/env bash
# Instalacao da camada Onix OS no sistema alvo (secao 7).

set -euo pipefail

onix_layer_validate_src() {
    local src="$1"
    if [ ! -f "${src}/main.py" ] || [ ! -d "${src}/onixos" ]; then
        die "Origem do Onix OS invalida ('${src}'): precisa conter main.py e onixos/."
    fi
}

onix_layer_install() {
    local onix_src="$1"
    local firstboot_src="$2"
    local onix_pass="${3:-}"

    onix_layer_validate_src "${onix_src}"

    log_info "Copiando projeto Onix OS de ${onix_src} para ${MOUNT_ROOT}${ONIX_TARGET_DIR}..."
    mkdir -p "${MOUNT_ROOT}${ONIX_TARGET_DIR}"
    rsync -a --delete \
        --exclude '.git' \
        --exclude '__pycache__' \
        --exclude '*.pyc' \
        --exclude '*.db-wal' \
        --exclude '*.db-shm' \
        --exclude 'onix-installer' \
        --exclude 'onix-os.zip' \
        --exclude '.onix_timetravel' \
        --exclude '.onix_audit.jsonl' \
        --exclude '.onix_audit.jsonl.lock' \
        --exclude '.onix_semantic_memory.db' \
        --exclude '.onix_brain_plasticity.json' \
        --exclude '.onix_v7_decision_ledger.db' \
        --exclude '.onix_v7_decision_ledger.db.lock' \
        --exclude '.onix_vault.json' \
        --exclude '.onix_fim_baseline.json' \
        "${onix_src}/" "${MOUNT_ROOT}${ONIX_TARGET_DIR}/"

    chown -R 0:0 "${MOUNT_ROOT}${ONIX_TARGET_DIR}"
    chmod -R a+rX "${MOUNT_ROOT}${ONIX_TARGET_DIR}"

    log_info "Validando sintaxe Python do Onix OS dentro do chroot..."
    chroot "${MOUNT_ROOT}" /bin/bash -c "
        set -euo pipefail
        find ${ONIX_TARGET_DIR} -name '*.py' -print0 | xargs -0 python3 -m py_compile
    "
    log_ok "Codigo Python validado com py_compile."

    # Gera manifesto criptografico SHA-256 dos arquivos .py instalados
    if command -v sha256sum >/dev/null 2>&1; then
        log_info "Gerando checksums SHA-256 da instalacao (${ONIX_TARGET_DIR}/.install.sha256)..."
        (
            cd "${MOUNT_ROOT}${ONIX_TARGET_DIR}"
            find . -type f -name '*.py' | sort | xargs sha256sum > "${MOUNT_ROOT}${ONIX_TARGET_DIR}/.install.sha256"
        )
        chmod 644 "${MOUNT_ROOT}${ONIX_TARGET_DIR}/.install.sha256"
    fi

    # Aplica hardening de kernel (sysctl) do proprio Onix OS se presente
    if [ -f "${onix_src}/linux/sysctl-onix-hardening.conf" ]; then
        mkdir -p "${MOUNT_ROOT}/etc/sysctl.d"
        install -m 0644 "${onix_src}/linux/sysctl-onix-hardening.conf" \
            "${MOUNT_ROOT}/etc/sysctl.d/99-onix-hardening.conf"
        log_ok "Hardening de kernel aplicado em /etc/sysctl.d/99-onix-hardening.conf."
    fi

    log_info "Criando usuario '${ONIX_USER}' (grupo sudo) e configurando ${ONIX_DATA_DIR}..."
    chroot "${MOUNT_ROOT}" /bin/bash -c "
        set -euo pipefail
        if ! id -u '${ONIX_USER}' >/dev/null 2>&1; then
            useradd -m -s /bin/bash -G sudo '${ONIX_USER}'
        else
            usermod -aG sudo '${ONIX_USER}'
        fi
        mkdir -p '${ONIX_DATA_DIR}/state'
        chown -R '${ONIX_USER}:${ONIX_USER}' '${ONIX_DATA_DIR}'
        chmod 750 '${ONIX_DATA_DIR}'
    "

    if [ -n "${onix_pass}" ]; then
        printf '%s:%s\n' "${ONIX_USER}" "${onix_pass}" | chroot "${MOUNT_ROOT}" chpasswd
        log_ok "Senha configurada para o usuario '${ONIX_USER}'."
    else
        chroot "${MOUNT_ROOT}" passwd -d "${ONIX_USER}" >/dev/null 2>&1 || true
        log_warn "Usuario '${ONIX_USER}' criado SEM senha (login local apenas). Defina uma senha com 'passwd' ou --password-onix."
    fi

    if [ -n "${SSH_PUBKEY_FILE:-}" ]; then
        ssh_install_hardened_key "${MOUNT_ROOT}" "${SSH_PUBKEY_FILE}" "${ONIX_USER}" "${BLUE_TEAM:-0}"
    fi

    # Servico principal do Onix OS no tty1 (contrato secao 7.3 + isolamento maximo systemd)
    log_info "Instalando servico systemd onix-os.service com sandboxing avancado..."
    cat > "${MOUNT_ROOT}/etc/systemd/system/onix-os.service" <<'EOF'
[Unit]
Description=Onix OS - console principal
Conflicts=getty@tty1.service
After=systemd-user-sessions.service

[Service]
Type=simple
User=onix
StandardInput=tty
TTYPath=/dev/tty1
StandardOutput=journal
StandardError=journal
ExecStart=/usr/bin/python3 /opt/onixos/main.py
Restart=always
RestartSec=2
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=read-only
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
ProtectClock=yes
ProtectHostname=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
RestrictNamespaces=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6
CapabilityBoundingSet=
AmbientCapabilities=
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
ReadWritePaths=/var/onix /home/onix

[Install]
WantedBy=multi-user.target
EOF

    # Instala perfil AppArmor de referencia para confinamento MAC do Onix OS
    mkdir -p "${MOUNT_ROOT}/etc/onix"
    cat > "${MOUNT_ROOT}/etc/onix/apparmor-onixos.profile" <<'EOF'
#include <tunables/global>

profile onix-os /opt/onixos/main.py flags=(attach_disconnected) {
  #include <abstractions/base>
  #include <abstractions/python>

  /usr/bin/python3* ix,
  /opt/onixos/** r,
  /var/onix/** rw,
  /home/onix/** rw,
  /proc/meminfo r,
  /proc/uptime r,
  /proc/loadavg r,
  /proc/net/tcp r,
  /proc/net/tcp6 r,
  /proc/sys/** r,
  /sys/kernel/security/** r,
  /etc/os-release r,
  /etc/hosts r,
  /etc/resolv.conf r,
  deny /etc/shadow rwx,
  deny /etc/sudoers rwx,
  deny /boot/** w,
}
EOF
    chmod 644 "${MOUNT_ROOT}/etc/onix/apparmor-onixos.profile"

    # Script e servico de primeiro boot (secao 7.4)
    log_info "Instalando script e servico de primeiro boot (onix-firstboot.service)..."
    mkdir -p "${MOUNT_ROOT}/usr/local/sbin"
    install -m 0755 "${firstboot_src}" "${MOUNT_ROOT}/usr/local/sbin/onix-firstboot.sh"

    cat > "${MOUNT_ROOT}/etc/systemd/system/onix-firstboot.service" <<'EOF'
[Unit]
Description=Onix OS - inicializacao de primeiro boot
Before=onix-os.service
After=local-fs.target
ConditionPathExists=!/var/onix/state/firstboot.done

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/onix-firstboot.sh
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
EOF

    chroot "${MOUNT_ROOT}" /bin/bash -c "
        set -euo pipefail
        systemctl enable onix-os.service
        systemctl enable onix-firstboot.service
    "

    # Grava manifesto estruturado da instalacao em /var/onix/state/install-manifest.json
    cat > "${MOUNT_ROOT}${ONIX_DATA_DIR}/state/install-manifest.json" <<EOF
{
  "installer_version": "${INSTALLER_VERSION}",
  "installed_at_utc": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")",
  "debian_suite": "${DEBIAN_SUITE}",
  "debian_arch": "${DEBIAN_ARCH}",
  "partition_tier": "${PLAN_TIER:-unknown}",
  "onix_target_dir": "${ONIX_TARGET_DIR}",
  "onix_data_dir": "${ONIX_DATA_DIR}",
  "luks2_enabled": $([ "${ENCRYPT_ROOT:-0}" -eq 1 ] && echo "true" || echo "false"),
  "secure_boot_enabled": $([ "${SECURE_BOOT:-0}" -eq 1 ] && echo "true" || echo "false"),
  "kernel_hardening": $([ "${HARDEN_KERNEL:-1}" -eq 1 ] && echo "true" || echo "false"),
  "blue_team_enabled": $([ "${BLUE_TEAM:-0}" -eq 1 ] && echo "true" || echo "false"),
  "zram_enabled": $([ "${ENABLE_ZRAM:-0}" -eq 1 ] && echo "true" || echo "false"),
  "ssh_key_hardened": $([ -n "${SSH_PUBKEY_FILE:-}" ] && echo "true" || echo "false")
}
EOF
    chroot "${MOUNT_ROOT}" chown "${ONIX_USER}:${ONIX_USER}" "${ONIX_DATA_DIR}/state/install-manifest.json"
    chmod 640 "${MOUNT_ROOT}${ONIX_DATA_DIR}/state/install-manifest.json"

    onix_layer_apply_branding
    log_ok "Camada Onix instalada, personalizada e servicos systemd habilitados."
}

# Identidade propria do Onix OS (os-release, MOTD, /etc/onix, /usr/local/bin/onix, prompt)
onix_layer_apply_branding() {
    log_info "Aplicando identidade visual e padrao FHS do Onix OS..."

    # 1. /etc/os-release com identidade Onix OS (base Debian)
    cat > "${MOUNT_ROOT}/etc/os-release" <<'EOF'
PRETTY_NAME="Onix OS 6.0.0 (AI-Native Zero-Trust Edition)"
NAME="Onix OS"
VERSION_ID="6.0.0"
VERSION="6.0.0 (AI-Native Zero-Trust Edition)"
ID=onix
ID_LIKE=debian
HOME_URL="https://onix-os.local"
EOF

    # 2. Banner ASCII em /etc/motd e /etc/issue
    cat > "${MOUNT_ROOT}/etc/motd" <<'EOF'
======================================================
   ____  _   _ _____ __   __   ____   _____
  / __ \| \ | |_   _|\ \ / /  / __ \ / ____|
 | |  | |  \| | | |   \ V /  | |  | | (___
 | |  | | . ` | | |    > <   | |  | |\___ \
 | |__| | |\  |_| |_  / . \  | |__| |____) |
  \____/|_| \_|_____|/_/ \_\  \____/|_____/

  Onix OS 6.0.0 - AI-Native, Zero-Trust & Time-Travel
  Digite 'onix', 'onix-mcp' ou 'onix-amnesic' para iniciar.
======================================================
EOF
    cp "${MOUNT_ROOT}/etc/motd" "${MOUNT_ROOT}/etc/issue"

    # 3. Padrao FHS: /etc/onix/ e atalhos executaveis /usr/local/bin/onix*
    mkdir -p "${MOUNT_ROOT}/etc/onix" "${MOUNT_ROOT}/usr/local/bin"
    cat > "${MOUNT_ROOT}/etc/onix/onix.conf" <<EOF
# Configuracao de sistema do Onix OS v6.0.0
ONIX_DIR=${ONIX_TARGET_DIR}
ONIX_DATA_DIR=${ONIX_DATA_DIR}
ONIX_USER=${ONIX_USER}
ONIX_POLICY_PATH=/etc/onix/policies.json
EOF
    chmod 644 "${MOUNT_ROOT}/etc/onix/onix.conf"

    cat > "${MOUNT_ROOT}/usr/local/bin/onix" <<EOF
#!/usr/bin/env bash
exec /usr/bin/python3 ${ONIX_TARGET_DIR}/main.py "\$@"
EOF
    chmod 755 "${MOUNT_ROOT}/usr/local/bin/onix"

    cat > "${MOUNT_ROOT}/usr/local/bin/onix-mcp" <<EOF
#!/usr/bin/env bash
exec /usr/bin/python3 ${ONIX_TARGET_DIR}/main.py --mcp "\$@"
EOF
    chmod 755 "${MOUNT_ROOT}/usr/local/bin/onix-mcp"

    cat > "${MOUNT_ROOT}/usr/local/bin/onix-amnesic" <<EOF
#!/usr/bin/env bash
exec /usr/bin/python3 ${ONIX_TARGET_DIR}/main.py --amnesic "\$@"
EOF
    chmod 755 "${MOUNT_ROOT}/usr/local/bin/onix-amnesic"

    # 4. Prompt customizado em /etc/skel/.bashrc e /home/<onix>/.bashrc
    mkdir -p "${MOUNT_ROOT}/etc/skel"
    cat > "${MOUNT_ROOT}/etc/skel/.bashrc" <<'EOF'
# Perfil Bash do Onix OS
[ -z "$PS1" ] && return
export PS1='\[\033[1;36m\]\u@onix\[\033[0m\]:\[\033[1;34m\]\w\[\033[0m\]\$ '
alias onix-hardening='onix --exec "hardening"'
alias onix-audit='onix --exec "auditoria"'
alias onix-status='onix --exec "sistema"'
EOF
    if [ -d "${MOUNT_ROOT}/home/${ONIX_USER}" ]; then
        cp "${MOUNT_ROOT}/etc/skel/.bashrc" "${MOUNT_ROOT}/home/${ONIX_USER}/.bashrc"
        chroot "${MOUNT_ROOT}" chown "${ONIX_USER}:${ONIX_USER}" "/home/${ONIX_USER}/.bashrc"
    fi
    log_ok "Identidade Onix OS aplicada (os-release, MOTD, /etc/onix, /usr/local/bin/onix)."
}
