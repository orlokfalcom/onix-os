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
        --exclude 'onix-installer' \
        --exclude 'onix-os.zip' \
        --exclude '.onix_audit.jsonl' \
        --exclude '.onix_fim_baseline.json' \
        "${onix_src}/" "${MOUNT_ROOT}${ONIX_TARGET_DIR}/"

    chown -R 0:0 "${MOUNT_ROOT}${ONIX_TARGET_DIR}"

    log_info "Validando sintaxe Python do Onix OS dentro do chroot..."
    chroot "${MOUNT_ROOT}" /bin/bash -c "
        set -euo pipefail
        find ${ONIX_TARGET_DIR} -name '*.py' -print0 | xargs -0 python3 -m py_compile
    "
    log_ok "Codigo Python validado com py_compile."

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

    # Servico principal do Onix OS no tty1 (contrato exato da secao 7.3)
    log_info "Instalando servico systemd onix-os.service..."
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

[Install]
WantedBy=multi-user.target
EOF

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
    log_ok "Camada Onix instalada e servicos systemd habilitados."
}
