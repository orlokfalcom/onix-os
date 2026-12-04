#!/usr/bin/env bash
# Script de primeiro boot do Onix OS (/usr/local/sbin/onix-firstboot.sh).
# Idempotente: executa uma unica vez e cria /var/onix/state/firstboot.done.

set -euo pipefail

ONIX_DIR="/opt/onixos"
STATE_DIR="/var/onix/state"
LOG_FILE="${STATE_DIR}/firstboot.log"
DONE_FILE="${STATE_DIR}/firstboot.done"

if [ -f "${DONE_FILE}" ]; then
    exit 0
fi

mkdir -p "${STATE_DIR}"

{
    echo "=== Onix OS First Boot: $(date -u +"%Y-%m-%dT%H:%M:%SZ") ==="

    # 1. Regenera machine-id se estiver vazio
    if [ ! -s /etc/machine-id ] && command -v systemd-machine-id-setup >/dev/null 2>&1; then
        systemd-machine-id-setup
        echo "[OK] /etc/machine-id regenerado."
    else
        echo "[INFO] /etc/machine-id ja presente."
    fi

    # 2. Verifica integridade SHA-256 da instalacao (se manifesto existir)
    if [ -f "${ONIX_DIR}/.install.sha256" ] && command -v sha256sum >/dev/null 2>&1; then
        if (cd "${ONIX_DIR}" && sha256sum -c --quiet .install.sha256); then
            echo "[OK] integridade SHA-256 de ${ONIX_DIR} verificada."
        else
            echo "[ALERTA] divergencia nos checksums SHA-256 de ${ONIX_DIR}!"
        fi
    fi

    # 3. Executa selftest do Onix OS
    if python3 "${ONIX_DIR}/main.py" --selftest; then
        echo "[OK] selftest aprovado."
    else
        echo "[AVISO] selftest retornou falha (verificar log)."
    fi

    # 4. Detecta presenca do nucleo Onix real vs stub
    if [ -f "${ONIX_DIR}/integrations/onix_core.py" ]; then
        echo "nucleo: onix (integrations/onix_core.py presente)"
    else
        echo "nucleo: stub (integrations/onix_core.py ausente)"
    fi

    echo "=== First Boot concluido ==="
} > "${LOG_FILE}" 2>&1

chown -R onix:onix "${STATE_DIR}" 2>/dev/null || true
chmod 640 "${LOG_FILE}" 2>/dev/null || true

touch "${DONE_FILE}"
chown onix:onix "${DONE_FILE}" 2>/dev/null || true
