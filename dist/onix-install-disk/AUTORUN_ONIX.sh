#!/usr/bin/env bash
# Onix OS - Assistente da Midia de Instalacao
# Execute a partir de um ambiente Linux Live: sudo bash AUTORUN_ONIX.sh
set -euo pipefail

MEDIA_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
echo "============================================================"
echo "  ONIX OS - MIDIA OFICIAL DE INSTALACAO (Perfil: dual-boot)"
echo "============================================================"
if [ -f "${MEDIA_DIR}/SHA256SUMS.txt" ] && command -v sha256sum >/dev/null 2>&1; then
    echo "[1/2] Verificando integridade SHA-256 da midia..."
    (cd "${MEDIA_DIR}" && sha256sum -c --quiet SHA256SUMS.txt) && echo "[OK] Midia integra."
fi
echo ""
echo "[2/2] Discos disponiveis nesta maquina:"
lsblk -o NAME,SIZE,MODEL,SERIAL,FSTYPE,MOUNTPOINT 2>/dev/null || true
echo ""
echo "Comando recomendado para este perfil:"
echo "  sudo bash onix-installer/onix-install.sh --dual-boot --root-part /dev/sdXN --efi-part /dev/sdX1 --windows-rtc --blue-team"
echo ""
echo "Para simular sem alterar o disco, adicione --dry-run."
echo "Para diagnostico do ambiente live, execute:"
echo "  bash ${MEDIA_DIR}/onix-installer/onix-install.sh --check-env"
