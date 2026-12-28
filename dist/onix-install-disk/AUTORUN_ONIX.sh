#!/usr/bin/env bash
# Onix OS - Assistente da Midia de Instalacao (v1.1.0)
# Execute a partir de um ambiente Linux Live: sudo bash AUTORUN_ONIX.sh
set -euo pipefail

MEDIA_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
echo "============================================================"
echo "  ONIX OS - MIDIA OFICIAL DE INSTALACAO (Perfil: dedicated)"
echo "============================================================"
if [ -f "${MEDIA_DIR}/SHA256SUMS.txt" ] && command -v sha256sum >/dev/null 2>&1; then
    echo "[1/3] Verificando integridade SHA-256 da midia..."
    (cd "${MEDIA_DIR}" && sha256sum -c --quiet SHA256SUMS.txt) && echo "[OK] Midia 100% integra."
fi
echo ""
echo "[2/3] Diagnostico rapido do ambiente live:"
bash "${MEDIA_DIR}/onix-installer/onix-install.sh" --check-env || true
echo ""
echo "[3/3] Discos disponiveis nesta maquina:"
lsblk -o NAME,SIZE,MODEL,SERIAL,FSTYPE,MOUNTPOINT 2>/dev/null || true
echo ""
echo "Modos de instalacao disponiveis:"
echo "  [Guiado]     sudo bash ${MEDIA_DIR}/onix-installer/onix-install.sh --interactive"
echo "  [Perfil]     sudo bash onix-installer/onix-install.sh --disk /dev/sdX --blue-team --encrypt --zram"
echo ""
echo "Dica: adicione --dry-run para simular sem tocar no disco."
