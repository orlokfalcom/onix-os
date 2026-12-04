#!/usr/bin/env bash
# Roda o instalador contra um loop device (inclui teste opcional de --preserve-onix).
# Uso: sudo ./tests/install-to-loop.sh <loop_dev> [args_extras...]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALLER_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

LOOP_DEV="${1:-}"
if [ -z "${LOOP_DEV}" ]; then
    echo "Uso: sudo $0 /dev/loopN [--no-swap | --preserve-onix | ...]" >&2
    exit 1
fi
shift

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    echo "[ERRO] Execute como root." >&2
    exit 1
fi

echo "[INFO] Executando onix-install.sh em ${LOOP_DEV}..."
"${INSTALLER_DIR}/onix-install.sh" \
    --disk "${LOOP_DEV}" \
    --yes \
    --log "/tmp/onix-install-test.log" \
    "$@"

echo "[OK] Instalacao em ${LOOP_DEV} finalizada."
