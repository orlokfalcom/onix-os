#!/usr/bin/env bash
# Cria imagem raw esparsa e anexa a um loop device (nenhum disco real e usado).
# Uso: sudo ./tests/make-test-image.sh [caminho.raw] [tamanho_gib]

set -euo pipefail

IMG_PATH="${1:-/tmp/onix-test.raw}"
SIZE_GIB="${2:-32}"

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    echo "[ERRO] Execute como root para anexar loop device (losetup)." >&2
    exit 1
fi

command -v truncate >/dev/null 2>&1 || { echo "[ERRO] truncate nao encontrado" >&2; exit 1; }
command -v losetup >/dev/null 2>&1 || { echo "[ERRO] losetup nao encontrado" >&2; exit 1; }

rm -f "${IMG_PATH}"
truncate -s "${SIZE_GIB}G" "${IMG_PATH}"
LOOP_DEV="$(losetup -Pf --show "${IMG_PATH}")"

echo "[OK] Imagem esparsa criada: ${IMG_PATH} (${SIZE_GIB} GiB)"
echo "LOOP_DEV=${LOOP_DEV}"
