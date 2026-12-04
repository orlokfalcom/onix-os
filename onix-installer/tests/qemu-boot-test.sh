#!/usr/bin/env bash
# Boota a imagem instalada no QEMU/OVMF e verifica o banner "Onix OS" e prompt "onix>".
# Uso: ./tests/qemu-boot-test.sh [imagem.raw] [timeout_s]

set -euo pipefail

IMG_PATH="${1:-/tmp/onix-test.raw}"
TIMEOUT_S="${2:-120}"
SERIAL_LOG="/tmp/onix-qemu-serial.log"

[ -f "${IMG_PATH}" ] || { echo "[ERRO] Imagem nao encontrada: ${IMG_PATH}" >&2; exit 1; }
command -v qemu-system-x86_64 >/dev/null 2>&1 || { echo "[ERRO] qemu-system-x86_64 nao encontrado." >&2; exit 1; }

# Localiza firmware OVMF padrao em Debian/Ubuntu/Fedora/Arch
OVMF_BIOS=""
for cand in \
    /usr/share/OVMF/OVMF_CODE.fd \
    /usr/share/OVMF/OVMF_CODE_4M.fd \
    /usr/share/ovmf/OVMF.fd \
    /usr/share/qemu/OVMF.fd; do
    if [ -f "${cand}" ]; then
        OVMF_BIOS="${cand}"
        break
    fi
done
[ -n "${OVMF_BIOS}" ] || { echo "[ERRO] Firmware OVMF.fd nao encontrado (instale o pacote 'ovmf')." >&2; exit 1; }

rm -f "${SERIAL_LOG}"
echo "[INFO] Iniciando QEMU/OVMF (${OVMF_BIOS}) com ${IMG_PATH} (timeout: ${TIMEOUT_S}s)..."

qemu-system-x86_64 \
    -m 2048 \
    -bios "${OVMF_BIOS}" \
    -drive "file=${IMG_PATH},format=raw,if=virtio" \
    -nographic \
    -serial "file:${SERIAL_LOG}" \
    -monitor none &
QEMU_PID=$!

trap 'kill "${QEMU_PID}" 2>/dev/null || true' EXIT

elapsed=0
while [ "${elapsed}" -lt "${TIMEOUT_S}" ]; do
    if [ -f "${SERIAL_LOG}" ] && grep -q "Onix OS" "${SERIAL_LOG}" && grep -q "onix>" "${SERIAL_LOG}"; then
        echo "[OK] Banner 'Onix OS' e prompt 'onix>' detectados em ${elapsed}s!"
        echo "Evidencia salva em: ${SERIAL_LOG}"
        exit 0
    fi
    if ! kill -0 "${QEMU_PID}" 2>/dev/null; then
        echo "[ERRO] QEMU encerrou inesperadamente." >&2
        break
    fi
    sleep 2
    elapsed=$((elapsed + 2))
done

echo "[ERRO] Timeout (${TIMEOUT_S}s) aguardando banner 'Onix OS' e prompt 'onix>'." >&2
echo "Ultimas linhas do log serial (${SERIAL_LOG}):" >&2
tail -n 30 "${SERIAL_LOG}" 2>/dev/null || true
exit 1
