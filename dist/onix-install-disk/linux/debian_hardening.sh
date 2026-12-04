#!/usr/bin/env bash
# Onix OS - Script defensivo de preparacao e endurecimento para base Debian/Linux.
# Uso: sudo bash linux/debian_hardening.sh
#
# Principios aplicados:
# - Menor privilegio (usuario dedicado 'onix' sem root)
# - Servicos de rede nao essenciais desativados por padrao
# - Firewall defensivo (UFW default deny incoming)
# - Parametros de kernel endurecidos (sysctl)

set -euo pipefail

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
  echo "[ERRO] Execute como root (sudo bash linux/debian_hardening.sh)."
  exit 1
fi

echo "[1/5] Verificando base Debian/Linux..."
if [ -f /etc/os-release ]; then
  . /etc/os-release
  echo "  Distro detectada: ${PRETTY_NAME:-Linux}"
fi

echo "[2/5] Aplicando hardening de kernel (sysctl)..."
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
install -m 0644 "${SCRIPT_DIR}/sysctl-onix-hardening.conf" /etc/sysctl.d/99-onix-hardening.conf
sysctl --system >/dev/null 2>&1 || true

echo "[3/5] Criando usuario dedicado sem privilegio (onix)..."
if ! id -u onix >/dev/null 2>&1; then
  useradd -m -s /bin/bash onix
fi

echo "[4/5] Desativando servicos de rede desnecessarios por padrao (se presentes)..."
for svc in avahi-daemon cups bluetooth rpcbind telnet.socket; do
  if systemctl list-unit-files 2>/dev/null | grep -q "^${svc}"; then
    systemctl disable --now "${svc}" >/dev/null 2>&1 || true
    echo "  desativado: ${svc}"
  fi
done

echo "[5/5] Configurando firewall defensivo UFW (se disponivel)..."
if command -v ufw >/dev/null 2>&1; then
  ufw default deny incoming >/dev/null 2>&1 || true
  ufw default allow outgoing >/dev/null 2>&1 || true
  ufw --force enable >/dev/null 2>&1 || true
  echo "  UFW ativo: entrada bloqueada por padrao."
else
  echo "  [AVISO] ufw nao instalado (instale com: apt install ufw)."
fi

echo "[OK] Base Linux endurecida para o Onix OS."
