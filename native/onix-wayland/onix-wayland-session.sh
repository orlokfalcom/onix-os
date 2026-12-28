#!/usr/bin/env bash
# =============================================================================
# Onix OS - Launcher de Sessao Wayland com Bordas por Dominio (estilo Qubes OS)
# P0 #1: Orquestra compositor GPU nativo (sway/labwc/cage) com paleta Aether
# Concept e bordas de seguranca por dominio, com fallback seguro para OnixDesktop.
# =============================================================================

set -euo pipefail

ONIX_DOMAIN="${ONIX_DOMAIN:-work}"
ONIX_THEME="${ONIX_THEME:-aether}"

case "${ONIX_DOMAIN}" in
  untrusted) BORDER_COLOR="#FB7185" ;;
  vault)     BORDER_COLOR="#2DD4BF" ;;
  soc)       BORDER_COLOR="#C084FC" ;;
  gaming)    BORDER_COLOR="#FBBF24" ;;
  *)         BORDER_COLOR="#38BDF8" ;;
esac

CONF_DIR="${XDG_RUNTIME_DIR:-/tmp}/onix-wayland"
mkdir -p "${CONF_DIR}"
CONF_FILE="${CONF_DIR}/sway-onix.conf"

cat > "${CONF_FILE}" <<EOF
# Onix OS Wayland Compositor Session (Domain: ${ONIX_DOMAIN})
default_border pixel 3
client.focused          ${BORDER_COLOR} #141D33 #F8FAFC ${BORDER_COLOR} ${BORDER_COLOR}
client.unfocused        #1E2B45 #0B101D #8B9EC0 #1E2B45 #1E2B45
gaps inner 8
gaps outer 6
exec onix-desktop --domain ${ONIX_DOMAIN}
EOF

if [[ "${1:-}" == "--dry-run" ]]; then
  echo "[DRY-RUN] Compositor Wayland config gerada: ${CONF_FILE} (dominio=${ONIX_DOMAIN}, borda=${BORDER_COLOR})"
  exit 0
fi

if command -v sway >/dev/null 2>&1 && [[ -z "${WSL_DISTRO_NAME:-}" ]]; then
  exec sway -c "${CONF_FILE}"
elif command -v cage >/dev/null 2>&1 && [[ -z "${WSL_DISTRO_NAME:-}" ]]; then
  exec cage -- onix-desktop --domain "${ONIX_DOMAIN}"
else
  exec onix-desktop --domain "${ONIX_DOMAIN}"
fi
