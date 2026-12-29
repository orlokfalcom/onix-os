#!/usr/bin/env bash
# =============================================================================
# Onix OS - Modulo de Compatibilidade com Kali Linux (Bare-Metal & WSL2 Win-KeX)
# Permite rodar a camada Onix OS Zero-Trust diretamente sobre Kali Linux
# (kali-rolling), preservando repositorios, ferramentas DFIR/Auditoria e Win-KeX.
# =============================================================================

set -euo pipefail

onix_is_kali_host() {
  if [[ -r /etc/os-release ]] && grep -qiE '^ID=kali|^NAME=.*Kali' /etc/os-release; then
    return 0
  fi
  return 1
}

onix_kali_compat_plan() {
  local host_tag="Debian/Linux generico"
  if onix_is_kali_host; then
    host_tag="Kali Linux nativo (kali-rolling)"
  fi
  local kex_st="ausente"
  command -v kex >/dev/null 2>&1 && kex_st="ATIVO"
  cat <<EOF
=== Onix OS <-> Kali Linux Compatibility Profile ===
  Host atual      : ${host_tag}
  Win-KeX (WSL2)  : ${kex_st}
  Pacotes Base    : python3 python3-tk gcc make nodejs (100% compativeis com kali-rolling)
  Metapackages OK : kali-tools-forensics, kali-tools-information-gathering, kali-tools-web, kali-tools-reporting
  Integracao UI   : Tema Kali Dragon Dark ('kali') + Modo Kali Undercover ('onix_dark') + App KALI Lab
  Zero-Trust      : Toda execucao de ferramenta permanece sob PermissionPolicy, RBAC, Dominios e SHA-256.
EOF
}

if [[ "${1:-}" == "--plan" || "${1:-}" == "--dry-run" ]]; then
  onix_kali_compat_plan
  exit 0
fi
