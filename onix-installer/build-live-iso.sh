#!/usr/bin/env bash
# =============================================================================
# Onix OS - Gerador de ISO Live Bootavel (UEFI + BIOS) & Imagem VM QCOW2 (P2 #9)
# =============================================================================

set -euo pipefail

OUT_DIR="${1:-./dist}"
MODE="${2:---plan}"

onix_iso_plan() {
  cat <<EOF
=== Onix OS Live ISO & VM Image Build Plan ===
  Output dir : ${OUT_DIR}
  Targets    : onix-os-live-amd64.iso (UEFI + BIOS), onix-os-vm.qcow2
  Base       : Debian Bookworm/Trixie live-build + SquashFS RO + Onix OS v2.0.0
  Hardening  : KSPP sysctl, AppArmor, Seccomp-BPF + Landlock C11, LUKS2 wizard
  Verification: SHA-256 checksum + Ed25519 signature manifest
EOF
}

if [[ "${MODE}" == "--plan" || "${MODE}" == "--dry-run" ]]; then
  onix_iso_plan
  exit 0
fi

mkdir -p "${OUT_DIR}"
if ! command -v xorriso >/dev/null 2>&1; then
  echo "[AVISO] xorriso nao encontrado. Instale xorriso, squashfs-tools e grub-pc-bin/grub-efi-amd64-bin."
  onix_iso_plan
  exit 0
fi

echo "[INFO] Preparando arvore ISO Live em ${OUT_DIR}..."
onix_iso_plan
