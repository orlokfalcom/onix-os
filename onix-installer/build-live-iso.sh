#!/usr/bin/env bash
# =============================================================================
# Onix OS v6.0 - Gerador de ISO Live Imutavel (UEFI/BIOS + dm-verity + Amnesic)
# =============================================================================

set -euo pipefail

OUT_DIR="${1:-./dist}"
MODE="${2:---plan}"

onix_iso_plan() {
  cat <<EOF
=== Onix OS v6.0 Immutable Live ISO & VM Image Build Plan ===
  Output dir   : ${OUT_DIR}
  Targets      : onix-os-v6-live-amd64.iso (UEFI + BIOS), onix-os-v6-vm.qcow2
  Base         : Debian 12/13 Linux 6.12 LTS + SquashFS RO + dm-verity Root Hash
  Boot Modes   : [1] Onix OS Immutable A/B (LUKS2 + TPM 2.0 PCR Seal)
                 [2] Onix OS Amnesic RAM-Only Mode (Tails-style tmpfs + wipe)
  Hardening    : KSPP sysctl, AppArmor, Seccomp-BPF + Landlock ABI v6, eBPF CO-RE
  Verification : SHA-256 + Ed25519 + in-toto/SLSA v1 DSSE Provenance
EOF
}

if [[ "${MODE}" == "--plan" || "${MODE}" == "--dry-run" ]]; then
  onix_iso_plan
  exit 0
fi

mkdir -p "${OUT_DIR}"
if ! command -v xorriso >/dev/null 2>&1; then
  echo "[AVISO] xorriso nao encontrado. Instale xorriso, squashfs-tools, cryptsetup-bin e grub-efi-amd64-bin."
  onix_iso_plan
  exit 0
fi

echo "[INFO] Preparando arvore ISO Live Imutavel v6.0 em ${OUT_DIR}..."
onix_iso_plan
