#!/usr/bin/env bash
# =============================================================================
# Onix OS - Raiz Imutavel A/B com Btrfs Subvolumes RO & dm-verity (P0 #3)
# Inspira-se no Fedora Silverblue, NixOS, openSUSE MicroOS e ChromeOS A/B.
# =============================================================================

set -euo pipefail

# Gera plano declarativo de subvolumes Btrfs A/B read-only + dados persistentes
onix_ab_btrfs_plan() {
  local root_dev="${1:-/dev/sda2}"
  cat <<EOF
# Onix OS Immutable Root A/B Btrfs Plan (${root_dev})
# Subvolumes:
#   @onix-a  -> raiz ativa inicial (montada RO em producao)
#   @onix-b  -> slot secundario para atualizacoes atomicas A/B
#   @home    -> dados de usuario (RW, nodev, nosuid)
#   @var     -> logs, auditoria SHA-256 e estado mutavel (RW, nodev, nosuid, noexec)
#   @snapshots -> snapshots imutaveis verificados para rollback no GRUB
mount -o subvolid=5 "${root_dev}" /mnt
btrfs subvolume create /mnt/@onix-a
btrfs subvolume create /mnt/@onix-b
btrfs subvolume create /mnt/@home
btrfs subvolume create /mnt/@var
btrfs subvolume create /mnt/@snapshots
EOF
}

# Gera entradas de menu GRUB para boot A/B com rollback instantaneo
onix_ab_grub_entries() {
  local root_uuid="${1:-0000-ONIX-ROOT}"
  local active_slot="${2:-a}"
  local standby_slot="b"
  if [[ "${active_slot}" == "b" ]]; then
    standby_slot="a"
  fi
  cat <<EOF
menuentry "Onix OS Immutable (Slot ${active_slot^^} - Ativo / Read-Only)" {
    linux /boot/vmlinuz root=UUID=${root_uuid} rootflags=subvol=@onix-${active_slot},ro lsm=landlock,lockdown,yama,integrity,apparmor,bpf init_on_alloc=1 pti=on
    initrd /boot/initrd.img
}
menuentry "Onix OS Immutable (Slot ${standby_slot^^} - Rollback A/B)" {
    linux /boot/vmlinuz root=UUID=${root_uuid} rootflags=subvol=@onix-${standby_slot},ro lsm=landlock,lockdown,yama,integrity,apparmor,bpf init_on_alloc=1 pti=on
    initrd /boot/initrd.img
}
menuentry "Onix OS Amnesic RAM-Only Mode (Tails-Style Zero-Trace)" {
    linux /boot/vmlinuz root=UUID=${root_uuid} rootflags=subvol=@onix-${active_slot},ro onix.amnesic=1 toram lsm=landlock,lockdown,yama,integrity,apparmor,bpf init_on_alloc=1 init_on_free=1 pti=on
    initrd /boot/initrd.img
}
EOF
}

# Gera plano de verificacao criptografica dm-verity para imagem raiz imutavel
onix_dm_verity_plan() {
  local data_dev="${1:-/dev/sda2}"
  local hash_dev="${2:-/dev/sda3}"
  cat <<EOF
# Onix OS v6.0 dm-verity Cryptographic Root Verification Plan
veritysetup format "${data_dev}" "${hash_dev}" --hash=sha256 --data-block-size=4096 --hash-block-size=4096
# Salve o Root Hash em /etc/onix/verity-roothash.sig assinado em Ed25519 + selado no TPM 2.0 (PCR 7/14)
EOF
}

# Alterna slot ativo em arquivo de controle /etc/onix/ab-slot (testavel em unit test)
onix_ab_switch_slot() {
  local state_file="${1:-/etc/onix/ab-slot}"
  local cur="a"
  if [[ -f "${state_file}" ]]; then
    cur="$(tr -d ' \t\r\n' < "${state_file}")"
  fi
  local nxt="b"
  if [[ "${cur}" == "b" ]]; then
    nxt="a"
  fi
  mkdir -p "$(dirname "${state_file}")"
  printf '%s\n' "${nxt}" > "${state_file}"
  printf '%s' "${nxt}"
}
