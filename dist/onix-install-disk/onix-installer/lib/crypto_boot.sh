#!/usr/bin/env bash
# Criptografia de disco LUKS2 (Argon2id) + UEFI Secure Boot + helper TPM 2.0
# e construcao deterministica de parametros de endurecimento do kernel (GRUB).

set -euo pipefail

ACTIVE_LUKS_MAPPER=""
PART_ROOT_RAW=""

crypto_validate_flags() {
    local encrypt_root="${1:-0}"
    local secure_boot="${2:-0}"
    local bios_mode="${3:-0}"
    local dry_run="${4:-0}"

    if [ "${secure_boot}" -eq 1 ] && [ "${bios_mode}" -eq 1 ]; then
        die "Trava de seguranca: --secure-boot exige firmware UEFI e e incompativel com --bios."
    fi

    if [ "${encrypt_root}" -eq 1 ] && [ "${dry_run}" -eq 0 ]; then
        require_cmd cryptsetup
    fi
}

crypto_resolve_passphrase() {
    local provided="${1:-}"
    local auto_yes="${2:-0}"
    local dry_run="${3:-0}"

    if [ -n "${provided}" ]; then
        if [ "${#provided}" -lt 8 ]; then
            die "Trava LUKS2: --luks-passphrase deve ter no minimo 8 caracteres."
        fi
        LUKS_PASSPHRASE="${provided}"
        return 0
    fi

    if [ "${dry_run}" -eq 1 ]; then
        LUKS_PASSPHRASE="dry-run-placeholder"
        return 0
    fi

    if [ "${auto_yes}" -eq 1 ]; then
        die "Modo --encrypt com --yes exige --luks-passphrase <senha> (minimo 8 caracteres)."
    fi

    local p1="" p2=""
    printf 'Digite a passphrase LUKS2 para criptografar a particao ROOT (min. 8 chars): ' >&2
    IFS= read -rs p1 || die "Leitura de passphrase LUKS2 cancelada."
    printf '\n' >&2
    if [ "${#p1}" -lt 8 ]; then
        die "Passphrase LUKS2 muito curta (minimo 8 caracteres)."
    fi
    printf 'Confirme a passphrase LUKS2: ' >&2
    IFS= read -rs p2 || die "Confirmacao de passphrase LUKS2 cancelada."
    printf '\n' >&2
    if [ "${p1}" != "${p2}" ]; then
        die "Passphrases LUKS2 nao conferem. Abortado."
    fi
    LUKS_PASSPHRASE="${p1}"
}

crypto_format_and_open_root() {
    local raw_part="$1"
    local passphrase="$2"
    local mapper="${LUKS_MAPPER_NAME:-onix_crypt}"

    PART_ROOT_RAW="${raw_part}"

    log_info "Criptografando ${raw_part} com LUKS2 (${LUKS_CIPHER}, ${LUKS_KEY_SIZE}-bit, ${LUKS_PBKDF})..."
    if [ "${DRY_RUN:-0}" -eq 1 ]; then
        log_info "[DRY-RUN] cryptsetup luksFormat --type luks2 --cipher ${LUKS_CIPHER} --key-size ${LUKS_KEY_SIZE} --hash ${LUKS_HASH} --pbkdf ${LUKS_PBKDF} --batch-mode ${raw_part}"
        log_info "[DRY-RUN] cryptsetup open ${raw_part} ${mapper}"
        PART_ROOT="/dev/mapper/${mapper}"
        return 0
    fi

    _write_log "DISK_WRITE" "cryptsetup luksFormat --type luks2 ${raw_part}"
    printf '%s' "${passphrase}" | cryptsetup luksFormat \
        --type luks2 \
        --cipher "${LUKS_CIPHER}" \
        --key-size "${LUKS_KEY_SIZE}" \
        --hash "${LUKS_HASH}" \
        --pbkdf "${LUKS_PBKDF}" \
        --batch-mode \
        "${raw_part}" -

    _write_log "DISK_WRITE" "cryptsetup open ${raw_part} ${mapper}"
    printf '%s' "${passphrase}" | cryptsetup open "${raw_part}" "${mapper}" -

    ACTIVE_LUKS_MAPPER="${mapper}"
    PART_ROOT="/dev/mapper/${mapper}"
    log_ok "Volume LUKS2 aberto em ${PART_ROOT}."
}

crypto_write_crypttab() {
    local mount_root="${1:-${MOUNT_ROOT}}"
    local raw_part="${2:-${PART_ROOT_RAW}}"
    local mapper="${3:-${LUKS_MAPPER_NAME:-onix_crypt}}"
    local luks_uuid="${4:-}"

    if [ -z "${luks_uuid}" ] && [ -n "${raw_part}" ] && command -v blkid >/dev/null 2>&1; then
        luks_uuid="$(blkid -s UUID -o value "${raw_part}" 2>/dev/null || true)"
    fi
    [ -n "${luks_uuid}" ] || die "Nao foi possivel obter UUID LUKS2 de ${raw_part}."

    mkdir -p "${mount_root}/etc"
    cat > "${mount_root}/etc/crypttab" <<EOF
# /etc/crypttab gerado automaticamente pelo instalador do Onix OS (LUKS2)
${mapper} UUID=${luks_uuid} none luks,discard
EOF
    chmod 600 "${mount_root}/etc/crypttab"
    log_ok "Arquivo /etc/crypttab configurado para ${mapper} (UUID=${luks_uuid})."
}

crypto_configure_initramfs() {
    local mount_root="${1:-${MOUNT_ROOT}}"
    mkdir -p "${mount_root}/etc/cryptsetup-initramfs"
    cat > "${mount_root}/etc/cryptsetup-initramfs/conf-hook" <<'EOF'
# Garante suporte LUKS2/cryptsetup embutido no initramfs do Onix OS
CRYPTSETUP=y
EOF
    log_info "Atualizando initramfs com suporte LUKS2 no chroot..."
    chroot "${mount_root}" /bin/bash -c "
        set -euo pipefail
        update-initramfs -u -k all
    "
    log_ok "Initramfs atualizado com suporte LUKS2."
}

secureboot_install_tpm_helper() {
    local mount_root="${1:-${MOUNT_ROOT}}"
    mkdir -p "${mount_root}/usr/local/sbin"
    cat > "${mount_root}/usr/local/sbin/onix-tpm2-enroll.sh" <<'EOF'
#!/usr/bin/env bash
# Helper do Onix OS para vincular volume LUKS2 ao TPM 2.0 (PCRs 0+2+7: firmware + Secure Boot).
# Uso: sudo /usr/local/sbin/onix-tpm2-enroll.sh /dev/sdX3

set -euo pipefail

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    echo "[ERRO] Execute como root." >&2
    exit 1
fi

TARGET_PART="${1:-}"
if [ -z "${TARGET_PART}" ] || [ ! -b "${TARGET_PART}" ]; then
    echo "Uso: sudo $0 <particao-luks2>" >&2
    exit 1
fi

if ! command -v systemd-cryptenroll >/dev/null 2>&1; then
    echo "[ERRO] systemd-cryptenroll nao encontrado (instale systemd + tpm2-tss)." >&2
    exit 1
fi

if [ ! -e /dev/tpmrm0 ] && [ ! -e /dev/tpm0 ]; then
    echo "[ERRO] Dispositivo TPM 2.0 (/dev/tpmrm0) nao detectado neste hardware." >&2
    exit 1
fi

echo "[INFO] Vinculando ${TARGET_PART} ao TPM 2.0 (PCRs 0+2+7)..."
systemd-cryptenroll --tpm2-device=auto --tpm2-pcrs=0+2+7 "${TARGET_PART}"
echo "[OK] Chave TPM 2.0 registrada. Atualize o initramfs com: update-initramfs -u -k all"
EOF
    chmod 755 "${mount_root}/usr/local/sbin/onix-tpm2-enroll.sh"
    log_ok "Helper TPM 2.0 instalado em /usr/local/sbin/onix-tpm2-enroll.sh."
}

bootloader_build_cmdline() {
    local harden_kernel="${1:-1}"
    local base="console=tty0 console=ttyS0,115200n8"
    if [ "${harden_kernel}" -eq 1 ]; then
        printf '%s %s\n' "${base}" "${KERNEL_HARDENING_CMDLINE}"
    else
        printf '%s\n' "${base}"
    fi
}
