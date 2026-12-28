#!/usr/bin/env bash
# Assistente interativo guiado (--interactive) e parser seguro de answer-file
# (--answer-file <conf>, sem eval/execucao arbitraria).

set -euo pipefail

# Carrega configuracoes declarativas de um answer-file (apenas chaves permitidas)
answerfile_load() {
    local file="$1"
    [ -r "${file}" ] || die "Answer-file nao encontrado ou ilegivel: ${file}"

    local lineno=0 raw line key val
    while IFS= read -r raw || [ -n "${raw}" ]; do
        lineno=$((lineno + 1))
        line="${raw%$'\r'}"
        line="${line#"${line%%[![:space:]]*}"}"
        [ -z "${line}" ] && continue
        [[ "${line}" == \#* ]] && continue
        if [[ "${line}" != *=* ]]; then
            die "Answer-file invalido (${file}:${lineno}): esperado CHAVE=VALOR"
        fi
        key="${line%%=*}"
        val="${line#*=}"
        key="${key%"${key##*[![:space:]]}"}"
        val="${val#"${val%%[![:space:]]*}"}"
        val="${val%"${val##*[![:space:]]}"}"
        # Remove aspas externas simples ou duplas
        if [[ "${val}" =~ ^\"(.*)\"$ ]] || [[ "${val}" =~ ^\'(.*)\'$ ]]; then
            val="${BASH_REMATCH[1]}"
        fi

        case "${key}" in
            DISK) DISK="${val}" ;;
            DUAL_BOOT) DUAL_BOOT="${val}" ;;
            ROOT_PART) ROOT_PART="${val}" ;;
            EFI_PART) EFI_PART="${val}" ;;
            SWAP_PART) SWAP_PART="${val}" ;;
            ONIX_PART) ONIX_PART="${val}" ;;
            WINDOWS_RTC) WINDOWS_RTC="${val}" ;;
            FORCE_FORMAT_ROOT) FORCE_FORMAT_ROOT="${val}" ;;
            NO_SWAP) NO_SWAP="${val}" ;;
            PRESERVE_ONIX) PRESERVE_ONIX="${val}" ;;
            INCLUDE_FIRMWARE) INCLUDE_FIRMWARE="${val}" ;;
            BLUE_TEAM) BLUE_TEAM="${val}" ;;
            ENCRYPT_ROOT) ENCRYPT_ROOT="${val}" ;;
            LUKS_PASSPHRASE) LUKS_PASSPHRASE="${val}" ;;
            SECURE_BOOT) SECURE_BOOT="${val}" ;;
            HARDEN_KERNEL) HARDEN_KERNEL="${val}" ;;
            BIOS_MODE) BIOS_MODE="${val}" ;;
            ENABLE_ZRAM) ENABLE_ZRAM="${val}" ;;
            TIMEZONE) TIMEZONE="${val}" ;;
            HOSTNAME) HOSTNAME_VAL="${val}" ;;
            PASSWORD_ONIX) PASSWORD_ONIX="${val}" ;;
            ONIX_SRC) ONIX_SRC="${val}" ;;
            SSH_PUBKEY_FILE) SSH_PUBKEY_FILE="${val}" ;;
            STATIC_IP) STATIC_IP="${val}" ;;
            STATIC_GATEWAY) STATIC_GATEWAY="${val}" ;;
            STATIC_DNS) STATIC_DNS="${val}" ;;
            HTTP_PROXY_URL) HTTP_PROXY_URL="${val}" ;;
            *)
                die "Answer-file (${file}:${lineno}): chave nao permitida '${key}'"
                ;;
        esac
    done < "${file}"

    log_ok "Answer-file carregado com seguranca: ${file}"
}

answerfile_export() {
    local out_file="$1"
    cat > "${out_file}" <<EOF
# Onix OS - Answer-file declarativo (sem senhas sensiveis)
# Uso: sudo ./onix-install.sh --answer-file ${out_file} [--dry-run]
DISK=${DISK}
DUAL_BOOT=${DUAL_BOOT}
ROOT_PART=${ROOT_PART}
EFI_PART=${EFI_PART}
SWAP_PART=${SWAP_PART}
ONIX_PART=${ONIX_PART}
WINDOWS_RTC=${WINDOWS_RTC}
NO_SWAP=${NO_SWAP}
PRESERVE_ONIX=${PRESERVE_ONIX}
INCLUDE_FIRMWARE=${INCLUDE_FIRMWARE}
BLUE_TEAM=${BLUE_TEAM}
ENCRYPT_ROOT=${ENCRYPT_ROOT}
SECURE_BOOT=${SECURE_BOOT}
HARDEN_KERNEL=${HARDEN_KERNEL}
BIOS_MODE=${BIOS_MODE}
ENABLE_ZRAM=${ENABLE_ZRAM}
TIMEZONE=${TIMEZONE}
HOSTNAME=${HOSTNAME_VAL}
SSH_PUBKEY_FILE=${SSH_PUBKEY_FILE}
STATIC_IP=${STATIC_IP}
STATIC_GATEWAY=${STATIC_GATEWAY}
STATIC_DNS=${STATIC_DNS}
HTTP_PROXY_URL=${HTTP_PROXY_URL}
EOF
    chmod 600 "${out_file}"
    log_ok "Answer-file exportado (sem senhas): ${out_file}"
}

_wiz_ask() {
    local prompt="$1"
    local default="$2"
    local ans=""
    printf '%s [%s]: ' "${prompt}" "${default}" >&2
    IFS= read -r ans || die "Assistente cancelado pelo usuario."
    if [ -z "${ans}" ]; then
        printf '%s\n' "${default}"
    else
        printf '%s\n' "${ans}"
    fi
}

_wiz_yesno() {
    local prompt="$1"
    local default="${2:-s}"
    local ans=""
    printf '%s (%s): ' "${prompt}" "$([ "${default}" = "s" ] && echo 'S/n' || echo 's/N')" >&2
    IFS= read -r ans || die "Assistente cancelado pelo usuario."
    ans="${ans:-${default}}"
    case "${ans}" in
        s|S|sim|SIM|y|Y|yes|YES) return 0 ;;
        *) return 1 ;;
    esac
}

wizard_run() {
    echo "============================================================"
    echo "  ONIX OS - Assistente Guiado de Instalacao (v${INSTALLER_VERSION})"
    echo "============================================================"
    echo "  Firmware detectado : $([ -d /sys/firmware/efi ] && echo 'UEFI' || echo 'BIOS/Legacy')"
    echo "  TPM 2.0            : $([ -e /dev/tpmrm0 ] && echo 'detectado' || echo 'ausente')"
    echo "  RAM disponivel     : $(sizing_detect_ram_mib) MiB"
    echo "------------------------------------------------------------"
    if command -v lsblk >/dev/null 2>&1; then
        echo "Discos e particoes disponiveis:"
        lsblk -o NAME,SIZE,TYPE,FSTYPE,MODEL,MOUNTPOINT || true
        echo "------------------------------------------------------------"
    fi

    local mode
    mode="$(_wiz_ask "Modo de instalacao (1=Disco Dedicado, 2=Dual-Boot Windows/Linux)" "1")"
    if [ "${mode}" = "2" ]; then
        DUAL_BOOT=1
        ROOT_PART="$(_wiz_ask "Particao destino ROOT (ex.: /dev/sda5)" "")"
        if [ -d /sys/firmware/efi ]; then
            EFI_PART="$(_wiz_ask "Particao EFI existente (ex.: /dev/sda1, NAO sera formatada)" "")"
        else
            BIOS_MODE=1
        fi
        if _wiz_yesno "Configurar relogio RTC em hora local (Windows Dual-Boot)?" "s"; then
            WINDOWS_RTC=1
        fi
    else
        DUAL_BOOT=0
        DISK="$(_wiz_ask "Disco alvo (ex.: /dev/sdb ou /dev/nvme0n1)" "")"
        if [ ! -d /sys/firmware/efi ] && _wiz_yesno "Usar modo BIOS/Legacy (GRUB MBR)?" "s"; then
            BIOS_MODE=1
        fi
    fi

    HOSTNAME_VAL="$(_wiz_ask "Hostname da maquina" "${HOSTNAME_VAL}")"
    TIMEZONE="$(_wiz_ask "Timezone" "${TIMEZONE}")"

    if _wiz_yesno "Ativar criptografia de disco LUKS2 (AES-XTS-512 + Argon2id)?" "s"; then
        ENCRYPT_ROOT=1
    fi
    if [ "${BIOS_MODE}" -eq 0 ] && _wiz_yesno "Ativar UEFI Secure Boot (shim-signed + GRUB assinado)?" "n"; then
        SECURE_BOOT=1
    fi
    if _wiz_yesno "Instalar defesa ativa Blue Team (UFW, Fail2Ban, Lynis, AppArmor)?" "s"; then
        BLUE_TEAM=1
    fi
    if _wiz_yesno "Ativar swap comprimido ZRAM (recomendado para SSD/NVMe)?" "s"; then
        ENABLE_ZRAM=1
    fi
    if _wiz_yesno "Incluir firmware-linux (drivers Wi-Fi/GPU hardware real)?" "n"; then
        INCLUDE_FIRMWARE=1
    fi
    if _wiz_yesno "Executar primeiro em modo simulacao (--dry-run, sem tocar no disco)?" "s"; then
        DRY_RUN=1
    fi
    echo "============================================================"
}
