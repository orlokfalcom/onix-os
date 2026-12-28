#!/usr/bin/env bash
# Orquestrador do instalador do Onix OS (secao 6).
# Uso:
#   sudo ./onix-install.sh --disk /dev/sdX [--dry-run] [--yes] [--no-swap]
#                          [--tz America/Sao_Paulo] [--password-onix <senha>]
#                          [--hostname onix-os] [--onix-src <dir>] [--firmware]
#                          [--preserve-onix]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Carrega configuracao deterministica e bibliotecas
# shellcheck source=install.conf
source "${SCRIPT_DIR}/install.conf"
# shellcheck source=lib/common.sh
source "${SCRIPT_DIR}/lib/common.sh"
# shellcheck source=lib/safety.sh
source "${SCRIPT_DIR}/lib/safety.sh"
# shellcheck source=lib/sizing.sh
source "${SCRIPT_DIR}/lib/sizing.sh"
# shellcheck source=lib/partition.sh
source "${SCRIPT_DIR}/lib/partition.sh"
# shellcheck source=lib/base_system.sh
source "${SCRIPT_DIR}/lib/base_system.sh"
# shellcheck source=lib/onix_layer.sh
source "${SCRIPT_DIR}/lib/onix_layer.sh"
# shellcheck source=lib/bootloader.sh
source "${SCRIPT_DIR}/lib/bootloader.sh"
# shellcheck source=lib/dualboot.sh
source "${SCRIPT_DIR}/lib/dualboot.sh"
# shellcheck source=lib/crypto_boot.sh
source "${SCRIPT_DIR}/lib/crypto_boot.sh"
# shellcheck source=lib/network_setup.sh
source "${SCRIPT_DIR}/lib/network_setup.sh"
# shellcheck source=lib/wizard.sh
source "${SCRIPT_DIR}/lib/wizard.sh"

# Variaveis de CLI
DISK=""
DUAL_BOOT=0
ROOT_PART=""
EFI_PART=""
SWAP_PART=""
ONIX_PART=""
WINDOWS_RTC=0
FORCE_FORMAT_ROOT=0
DRY_RUN=0
CHECK_ENV=0
INTERACTIVE_MODE=0
ANSWER_FILE=""
EXPORT_ANSWER_FILE=""
AUTO_YES=0
NO_SWAP=0
ENABLE_ZRAM=0
PRESERVE_ONIX=0
INCLUDE_FIRMWARE=0
BLUE_TEAM=0
ENCRYPT_ROOT=0
LUKS_PASSPHRASE=""
SECURE_BOOT=0
HARDEN_KERNEL=1
BIOS_MODE=0
TIMEZONE="${TIMEZONE_DEFAULT}"
HOSTNAME_VAL="${HOSTNAME_DEFAULT}"
PASSWORD_ONIX=""
SSH_PUBKEY_FILE=""
STATIC_IP=""
STATIC_GATEWAY=""
STATIC_DNS=""
HTTP_PROXY_URL=""
ONIX_SRC=""
INSTALL_START_TS=0

usage() {
    cat <<EOF
Uso:
  Disco dedicado: sudo ./onix-install.sh --disk /dev/sdX [opcoes]
  Dual-Boot:      sudo ./onix-install.sh --dual-boot --root-part /dev/sdX5 [--efi-part /dev/sdX1] [opcoes]

Modo disco dedicado:
  --disk <dev>            Disco alvo (ex.: /dev/sdb, /dev/nvme0n1, /dev/loop0)

Modo segundo sistema operacional (Dual-Boot Windows / Linux):
  --dual-boot             Instala sem apagar Windows ou outras distros Linux
  --root-part <dev>       Particao destino do Onix OS (sera formatada ext4)
  --efi-part <dev>        Particao EFI existente (montada SEM formatar; obrigatoria em UEFI)
  --swap-part <dev>       Particao swap existente (opcional)
  --onix-part <dev>       Particao dedicada para /var/onix (opcional)
  --windows-rtc           Configura RTC em hora local para compatibilidade com Windows
  --force-format-root     Permite formatar --root-part mesmo se contiver NTFS

Opcoes gerais:
  --interactive           Abre assistente guiado passo a passo (ideal para instalacao manual)
  --answer-file <arq>     Instalacao declarativa/unattended via arquivo CHAVE=VALOR seguro
  --export-answer <arq>   Exporta a configuracao atual (sem senhas) para reutilizacao
  --check-env             Diagnostico somente leitura do ambiente live (ferramentas/UEFI/rede)
  --dry-run               Executa fases 0 e 1 (plano) sem tocar no disco
  --yes                   Modo automatizado/VM (dispensa confirmacao digitada)
  --no-swap               Nao cria particao SWAP (modo disco dedicado)
  --zram                  Ativa swap comprimido em RAM (zram-tools/zstd, ideal para SSD/NVMe)
  --preserve-onix         Reinstala EFI/ROOT preservando a particao /var/onix
  --tz <timezone>         Timezone (padrao: ${TIMEZONE_DEFAULT})
  --hostname <nome>       Hostname (padrao: ${HOSTNAME_DEFAULT})
  --password-onix <senha> Define senha do usuario '${ONIX_USER}'
  --ssh-key <arquivo.pub> Habilita OpenSSH endurecido (apenas chave publica, sem senha/root)
  --static-ip <CIDR>      IPv4 estatico (ex.: 192.168.1.50/24; padrao: DHCP)
  --gateway <IPv4>        Gateway padrao para --static-ip
  --dns <IP1,IP2>         Servidores DNS para --static-ip (DNS-over-TLS ativo por padrao)
  --proxy <url>           Proxy HTTP/HTTPS para debootstrap e apt no chroot
  --onix-src <dir>        Diretorio do projeto Onix OS (main.py + onixos/)
  --firmware              Instala pacotes firmware-linux (hardware real)
  --blue-team             Pre-instala defesa ativa (ufw, fail2ban, lynis, apparmor)
  --encrypt               Criptografa particao ROOT com LUKS2 (AES-XTS-512 + Argon2id)
  --luks-passphrase <p>   Passphrase LUKS2 para modo nao-interativo (min. 8 chars)
  --secure-boot           Habilita cadeia UEFI Secure Boot assinada (shim-signed + GRUB)
  --no-kernel-hardening   Desativa parametros avancados KSPP/LSM na linha de boot do GRUB
  --bios                  Usa bootloader BIOS/Legacy (GRUB i386-pc)
  --log <arquivo>         Caminho do log (padrao: ${INSTALL_LOG})
  -h, --help              Mostra esta ajuda
EOF
}

parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --disk)
                [ $# -ge 2 ] || die "--disk exige um argumento."
                DISK="$2"
                shift 2
                ;;
            --dual-boot)
                DUAL_BOOT=1
                shift
                ;;
            --root-part)
                [ $# -ge 2 ] || die "--root-part exige um argumento."
                ROOT_PART="$2"
                shift 2
                ;;
            --efi-part)
                [ $# -ge 2 ] || die "--efi-part exige um argumento."
                EFI_PART="$2"
                shift 2
                ;;
            --swap-part)
                [ $# -ge 2 ] || die "--swap-part exige um argumento."
                SWAP_PART="$2"
                shift 2
                ;;
            --onix-part)
                [ $# -ge 2 ] || die "--onix-part exige um argumento."
                ONIX_PART="$2"
                shift 2
                ;;
            --windows-rtc)
                WINDOWS_RTC=1
                shift
                ;;
            --force-format-root)
                FORCE_FORMAT_ROOT=1
                shift
                ;;
            --check-env)
                CHECK_ENV=1
                shift
                ;;
            --interactive)
                INTERACTIVE_MODE=1
                shift
                ;;
            --answer-file)
                [ $# -ge 2 ] || die "--answer-file exige um argumento."
                ANSWER_FILE="$2"
                answerfile_load "${ANSWER_FILE}"
                shift 2
                ;;
            --export-answer)
                [ $# -ge 2 ] || die "--export-answer exige um argumento."
                EXPORT_ANSWER_FILE="$2"
                shift 2
                ;;
            --dry-run)
                DRY_RUN=1
                shift
                ;;
            --yes)
                AUTO_YES=1
                shift
                ;;
            --no-swap)
                NO_SWAP=1
                shift
                ;;
            --zram)
                ENABLE_ZRAM=1
                shift
                ;;
            --preserve-onix)
                PRESERVE_ONIX=1
                shift
                ;;
            --tz)
                [ $# -ge 2 ] || die "--tz exige um argumento."
                TIMEZONE="$2"
                shift 2
                ;;
            --hostname)
                [ $# -ge 2 ] || die "--hostname exige um argumento."
                HOSTNAME_VAL="$2"
                shift 2
                ;;
            --password-onix)
                [ $# -ge 2 ] || die "--password-onix exige um argumento."
                PASSWORD_ONIX="$2"
                shift 2
                ;;
            --ssh-key)
                [ $# -ge 2 ] || die "--ssh-key exige um argumento."
                SSH_PUBKEY_FILE="$2"
                shift 2
                ;;
            --static-ip)
                [ $# -ge 2 ] || die "--static-ip exige um argumento."
                STATIC_IP="$2"
                shift 2
                ;;
            --gateway)
                [ $# -ge 2 ] || die "--gateway exige um argumento."
                STATIC_GATEWAY="$2"
                shift 2
                ;;
            --dns)
                [ $# -ge 2 ] || die "--dns exige um argumento."
                STATIC_DNS="$2"
                shift 2
                ;;
            --proxy)
                [ $# -ge 2 ] || die "--proxy exige um argumento."
                HTTP_PROXY_URL="$2"
                export http_proxy="${HTTP_PROXY_URL}" https_proxy="${HTTP_PROXY_URL}"
                shift 2
                ;;
            --onix-src)
                [ $# -ge 2 ] || die "--onix-src exige um argumento."
                ONIX_SRC="$2"
                shift 2
                ;;
            --firmware)
                INCLUDE_FIRMWARE=1
                shift
                ;;
            --blue-team)
                BLUE_TEAM=1
                shift
                ;;
            --log)
                [ $# -ge 2 ] || die "--log exige um argumento."
                INSTALL_LOG="$2"
                shift 2
                ;;
            --encrypt)
                ENCRYPT_ROOT=1
                shift
                ;;
            --luks-passphrase)
                [ $# -ge 2 ] || die "--luks-passphrase exige um argumento."
                LUKS_PASSPHRASE="$2"
                shift 2
                ;;
            --secure-boot)
                SECURE_BOOT=1
                shift
                ;;
            --no-kernel-hardening)
                HARDEN_KERNEL=0
                shift
                ;;
            --bios)
                BIOS_MODE=1
                shift
                ;;
            -h|--help)
                usage
                exit 0
                ;;
            *)
                die "Argumento desconhecido: $1 (use --help)"
                ;;
        esac
    done
}

detect_onix_src() {
    if [ -n "${ONIX_SRC}" ]; then
        return 0
    fi
    if [ -f "./main.py" ] && [ -d "./onixos" ]; then
        ONIX_SRC="$(pwd)"
    elif [ -f "${SCRIPT_DIR}/../main.py" ] && [ -d "${SCRIPT_DIR}/../onixos" ]; then
        ONIX_SRC="$(cd "${SCRIPT_DIR}/.." && pwd)"
    else
        die "Projeto Onix OS nao encontrado. Informe via --onix-src <diretorio>."
    fi
}

check_live_env() {
    echo "=== Diagnostico do ambiente live (Onix Installer v${INSTALLER_VERSION}) ==="
    echo "  Firmware  : $([ -d /sys/firmware/efi ] && echo 'UEFI' || echo 'BIOS/nao-UEFI')"
    echo "  TPM 2.0   : $([ -e /dev/tpmrm0 ] && echo 'detectado (/dev/tpmrm0)' || echo 'nao detectado')"
    echo "  RAM       : $(sizing_detect_ram_mib) MiB"
    local missing=0 cmd
    for cmd in sfdisk partprobe mkfs.vfat mkfs.ext4 mkswap blkid debootstrap rsync mount umount chroot lsblk findmnt; do
        if command -v "${cmd}" >/dev/null 2>&1; then
            printf '  [OK]     %s\n' "${cmd}"
        else
            printf '  [FALTA]  %s\n' "${cmd}"
            missing=$((missing + 1))
        fi
    done
    for cmd in cryptsetup mokutil; do
        if command -v "${cmd}" >/dev/null 2>&1; then
            printf '  [OPT OK] %s\n' "${cmd}"
        else
            printf '  [OPT]    %s (necessario apenas para --encrypt / --secure-boot)\n' "${cmd}"
        fi
    done
    if [ "${missing}" -eq 0 ]; then
        log_ok "Todas as ferramentas obrigatorias estao presentes."
    else
        log_warn "${missing} ferramenta(s) ausente(s) neste ambiente."
    fi
}

# Fase 0: validacao + travas + calculo de particoes
phase_validate() {
    log_info "=== Fase 0: Validacao e travas de seguranca ==="
    detect_onix_src
    onix_layer_validate_src "${ONIX_SRC}"
    safety_validate_hostname "${HOSTNAME_VAL}"
    safety_validate_timezone "${TIMEZONE}"
    [ -n "${STATIC_IP}" ] && network_validate_cidr "${STATIC_IP}"
    [ -n "${STATIC_GATEWAY}" ] && network_validate_ipv4 "${STATIC_GATEWAY}"
    if [ -n "${SSH_PUBKEY_FILE}" ] && [ ! -r "${SSH_PUBKEY_FILE}" ]; then
        die "Chave publica SSH nao encontrada: ${SSH_PUBKEY_FILE}"
    fi
    crypto_validate_flags "${ENCRYPT_ROOT}" "${SECURE_BOOT}" "${BIOS_MODE}" "${DRY_RUN}"
    if [ "${ENCRYPT_ROOT}" -eq 1 ]; then
        crypto_resolve_passphrase "${LUKS_PASSPHRASE}" "${AUTO_YES}" "${DRY_RUN}"
    fi

    if [ "${DUAL_BOOT}" -eq 1 ]; then
        if [ "${DRY_RUN}" -eq 0 ]; then
            safety_require_root
        fi
        dualboot_validate_parts "${ROOT_PART}" "${EFI_PART}" "${BIOS_MODE}" "${FORCE_FORMAT_ROOT}"
    else
        safety_validate_all "${DISK}" "${DRY_RUN}" "${HOSTNAME_VAL}" "${TIMEZONE}"
    fi

    if [ "${DRY_RUN}" -eq 0 ]; then
        local cmd
        for cmd in mkfs.ext4 blkid debootstrap rsync mount umount chroot; do
            require_cmd "${cmd}"
        done
        if [ "${DUAL_BOOT}" -eq 0 ]; then
            for cmd in sfdisk partprobe mkfs.vfat mkswap; do
                require_cmd "${cmd}"
            done
        fi
        safety_check_mirror "${DEBIAN_MIRROR}"
    fi

    if [ "${DUAL_BOOT}" -eq 0 ]; then
        local disk_mib ram_mib
        disk_mib="$(sizing_detect_disk_mib "${DISK}")"
        ram_mib="$(sizing_detect_ram_mib)"
        sizing_compute "${disk_mib}" "${ram_mib}" "${NO_SWAP}" || exit 1
    fi
    log_ok "Fase 0 concluida (origem Onix: ${ONIX_SRC})."
}

# Fase 1: exibicao do plano e confirmacao
phase_plan() {
    log_info "=== Fase 1: Plano de instalacao ==="
    log_info "Seguranca de boot: LUKS2=$([ "${ENCRYPT_ROOT}" -eq 1 ] && echo 'ATIVO' || echo 'nao') | SecureBoot=$([ "${SECURE_BOOT}" -eq 1 ] && echo 'ATIVO' || echo 'nao') | KernelHardening=$([ "${HARDEN_KERNEL}" -eq 1 ] && echo 'ATIVO' || echo 'padrao')"
    if [ "${DUAL_BOOT}" -eq 1 ]; then
        dualboot_print_plan "${ROOT_PART}" "${EFI_PART}" "${SWAP_PART}" "${ONIX_PART}" "${BIOS_MODE}"
        safety_confirm_or_abort "${ROOT_PART}" "${AUTO_YES}" "${DRY_RUN}"
    else
        sizing_print_plan "${DISK}"
        if [ "${PRESERVE_ONIX}" -eq 0 ]; then
            safety_show_destruction_warning "${DISK}"
        else
            log_warn "Modo --preserve-onix: EFI e ROOT serao formatadas; ONIX sera preservada."
        fi
        safety_confirm_or_abort "${DISK}" "${AUTO_YES}" "${DRY_RUN}"
    fi
}

# Fase 2: particionamento e formatacao
phase_partition() {
    log_info "=== Fase 2: Particionamento e formatacao ==="
    if [ "${DUAL_BOOT}" -eq 1 ]; then
        dualboot_prepare_and_mount "${ROOT_PART}" "${EFI_PART}" "${SWAP_PART}" "${ONIX_PART}" "${PRESERVE_ONIX}"
    else
        partition_apply "${DISK}" "${PRESERVE_ONIX}"
    fi
}

# Fase 3: montagem
phase_mount() {
    log_info "=== Fase 3: Montagem das particoes ==="
    if [ "${DUAL_BOOT}" -eq 1 ]; then
        log_ok "Particoes dual-boot ja montadas em ${MOUNT_ROOT}."
    else
        partition_mount_all
    fi
}

# Fase 4: sistema base Debian
phase_base() {
    log_info "=== Fase 4: Sistema base Debian (${DEBIAN_SUITE}) ==="
    base_install "${HOSTNAME_VAL}" "${TIMEZONE}" "${INCLUDE_FIRMWARE}" "${DUAL_BOOT}" "${BIOS_MODE}" "${BLUE_TEAM}" "${ENCRYPT_ROOT}" "${SECURE_BOOT}"
    if [ "${WINDOWS_RTC}" -eq 1 ]; then
        dualboot_configure_windows_rtc
    fi
}

# Fase 5: camada Onix
phase_onix() {
    log_info "=== Fase 5: Camada Onix OS ==="
    onix_layer_install "${ONIX_SRC}" "${SCRIPT_DIR}/firstboot/onix-firstboot.sh" "${PASSWORD_ONIX}"
}

# Fase 6: bootloader GRUB
phase_boot() {
    log_info "=== Fase 6: Bootloader GRUB ==="
    bootloader_install "${DISK}" "${BIOS_MODE}" "${DUAL_BOOT}" "${SECURE_BOOT}" "${ENCRYPT_ROOT}" "${HARDEN_KERNEL}"
}

# Fase 7: desmontagem e resumo final
phase_finish() {
    log_info "=== Fase 7: Finalizacao ==="
    local uuid_root uuid_efi uuid_onix=""
    uuid_root="$(blkid -s UUID -o value "${PART_ROOT}" 2>/dev/null || echo "?")"
    uuid_efi="$(blkid -s UUID -o value "${PART_EFI}" 2>/dev/null || echo "?")"
    if [ -n "${PART_ONIX}" ]; then
        uuid_onix="$(blkid -s UUID -o value "${PART_ONIX}" 2>/dev/null || echo "?")"
    fi

    cleanup_mounts

    local target_label="${DISK:-${ROOT_PART}}"
    echo "============================================================"
    echo " Onix OS instalado com sucesso em ${target_label}!"
    echo "============================================================"
    echo "  Hostname : ${HOSTNAME_VAL}"
    echo "  Timezone : ${TIMEZONE}"
    echo "  Perfil   : ${PLAN_TIER}"
    echo "  LUKS2    : $([ "${ENCRYPT_ROOT}" -eq 1 ] && echo "ativo (/dev/mapper/${LUKS_MAPPER_NAME})" || echo 'desativado')"
    echo "  SecBoot  : $([ "${SECURE_BOOT}" -eq 1 ] && echo 'ativo (shim-signed + GRUB)' || echo 'desativado')"
    echo "  UUID EFI : ${uuid_efi}"
    echo "  UUID ROOT: ${uuid_root}"
    [ -n "${uuid_onix}" ] && echo "  UUID ONIX: ${uuid_onix} (/var/onix)"
    if [ -z "${PASSWORD_ONIX}" ]; then
        echo "  [AVISO]  Usuario '${ONIX_USER}' sem senha (login local). Defina com 'sudo passwd ${ONIX_USER}'."
    fi
    local total_s=$(( $(date +%s) - INSTALL_START_TS ))
    echo "  Duracao  : ${total_s}s"
    echo "  Log      : ${INSTALL_LOG}"
    echo "Proximo passo: remova a midia live e reinicie a maquina (UEFI)."
    echo "============================================================"
    log_ok "Instalacao concluida em ${total_s}s."
}

main() {
    parse_args "$@"
    if [ "${CHECK_ENV}" -eq 1 ]; then
        check_live_env
        exit 0
    fi
    if [ "${INTERACTIVE_MODE}" -eq 1 ]; then
        wizard_run
    fi
    if [ -n "${EXPORT_ANSWER_FILE}" ]; then
        answerfile_export "${EXPORT_ANSWER_FILE}"
        if [ -z "${DISK}" ] && [ -z "${ROOT_PART}" ]; then
            exit 0
        fi
    fi

    INSTALL_START_TS="$(date +%s)"
    register_cleanup_trap
    if [ "${DRY_RUN}" -eq 0 ]; then
        acquire_lock
    fi

    run_phase "phase_validate" phase_validate
    run_phase "phase_plan" phase_plan

    if [ "${DRY_RUN}" -eq 1 ]; then
        log_ok "[DRY-RUN] Simulacao concluida. Nenhum byte foi escrito em ${DISK}."
        exit 0
    fi

    run_phase "phase_partition" phase_partition
    run_phase "phase_mount" phase_mount
    run_phase "phase_base" phase_base
    run_phase "phase_onix" phase_onix
    run_phase "phase_boot" phase_boot
    run_phase "phase_finish" phase_finish
}

main "$@"
