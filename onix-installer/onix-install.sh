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

# Variaveis de CLI
DISK=""
DRY_RUN=0
CHECK_ENV=0
AUTO_YES=0
NO_SWAP=0
PRESERVE_ONIX=0
INCLUDE_FIRMWARE=0
ENCRYPT_ROOT=0
BIOS_MODE=0
TIMEZONE="${TIMEZONE_DEFAULT}"
HOSTNAME_VAL="${HOSTNAME_DEFAULT}"
PASSWORD_ONIX=""
ONIX_SRC=""
INSTALL_START_TS=0

usage() {
    cat <<EOF
Uso: sudo ./onix-install.sh --disk /dev/sdX [opcoes]

Obrigatorio:
  --disk <dev>            Disco alvo (ex.: /dev/sdb, /dev/nvme0n1, /dev/loop0)

Opcoes:
  --check-env             Diagnostico somente leitura do ambiente live (ferramentas/UEFI/rede)
  --dry-run               Executa fases 0 e 1 (plano) sem tocar no disco
  --yes                   Modo automatizado/VM (dispensa confirmacao digitada)
  --no-swap               Nao cria particao SWAP
  --preserve-onix         Reinstala EFI/ROOT preservando a particao /var/onix
  --tz <timezone>         Timezone (padrao: ${TIMEZONE_DEFAULT})
  --hostname <nome>       Hostname (padrao: ${HOSTNAME_DEFAULT})
  --password-onix <senha> Define senha do usuario '${ONIX_USER}'
  --onix-src <dir>        Diretorio do projeto Onix OS (main.py + onixos/)
  --firmware              Instala pacotes firmware-linux (hardware real)
  --log <arquivo>         Caminho do log (padrao: ${INSTALL_LOG})
  --encrypt               [Extensao futura] Criptografia LUKS
  --bios                  [Extensao futura] Boot BIOS/Legacy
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
            --check-env)
                CHECK_ENV=1
                shift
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
            --onix-src)
                [ $# -ge 2 ] || die "--onix-src exige um argumento."
                ONIX_SRC="$2"
                shift 2
                ;;
            --firmware)
                INCLUDE_FIRMWARE=1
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
    safety_validate_all "${DISK}" "${DRY_RUN}" "${HOSTNAME_VAL}" "${TIMEZONE}"

    if [ "${DRY_RUN}" -eq 0 ]; then
        local cmd
        for cmd in sfdisk partprobe mkfs.vfat mkfs.ext4 mkswap blkid debootstrap rsync mount umount chroot; do
            require_cmd "${cmd}"
        done
        safety_check_mirror "${DEBIAN_MIRROR}"
    fi

    local disk_mib ram_mib
    disk_mib="$(sizing_detect_disk_mib "${DISK}")"
    ram_mib="$(sizing_detect_ram_mib)"
    sizing_compute "${disk_mib}" "${ram_mib}" "${NO_SWAP}" || exit 1
    log_ok "Fase 0 concluida (origem Onix: ${ONIX_SRC})."
}

# Fase 1: exibicao do plano e confirmacao
phase_plan() {
    log_info "=== Fase 1: Plano de instalacao ==="
    sizing_print_plan "${DISK}"
    if [ "${PRESERVE_ONIX}" -eq 0 ]; then
        safety_show_destruction_warning "${DISK}"
    else
        log_warn "Modo --preserve-onix: EFI e ROOT serao formatadas; ONIX sera preservada."
    fi
    safety_confirm_or_abort "${DISK}" "${AUTO_YES}" "${DRY_RUN}"
}

# Fase 2: particionamento e formatacao
phase_partition() {
    log_info "=== Fase 2: Particionamento e formatacao ==="
    partition_apply "${DISK}" "${PRESERVE_ONIX}"
}

# Fase 3: montagem
phase_mount() {
    log_info "=== Fase 3: Montagem das particoes ==="
    partition_mount_all
}

# Fase 4: sistema base Debian
phase_base() {
    log_info "=== Fase 4: Sistema base Debian (${DEBIAN_SUITE}) ==="
    base_install "${HOSTNAME_VAL}" "${TIMEZONE}" "${INCLUDE_FIRMWARE}"
}

# Fase 5: camada Onix
phase_onix() {
    log_info "=== Fase 5: Camada Onix OS ==="
    onix_layer_install "${ONIX_SRC}" "${SCRIPT_DIR}/firstboot/onix-firstboot.sh" "${PASSWORD_ONIX}"
}

# Fase 6: bootloader GRUB
phase_boot() {
    log_info "=== Fase 6: Bootloader GRUB ==="
    bootloader_install "${DISK}" "${BIOS_MODE}"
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

    echo "============================================================"
    echo " Onix OS instalado com sucesso em ${DISK}!"
    echo "============================================================"
    echo "  Hostname : ${HOSTNAME_VAL}"
    echo "  Timezone : ${TIMEZONE}"
    echo "  Perfil   : ${PLAN_TIER}"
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
