#!/usr/bin/env bash
# Algoritmo de particionamento automatico e escada de degradacao (secao 5).
# Pode ser importado pelo instalador ou testado isoladamente (sizing_compute).

set -euo pipefail

# Defaults caso seja chamado diretamente em teste unitario sem install.conf
EFI_SIZE_MIB="${EFI_SIZE_MIB:-512}"
SWAP_MAX_MIB="${SWAP_MAX_MIB:-4096}"
ROOT_STANDARD_MIB="${ROOT_STANDARD_MIB:-20480}"
ONIX_MIN_MIB="${ONIX_MIN_MIB:-1024}"
TIER_FULL_MIN_MIB="${TIER_FULL_MIN_MIB:-36864}"
TIER_NO_ONIX_MIN_MIB="${TIER_NO_ONIX_MIN_MIB:-22528}"
TIER_MIN_DISK_MIB="${TIER_MIN_DISK_MIB:-7168}"

# Variaveis de saida preenchidas por sizing_compute:
PLAN_TIER=""
PLAN_DISK_MIB=0
PLAN_RAM_MIB=0
PLAN_EFI_MIB=0
PLAN_SWAP_MIB=0
PLAN_ROOT_MIB=0
PLAN_ONIX_MIB=0
PLAN_HAS_SWAP=0
PLAN_HAS_ONIX=0

sizing_detect_disk_mib() {
    local disk="$1"
    local bytes
    bytes="$(blockdev --getsize64 "${disk}")"
    printf '%s\n' $(( bytes / 1048576 ))
}

sizing_detect_ram_mib() {
    if [ -r /proc/meminfo ]; then
        local kb
        kb="$(awk '/^MemTotal:/ {print $2; exit}' /proc/meminfo)"
        printf '%s\n' $(( kb / 1024 ))
    else
        printf '2048\n'
    fi
}

# sizing_compute <disk_mib> <ram_mib> [no_swap:0|1]
sizing_compute() {
    local disk_mib="$1"
    local ram_mib="$2"
    local no_swap="${3:-0}"

    PLAN_DISK_MIB="${disk_mib}"
    PLAN_RAM_MIB="${ram_mib}"
    PLAN_EFI_MIB="${EFI_SIZE_MIB}"
    PLAN_SWAP_MIB=0
    PLAN_ROOT_MIB=0
    PLAN_ONIX_MIB=0
    PLAN_HAS_SWAP=0
    PLAN_HAS_ONIX=0

    if [ "${disk_mib}" -lt "${TIER_MIN_DISK_MIB}" ]; then
        echo "[ERRO] Disco muito pequeno: ${disk_mib} MiB (minimo obrigatorio: ${TIER_MIN_DISK_MIB} MiB / 7 GiB)." >&2
        return 1
    fi

    local desired_swap="${ram_mib}"
    if [ "${desired_swap}" -gt "${SWAP_MAX_MIB}" ]; then
        desired_swap="${SWAP_MAX_MIB}"
    fi
    if [ "${desired_swap}" -lt 512 ]; then
        desired_swap=512
    fi
    if [ "${no_swap}" -eq 1 ]; then
        desired_swap=0
    fi

    # Degrau 1: Padrao completo (>= 36 GiB) -> EFI + SWAP + ROOT(20G) + ONIX(resto)
    if [ "${disk_mib}" -ge "${TIER_FULL_MIN_MIB}" ]; then
        local rem=$(( disk_mib - PLAN_EFI_MIB - desired_swap - ROOT_STANDARD_MIB ))
        if [ "${rem}" -ge "${ONIX_MIN_MIB}" ]; then
            PLAN_TIER="full"
            PLAN_SWAP_MIB="${desired_swap}"
            PLAN_ROOT_MIB="${ROOT_STANDARD_MIB}"
            PLAN_ONIX_MIB="${rem}"
            [ "${PLAN_SWAP_MIB}" -gt 0 ] && PLAN_HAS_SWAP=1
            PLAN_HAS_ONIX=1
            return 0
        fi
    fi

    # Degrau 2: Sem /var/onix (>= 22 GiB) -> EFI + SWAP + ROOT(resto)
    if [ "${disk_mib}" -ge "${TIER_NO_ONIX_MIN_MIB}" ]; then
        PLAN_TIER="no-onix"
        PLAN_SWAP_MIB="${desired_swap}"
        PLAN_ROOT_MIB=$(( disk_mib - PLAN_EFI_MIB - PLAN_SWAP_MIB ))
        [ "${PLAN_SWAP_MIB}" -gt 0 ] && PLAN_HAS_SWAP=1
        PLAN_HAS_ONIX=0
        return 0
    fi

    # Degrau 3: Sem swap (>= 7 GiB) -> EFI + ROOT(resto)
    PLAN_TIER="no-swap"
    PLAN_SWAP_MIB=0
    PLAN_ROOT_MIB=$(( disk_mib - PLAN_EFI_MIB ))
    PLAN_HAS_SWAP=0
    PLAN_HAS_ONIX=0
    return 0
}

sizing_print_plan() {
    local disk="${1:-/dev/sdX}"
    echo "------------------------------------------------------------"
    echo " Plano de Particionamento Automatico (GPT / UEFI)"
    echo " Disco: ${disk} (${PLAN_DISK_MIB} MiB) | RAM: ${PLAN_RAM_MIB} MiB | Perfil: ${PLAN_TIER}"
    echo "------------------------------------------------------------"
    printf "  %-3s %-6s %-10s %-6s %s\n" "#" "Nome" "Montagem" "FS" "Tamanho"
    local idx=1
    printf "  %-3s %-6s %-10s %-6s %s MiB\n" "${idx}" "EFI" "/boot/efi" "vfat" "${PLAN_EFI_MIB}"
    idx=$((idx + 1))
    if [ "${PLAN_HAS_SWAP}" -eq 1 ]; then
        printf "  %-3s %-6s %-10s %-6s %s MiB\n" "${idx}" "SWAP" "swap" "swap" "${PLAN_SWAP_MIB}"
        idx=$((idx + 1))
    fi
    if [ "${PLAN_HAS_ONIX}" -eq 1 ]; then
        printf "  %-3s %-6s %-10s %-6s %s MiB\n" "${idx}" "ROOT" "/" "ext4" "${PLAN_ROOT_MIB}"
        idx=$((idx + 1))
        printf "  %-3s %-6s %-10s %-6s %s MiB (restante)\n" "${idx}" "ONIX" "/var/onix" "ext4" "${PLAN_ONIX_MIB}"
    else
        printf "  %-3s %-6s %-10s %-6s %s MiB (restante)\n" "${idx}" "ROOT" "/" "ext4" "${PLAN_ROOT_MIB}"
    fi
    echo "------------------------------------------------------------"
}

# Emite o script sfdisk deterministico correspondente ao plano calculado
sizing_emit_sfdisk() {
    echo "label: gpt"
    echo "unit: sectors"
    echo "name=EFI, size=${PLAN_EFI_MIB}MiB, type=uefi"
    if [ "${PLAN_HAS_SWAP}" -eq 1 ]; then
        echo "name=SWAP, size=${PLAN_SWAP_MIB}MiB, type=swap"
    fi
    if [ "${PLAN_HAS_ONIX}" -eq 1 ]; then
        echo "name=ROOT, size=${PLAN_ROOT_MIB}MiB, type=linux"
        echo "name=ONIX, type=linux"
    else
        echo "name=ROOT, type=linux"
    fi
}
