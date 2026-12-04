#!/usr/bin/env bash
# Travas de seguranca obrigatorias (secao 8).
# Toda gravacao em disco so pode ocorrer apos passar por TODAS as travas.

set -euo pipefail

safety_require_root() {
    if [ "${EUID:-$(id -u)}" -ne 0 ]; then
        die "Trava de seguranca: execute o instalador como root (EUID=0)."
    fi
}

safety_require_disk_arg() {
    local disk="${1:-}"
    if [ -z "${disk}" ]; then
        die "Trava de seguranca: --disk e OBRIGATORIO. Nenhum disco padrao e assumido."
    fi
    if [ ! -b "${disk}" ]; then
        die "Trava de seguranca: '${disk}' nao e um dispositivo de bloco valido."
    fi
}

# Retorna o dispositivo de bloco pai de uma particao ou o proprio dispositivo
_resolve_base_disk() {
    local dev="$1"
    local real
    real="$(readlink -f "${dev}" 2>/dev/null || printf '%s' "${dev}")"
    if command -v lsblk >/dev/null 2>&1; then
        local pk
        pk="$(lsblk -ndo PKNAME "${real}" 2>/dev/null | head -n 1 || true)"
        if [ -n "${pk}" ]; then
            printf '/dev/%s\n' "${pk}"
            return 0
        fi
    fi
    # Fallback deterministico por nome
    printf '%s\n' "${real}" | sed -E 's/p?[0-9]+$//'
}

safety_refuse_root_disk() {
    local target_disk="$1"
    local target_real
    target_real="$(readlink -f "${target_disk}" 2>/dev/null || printf '%s' "${target_disk}")"

    local root_src=""
    if command -v findmnt >/dev/null 2>&1; then
        root_src="$(findmnt -n -o SOURCE / 2>/dev/null || true)"
    fi
    if [ -z "${root_src}" ] && [ -r /proc/mounts ]; then
        root_src="$(awk '$2 == "/" {print $1; exit}' /proc/mounts || true)"
    fi

    if [ -n "${root_src}" ] && [[ "${root_src}" == /dev/* ]]; then
        local root_base
        root_base="$(_resolve_base_disk "${root_src}")"
        if [ "${target_real}" = "${root_base}" ] || [ "${target_real}" = "${root_src}" ]; then
            die "Trava de seguranca: '${target_disk}' e o disco raiz do sistema em execucao (${root_src}). Abortado."
        fi
    fi
}

safety_refuse_mounted_or_swap() {
    local target_disk="$1"
    local target_real
    target_real="$(readlink -f "${target_disk}" 2>/dev/null || printf '%s' "${target_disk}")"

    if [ -r /proc/mounts ]; then
        local mounted
        mounted="$(awk -v d="${target_real}" '$1 == d || index($1, d) == 1 {print $1 " -> " $2}' /proc/mounts || true)"
        if [ -n "${mounted}" ]; then
            die "Trava de seguranca: particoes montadas em ${target_disk}:\n${mounted}"
        fi
    fi

    if [ -r /proc/swaps ]; then
        local swaps
        swaps="$(awk -v d="${target_real}" 'NR > 1 && ($1 == d || index($1, d) == 1) {print $1}' /proc/swaps || true)"
        if [ -n "${swaps}" ]; then
            die "Trava de seguranca: swap ativo em ${target_disk}: ${swaps}"
        fi
    fi
}

safety_disk_identity() {
    local target_disk="$1"
    local ident=""
    if command -v lsblk >/dev/null 2>&1; then
        ident="$(lsblk --nodeps -no MODEL,SERIAL "${target_disk}" 2>/dev/null | xargs || true)"
    fi
    if [ -z "${ident}" ]; then
        ident="$(basename "${target_disk}")"
    fi
    printf '%s\n' "${ident}"
}

safety_show_destruction_warning() {
    local target_disk="$1"
    echo "============================================================"
    echo " ATENCAO: AS PARTICOES ABAIXO EM ${target_disk} SERAO DESTRUIDAS"
    echo "============================================================"
    if command -v lsblk >/dev/null 2>&1; then
        lsblk -o NAME,SIZE,FSTYPE,LABEL,MOUNTPOINT "${target_disk}" || true
    else
        echo "  (lsblk indisponivel; todo o disco ${target_disk} sera sobrescrito)"
    fi
    echo "============================================================"
}

safety_confirm_or_abort() {
    local target_disk="$1"
    local auto_yes="${2:-0}"
    local dry_run="${3:-0}"

    if [ "${dry_run}" -eq 1 ]; then
        log_info "[DRY-RUN] Confirmacao ignorada: nenhum byte sera escrito."
        return 0
    fi

    if [ "${auto_yes}" -eq 1 ]; then
        log_warn "Modo automatizado (--yes): confirmacao interativa ignorada para ${target_disk}."
        return 0
    fi

    local expected
    expected="$(safety_disk_identity "${target_disk}")"
    echo "Para confirmar a destruicao total de ${target_disk}, digite exatamente:"
    echo "  ${expected}"
    printf '> '
    local typed=""
    IFS= read -r typed || die "Confirmacao interrompida. Abortado."
    if [ "${typed}" != "${expected}" ]; then
        die "Confirmacao nao confere ('${typed}' != '${expected}'). Nenhuma alteracao feita."
    fi
    log_ok "Confirmacao validada para ${target_disk} (${expected})."
}

safety_validate_all() {
    local target_disk="${1:-}"
    local dry_run="${2:-0}"

    safety_require_disk_arg "${target_disk}"
    if [ "${dry_run}" -eq 0 ]; then
        safety_require_root
    fi
    safety_refuse_root_disk "${target_disk}"
    safety_refuse_mounted_or_swap "${target_disk}"
    log_ok "Travas de seguranca aprovadas para ${target_disk}."
}
