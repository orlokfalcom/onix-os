#!/usr/bin/env bash
# Validador de testes unitarios (sintaxe, sizing, travas) e de instalacao em loop device.
# Uso:
#   ./tests/verify-install.sh --unit
#   sudo ./tests/verify-install.sh /dev/loopN [expected_parts] [marker_file]

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALLER_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

# shellcheck source=../install.conf
source "${INSTALLER_DIR}/install.conf"
# shellcheck source=../lib/common.sh
source "${INSTALLER_DIR}/lib/common.sh"
# shellcheck source=../lib/safety.sh
source "${INSTALLER_DIR}/lib/safety.sh"
# shellcheck source=../lib/sizing.sh
source "${INSTALLER_DIR}/lib/sizing.sh"
# shellcheck source=../lib/dualboot.sh
source "${INSTALLER_DIR}/lib/dualboot.sh"
# shellcheck source=../lib/onix_layer.sh
source "${INSTALLER_DIR}/lib/onix_layer.sh"
# shellcheck source=../lib/crypto_boot.sh
source "${INSTALLER_DIR}/lib/crypto_boot.sh"
# shellcheck source=../lib/network_setup.sh
source "${INSTALLER_DIR}/lib/network_setup.sh"
# shellcheck source=../lib/wizard.sh
source "${INSTALLER_DIR}/lib/wizard.sh"

FAILS=0

pass() {
    echo "[TEST] $1 -> OK"
}

fail() {
    echo "[TEST] $1 -> FALHOU ($2)" >&2
    FAILS=$((FAILS + 1))
}

run_unit_tests() {
    echo "=== 1. Validacao de sintaxe (bash -n) ==="
    local sh_file
    while IFS= read -r sh_file; do
        if bash -n "${sh_file}"; then
            pass "sintaxe $(basename "${sh_file}")"
        else
            fail "sintaxe ${sh_file}" "erro de sintaxe"
        fi
    done < <(find "${INSTALLER_DIR}" -name '*.sh' | sort)

    if command -v shellcheck >/dev/null 2>&1; then
        echo "=== 1b. Shellcheck ==="
        if shellcheck -x -e SC1091 "${INSTALLER_DIR}"/onix-install.sh "${INSTALLER_DIR}"/lib/*.sh "${INSTALLER_DIR}"/firstboot/*.sh "${INSTALLER_DIR}"/tests/*.sh; then
            pass "shellcheck"
        else
            fail "shellcheck" "avisos encontrados"
        fi
    fi

    echo "=== 2. Testes unitarios de sizing (escada de degradacao) ==="
    # 6 GiB -> deve recusar (< 7 GiB)
    if sizing_compute $((6 * 1024)) $((4 * 1024)) 0 2>/dev/null; then
        fail "sizing 6 GiB" "deveria recusar disco < 7 GiB"
    else
        pass "sizing 6 GiB recusado"
    fi

    # 8 GiB x RAM 2 GiB -> no-swap (EFI + ROOT)
    sizing_compute $((8 * 1024)) $((2 * 1024)) 0
    if [ "${PLAN_TIER}" = "no-swap" ] && [ "${PLAN_HAS_SWAP}" -eq 0 ] && [ "${PLAN_HAS_ONIX}" -eq 0 ]; then
        pass "sizing 8 GiB / 2 GiB RAM -> no-swap"
    else
        fail "sizing 8 GiB" "esperado no-swap, obtido ${PLAN_TIER}"
    fi

    # 16 GiB x RAM 8 GiB -> no-swap (< 22 GiB)
    sizing_compute $((16 * 1024)) $((8 * 1024)) 0
    if [ "${PLAN_TIER}" = "no-swap" ] && [ "${PLAN_HAS_SWAP}" -eq 0 ] && [ "${PLAN_HAS_ONIX}" -eq 0 ]; then
        pass "sizing 16 GiB / 8 GiB RAM -> no-swap"
    else
        fail "sizing 16 GiB" "esperado no-swap, obtido ${PLAN_TIER}"
    fi

    # 24 GiB x RAM 8 GiB -> no-onix (EFI + SWAP 4G + ROOT)
    sizing_compute $((24 * 1024)) $((8 * 1024)) 0
    if [ "${PLAN_TIER}" = "no-onix" ] && [ "${PLAN_SWAP_MIB}" -eq 4096 ] && [ "${PLAN_HAS_ONIX}" -eq 0 ]; then
        pass "sizing 24 GiB / 8 GiB RAM -> no-onix (swap cap 4 GiB)"
    else
        fail "sizing 24 GiB" "tier=${PLAN_TIER} swap=${PLAN_SWAP_MIB}"
    fi

    # 32 GiB x RAM 2 GiB -> no-onix (< 36 GiB, swap 2G)
    sizing_compute $((32 * 1024)) $((2 * 1024)) 0
    if [ "${PLAN_TIER}" = "no-onix" ] && [ "${PLAN_SWAP_MIB}" -eq 2048 ] && [ "${PLAN_HAS_ONIX}" -eq 0 ]; then
        pass "sizing 32 GiB / 2 GiB RAM -> no-onix (swap 2 GiB)"
    else
        fail "sizing 32 GiB" "tier=${PLAN_TIER} swap=${PLAN_SWAP_MIB}"
    fi

    # 64 GiB x RAM 32 GiB -> full (EFI 512M + SWAP 4G + ROOT 20G + ONIX restante)
    sizing_compute $((64 * 1024)) $((32 * 1024)) 0
    if [ "${PLAN_TIER}" = "full" ] && [ "${PLAN_SWAP_MIB}" -eq 4096 ] && [ "${PLAN_ROOT_MIB}" -eq 20480 ] && [ "${PLAN_HAS_ONIX}" -eq 1 ]; then
        pass "sizing 64 GiB / 32 GiB RAM -> full (4 particoes, swap cap 4 GiB)"
    else
        fail "sizing 64 GiB" "tier=${PLAN_TIER} swap=${PLAN_SWAP_MIB} root=${PLAN_ROOT_MIB} onix=${PLAN_ONIX_MIB}"
    fi

    # 64 GiB com --no-swap -> full sem swap
    sizing_compute $((64 * 1024)) $((8 * 1024)) 1
    if [ "${PLAN_TIER}" = "full" ] && [ "${PLAN_HAS_SWAP}" -eq 0 ] && [ "${PLAN_HAS_ONIX}" -eq 1 ]; then
        pass "sizing 64 GiB --no-swap -> full sem swap"
    else
        fail "sizing 64 GiB --no-swap" "tier=${PLAN_TIER} has_swap=${PLAN_HAS_SWAP}"
    fi

    # Script sfdisk gerado contem label gpt e particoes esperadas
    local sf
    sf="$(sizing_emit_sfdisk)"
    if printf '%s\n' "${sf}" | grep -q '^label: gpt$' && printf '%s\n' "${sf}" | grep -q 'name=ONIX'; then
        pass "sfdisk script deterministico"
    else
        fail "sfdisk script" "saida inesperada"
    fi

    echo "=== 3. Travas de seguranca, validadores e helpers ==="
    if "${INSTALLER_DIR}/onix-install.sh" --dry-run >/dev/null 2>&1; then
        fail "trava --disk obrigatorio" "aceitou execucao sem --disk"
    else
        pass "trava --disk obrigatorio"
    fi

    if (safety_validate_hostname "onix-os-01") 2>/dev/null; then
        pass "validacao hostname valido (RFC 1123)"
    else
        fail "validacao hostname valido" "recusou onix-os-01"
    fi

    if (safety_validate_hostname "invalido_com espaco!") 2>/dev/null; then
        fail "validacao hostname invalido" "aceitou hostname invalido"
    else
        pass "validacao hostname invalido recusado"
    fi

    if (safety_validate_timezone "America/Sao_Paulo") 2>/dev/null && ! (safety_validate_timezone "../etc/passwd") 2>/dev/null; then
        pass "validacao timezone (aceita valido, recusa traversal)"
    else
        fail "validacao timezone" "comportamento inesperado"
    fi

    if [ "$(part_dev /dev/sda 1)" = "/dev/sda1" ] \
        && [ "$(part_dev /dev/nvme0n1 3)" = "/dev/nvme0n1p3" ] \
        && [ "$(part_dev /dev/loop0 4)" = "/dev/loop0p4" ]; then
        pass "part_dev (SATA, NVMe, loop)"
    else
        fail "part_dev" "mapeamento incorreto"
    fi

    if "${INSTALLER_DIR}/onix-install.sh" --check-env >/dev/null 2>&1; then
        pass "diagnostico --check-env"
    else
        fail "diagnostico --check-env" "retornou erro"
    fi

    local lock_test="/tmp/onix-unit-lock-$$"
    rm -rf "${lock_test}"
    acquire_lock "${lock_test}"
    if (acquire_lock "${lock_test}") >/dev/null 2>&1; then
        fail "lock atomico concorrencia" "permitiu segundo lock simultaneo"
    else
        pass "lock atomico concorrencia"
    fi
    release_lock

    if retry_cmd 2 0 true >/dev/null 2>&1 && ! retry_cmd 2 0 false >/dev/null 2>&1; then
        pass "retry_cmd (sucesso e falha apos tentativas)"
    else
        fail "retry_cmd" "comportamento inesperado"
    fi

    if "${INSTALLER_DIR}/onix-install.sh" --dual-boot --dry-run >/dev/null 2>&1; then
        fail "trava --dual-boot sem --root-part" "aceitou execucao sem --root-part"
    else
        pass "trava --dual-boot exige --root-part"
    fi

    local tmp_grub="/tmp/onix-grub-test-$$"
    printf 'GRUB_TIMEOUT=2\n#GRUB_DISABLE_OS_PROBER=true\n' > "${tmp_grub}"
    dualboot_configure_grub_defaults "${tmp_grub}"
    if grep -q '^GRUB_TIMEOUT=8$' "${tmp_grub}" && grep -q '^GRUB_DISABLE_OS_PROBER=false$' "${tmp_grub}"; then
        pass "dualboot GRUB os-prober e timeout=8"
    else
        fail "dualboot GRUB config" "configuracao incorreta"
    fi
    rm -f "${tmp_grub}"

    local fw
    fw="$(dualboot_detect_firmware)"
    if [ "${fw}" = "uefi" ] || [ "${fw}" = "bios" ]; then
        pass "dualboot_detect_firmware (${fw})"
    else
        fail "dualboot_detect_firmware" "retorno inesperado: ${fw}"
    fi

    local orig_mnt="${MOUNT_ROOT}"
    MOUNT_ROOT="/tmp/onix-brand-test-$$"
    rm -rf "${MOUNT_ROOT}"
    mkdir -p "${MOUNT_ROOT}/etc"
    onix_layer_apply_branding >/dev/null
    if grep -q '^ID=onix$' "${MOUNT_ROOT}/etc/os-release" \
        && [ -f "${MOUNT_ROOT}/etc/motd" ] \
        && [ -f "${MOUNT_ROOT}/etc/onix/onix.conf" ] \
        && [ -x "${MOUNT_ROOT}/usr/local/bin/onix" ] \
        && [ -f "${MOUNT_ROOT}/etc/skel/.bashrc" ]; then
        pass "identidade Onix OS (os-release, MOTD, FHS, /usr/local/bin/onix)"
    else
        fail "identidade Onix OS" "arquivos de branding incompletos"
    fi
    rm -rf "${MOUNT_ROOT}"
    MOUNT_ROOT="${orig_mnt}"

    echo "=== 4. Testes unitarios LUKS2, Secure Boot e Kernel Hardening ==="
    if (crypto_validate_flags 0 1 1 1) 2>/dev/null; then
        fail "trava --secure-boot + --bios" "aceitou combinacao incompativel"
    else
        pass "trava --secure-boot incompativel com --bios"
    fi

    if (crypto_resolve_passphrase "curta" 1 0) 2>/dev/null; then
        fail "trava passphrase LUKS2 curta" "aceitou senha < 8 chars"
    else
        pass "trava passphrase LUKS2 minimo 8 caracteres"
    fi

    local cmdline_h cmdline_p
    cmdline_h="$(bootloader_build_cmdline 1)"
    cmdline_p="$(bootloader_build_cmdline 0)"
    if printf '%s' "${cmdline_h}" | grep -q 'init_on_alloc=1' \
        && printf '%s' "${cmdline_h}" | grep -q 'lsm=landlock' \
        && printf '%s' "${cmdline_h}" | grep -q 'lockdown=integrity' \
        && ! printf '%s' "${cmdline_p}" | grep -q 'init_on_alloc=1'; then
        pass "GRUB cmdline hardening KSPP/LSM"
    else
        fail "GRUB cmdline hardening" "parametros ausentes: ${cmdline_h}"
    fi

    local tmp_crypto="/tmp/onix-crypto-test-$$"
    rm -rf "${tmp_crypto}"
    mkdir -p "${tmp_crypto}"
    crypto_write_crypttab "${tmp_crypto}" "/dev/fake3" "onix_crypt" "11111111-2222-3333-4444-555555555555" >/dev/null
    secureboot_install_tpm_helper "${tmp_crypto}" >/dev/null
    if grep -q '^onix_crypt UUID=11111111-2222-3333-4444-555555555555 none luks,discard$' "${tmp_crypto}/etc/crypttab" \
        && [ -x "${tmp_crypto}/usr/local/sbin/onix-tpm2-enroll.sh" ] \
        && grep -q 'systemd-cryptenroll --tpm2-device=auto' "${tmp_crypto}/usr/local/sbin/onix-tpm2-enroll.sh"; then
        pass "LUKS2 /etc/crypttab e helper TPM 2.0"
    else
        fail "LUKS2 /etc/crypttab ou TPM 2.0" "arquivos gerados invalidos"
    fi
    rm -rf "${tmp_crypto}"

    echo "=== 5. Testes unitarios Answer-File, Rede Estatica/DoT, SSH endurecido e ZRAM ==="
    local tmp_inst="/tmp/onix-inst-enh-$$"
    rm -rf "${tmp_inst}"
    mkdir -p "${tmp_inst}"

    # Answer-file seguro (aceita chaves validas, recusa chave desconhecida)
    cat > "${tmp_inst}/valid.conf" <<'EOF'
# Config declarativa de teste
HOSTNAME=onix-fleet-01
TIMEZONE="UTC"
ENCRYPT_ROOT=1
SECURE_BOOT=1
ENABLE_ZRAM=1
BLUE_TEAM=1
EOF
    (
        DISK=""; DUAL_BOOT=0; ROOT_PART=""; EFI_PART=""; SWAP_PART=""; ONIX_PART=""
        WINDOWS_RTC=0; FORCE_FORMAT_ROOT=0; NO_SWAP=0; PRESERVE_ONIX=0; INCLUDE_FIRMWARE=0
        BLUE_TEAM=0; ENCRYPT_ROOT=0; LUKS_PASSPHRASE=""; SECURE_BOOT=0; HARDEN_KERNEL=1
        BIOS_MODE=0; ENABLE_ZRAM=0; TIMEZONE=""; HOSTNAME_VAL=""; PASSWORD_ONIX=""
        ONIX_SRC=""; SSH_PUBKEY_FILE=""; STATIC_IP=""; STATIC_GATEWAY=""; STATIC_DNS=""; HTTP_PROXY_URL=""
        answerfile_load "${tmp_inst}/valid.conf" >/dev/null
        [ "${HOSTNAME_VAL}" = "onix-fleet-01" ] && [ "${TIMEZONE}" = "UTC" ] && [ "${ENCRYPT_ROOT}" -eq 1 ] && [ "${ENABLE_ZRAM}" -eq 1 ]
    ) && pass "answerfile_load valido (CHAVE=VALOR sem eval)" || fail "answerfile_load valido" "parsing incorreto"

    printf 'EVIL_CMD=$(id)\n' > "${tmp_inst}/invalid.conf"
    if (answerfile_load "${tmp_inst}/invalid.conf") >/dev/null 2>&1; then
        fail "answerfile_load trava chave desconhecida" "aceitou chave nao permitida"
    else
        pass "answerfile_load recusa chaves nao permitidas"
    fi

    # Rede estatica + DNS-over-TLS + ZRAM
    network_write_config "${tmp_inst}/root" "10.0.0.50/24" "10.0.0.1" "1.1.1.1,9.9.9.9" 1 >/dev/null
    zram_configure "${tmp_inst}/root" >/dev/null
    if grep -q '^Address=10.0.0.50/24$' "${tmp_inst}/root/etc/systemd/network/20-wired.network" \
        && grep -q '^DNS=9.9.9.9$' "${tmp_inst}/root/etc/systemd/network/20-wired.network" \
        && grep -q '^DNSOverTLS=opportunistic$' "${tmp_inst}/root/etc/systemd/resolved.conf.d/99-onix-dot.conf" \
        && grep -q '^ALGO=zstd$' "${tmp_inst}/root/etc/default/zramswap"; then
        pass "rede estatica + DNS-over-TLS + ZRAM"
    else
        fail "rede estatica/DoT/ZRAM" "arquivos gerados invalidos"
    fi

    # SSH endurecido por chave publica
    printf 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKeyForOnixUnitTests onix@test\n' > "${tmp_inst}/id_test.pub"
    DRY_RUN=1 ssh_install_hardened_key "${tmp_inst}/root" "${tmp_inst}/id_test.pub" "onix" 1 >/dev/null
    if grep -q '^PermitRootLogin no$' "${tmp_inst}/root/etc/ssh/sshd_config.d/99-onix-hardening.conf" \
        && grep -q '^PasswordAuthentication no$' "${tmp_inst}/root/etc/ssh/sshd_config.d/99-onix-hardening.conf" \
        && grep -q '^ssh-ed25519 ' "${tmp_inst}/root/home/onix/.ssh/authorized_keys"; then
        pass "SSH endurecido por chave publica"
    else
        fail "SSH endurecido" "configuracao SSH incompleta"
    fi

    rm -rf "${tmp_inst}"

    if [ "${FAILS}" -gt 0 ]; then
        echo "UNIT TESTS FALHARAM (${FAILS} falha(s))" >&2
        exit 1
    fi
    echo "UNIT TESTS OK"
}

verify_loop_install() {
    local disk="$1"
    local expected_parts="${2:-4}"
    local marker_rel="${3:-}"
    local verify_mnt="/mnt/onix-verify"

    if [ "${EUID:-$(id -u)}" -ne 0 ]; then
        die "Execute como root para montar e verificar ${disk}."
    fi

    echo "=== Verificando instalacao em ${disk} (esperado: ${expected_parts} particoes) ==="
    local dump
    dump="$(sfdisk -d "${disk}")"
    local count
    count="$(printf '%s\n' "${dump}" | grep -c "^${disk}" || true)"
    if [ "${count}" -eq "${expected_parts}" ]; then
        pass "contagem de particoes (${count})"
    else
        fail "contagem de particoes" "esperado ${expected_parts}, encontrado ${count}"
    fi

    # Descobre particao ROOT pelo label
    local root_dev onix_dev
    root_dev="$(blkid -L ROOT 2>/dev/null || true)"
    onix_dev="$(blkid -L ONIX 2>/dev/null || true)"
    if [ -n "${root_dev}" ] && [ -b "${root_dev}" ]; then
        pass "particao ROOT detectada (${root_dev})"
    else
        fail "particao ROOT" "nao encontrada por label ROOT"
        exit 1
    fi

    mkdir -p "${verify_mnt}"
    trap 'umount -l "${verify_mnt}/var/onix" 2>/dev/null || true; umount -l "${verify_mnt}" 2>/dev/null || true' EXIT
    mount -o ro "${root_dev}" "${verify_mnt}"

    if [ -f "${verify_mnt}/opt/onixos/main.py" ]; then
        pass "/opt/onixos/main.py presente"
    else
        fail "/opt/onixos/main.py" "ausente"
    fi

    if [ -L "${verify_mnt}/etc/systemd/system/multi-user.target.wants/onix-os.service" ]; then
        pass "onix-os.service habilitado"
    else
        fail "onix-os.service" "nao habilitado"
    fi

    if [ -x "${verify_mnt}/usr/local/sbin/onix-firstboot.sh" ]; then
        pass "onix-firstboot.sh executavel"
    else
        fail "onix-firstboot.sh" "ausente ou sem permissao +x"
    fi

    if [ -f "${verify_mnt}/opt/onixos/.install.sha256" ]; then
        pass "manifesto SHA-256 .install.sha256 presente"
    else
        fail ".install.sha256" "ausente"
    fi

    local root_uuid
    root_uuid="$(blkid -s UUID -o value "${root_dev}")"
    if grep -q "UUID=${root_uuid}" "${verify_mnt}/etc/fstab"; then
        pass "fstab contem UUID correto do ROOT"
    else
        fail "fstab UUID" "UUID ${root_uuid} nao encontrado em /etc/fstab"
    fi

    if [ -n "${marker_rel}" ] && [ -n "${onix_dev}" ]; then
        mkdir -p "${verify_mnt}/var/onix"
        mount -o ro "${onix_dev}" "${verify_mnt}/var/onix"
        if [ -f "${verify_mnt}/var/onix/${marker_rel}" ]; then
            pass "marcador /var/onix/${marker_rel} preservado"
        else
            fail "preservacao /var/onix" "arquivo ${marker_rel} nao sobreviveu"
        fi
    fi

    if [ "${FAILS}" -gt 0 ]; then
        echo "VERIFY FALHOU (${FAILS} falha(s))" >&2
        exit 1
    fi
    echo "VERIFY OK"
}

if [ "${1:-}" = "--unit" ]; then
    run_unit_tests
    exit 0
fi

if [ $# -lt 1 ]; then
    echo "Uso: $0 --unit  OU  sudo $0 /dev/loopN [expected_parts] [marker_file]" >&2
    exit 1
fi

verify_loop_install "$@"
