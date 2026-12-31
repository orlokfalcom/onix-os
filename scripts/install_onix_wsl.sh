#!/usr/bin/env bash
# Onix OS - Instalador WSL2 / WSLg v6.0.0 (All-Tools + C11/Rust FFI + Rollback + WSLg Start Menu)
#
# Recursos:
#   - Instala automaticamente TODAS as ferramentas necessarias: Python 3, GCC (C11 FFI),
#     Rust/Cargo (onix-guard-rs FFI), Node.js (Web HUD), Tkinter/WSLg, Bubblewrap (OS Jail)
#     e ferramentas do Ecossistema/SecOps (ripgrep, jq, age, yara, openssl, sqlite3, nmap, etc.)
#   - Clean-Upgrade com snapshot comprimido da versao anterior e rollback em 1 comando (onix-rollback)
#   - Integracao nativa no Menu Iniciar do Windows via WSLg (.desktop + icone SVG onixos.svg)
#   - RBAC (--role) + Dominio (--domain) + Cofre Criptografico (/var/onix/state/vault.json)
#   - Detecta gerenciador de pacotes (apt, dnf, pacman, zypper, apk)
#   - Compila modulo nativo C11 (Seccomp-BPF + Landlock ABI v6) e Rust FFI (libonix_guard.so)
#   - Comandos globais: onix, onix-desktop, onix-office, onix-web, onix-mcp, onix-amnesic,
#     onix-autostart, onix-update, onix-rollback, onix-uninstall
#   - Quality gate automatico (selftest + Web HUD + System Doctor + manifesto SHA-256)
#
# Uso dentro do WSL:
#   sudo bash scripts/install_onix_wsl.sh [opcoes] [diretorio_fonte]

set -euo pipefail

VERSION="7.0.0"
TARGET_DIR="/opt/onixos"
DATA_DIR="/var/onix"
CONF_DIR="/etc/onix"
ONIX_USER="${SUDO_USER:-onix}"
DOMAIN="work"
ROLE="operator"
AUTOSTART="desktop"
WITH_GUI=1
WITH_WEB=1
WITH_RUST=1
WITH_TOOLS=1
ENABLE_SYSTEMD=0
DRY_RUN=0
DO_UNINSTALL=0
DO_ROLLBACK=0
PURGE_DATA=0
CLEAN_STATE=0
CHECK_ONLY=0
JAIL_DIRS=""
SRC_DIR=""
PREV_VERSION="nenhuma"

usage() {
    cat <<EOF
Onix OS - Instalador WSL2 / WSLg v${VERSION}

Uso:
  sudo bash scripts/install_onix_wsl.sh [opcoes] [diretorio_fonte]

Opcoes:
  --src <dir>            Diretorio fonte do repositorio Onix OS
  --user <usuario>       Usuario Linux dono de /var/onix (padrao: SUDO_USER ou onix)
  --domain <dom>         Dominio Zero-Trust padrao: work | vault | untrusted | soc | gaming (padrao: work)
  --role <papel>         Papel RBAC padrao: viewer | auditor | operator | admin (padrao: operator)
  --autostart <modo>     Inicio direto ao abrir WSL: desktop | console | off (padrao: desktop)
  --jail <pastas>        Raizes de confinamento File Jail separadas por ':'
  --no-gui               Nao instala pacotes WSLg/tkinter (modo servidor headless)
  --no-web               Nao instala Node.js / launcher onix-web
  --with-rust            Compila tambem o motor nativo Rust FFI (ativo por padrao)
  --no-rust              Pula instalacao de rustc/cargo e compilacao Rust FFI
  --no-tools             Pula ferramentas extras do ecossistema (rg, jq, bwrap, yara, age, etc.)
  --enable-systemd       Ativa [boot] systemd=true em /etc/wsl.conf (com backup)
  --clean-state          Faz backup e reinicia tambem /var/onix/state (padrao: preserva auditoria)
  --rollback             Restaura a versao anterior arquivada em /var/onix/backups
  --check                Apenas diagnostica ambiente WSL (nao requer root)
  --dry-run              Mostra plano de instalacao sem modificar o sistema
  --uninstall            Remove /opt/onixos e launchers (preserva /var/onix)
  --purge                Usado com --uninstall: remove tambem /var/onix e /etc/onix
  -h, --help             Exibe esta ajuda
EOF
}

while [ $# -gt 0 ]; do
    case "$1" in
        --src)
            SRC_DIR="${2:-}"
            shift 2
            ;;
        --user)
            ONIX_USER="${2:-}"
            shift 2
            ;;
        --domain)
            DOMAIN="$(printf '%s' "${2:-work}" | tr '[:upper:]' '[:lower:]')"
            shift 2
            ;;
        --role)
            ROLE="$(printf '%s' "${2:-operator}" | tr '[:upper:]' '[:lower:]')"
            shift 2
            ;;
        --autostart)
            AUTOSTART="$(printf '%s' "${2:-desktop}" | tr '[:upper:]' '[:lower:]')"
            shift 2
            ;;
        --jail)
            JAIL_DIRS="${2:-}"
            shift 2
            ;;
        --no-gui)
            WITH_GUI=0
            shift
            ;;
        --no-web)
            WITH_WEB=0
            shift
            ;;
        --with-rust)
            WITH_RUST=1
            shift
            ;;
        --no-rust)
            WITH_RUST=0
            shift
            ;;
        --no-tools)
            WITH_TOOLS=0
            shift
            ;;
        --enable-systemd)
            ENABLE_SYSTEMD=1
            shift
            ;;
        --clean-state)
            CLEAN_STATE=1
            shift
            ;;
        --rollback)
            DO_ROLLBACK=1
            shift
            ;;
        --check)
            CHECK_ONLY=1
            shift
            ;;
        --dry-run)
            DRY_RUN=1
            shift
            ;;
        --uninstall)
            DO_UNINSTALL=1
            shift
            ;;
        --purge)
            PURGE_DATA=1
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        -*)
            echo "[ERRO] Opcao desconhecida: $1" >&2
            usage >&2
            exit 2
            ;;
        *)
            if [ -z "${SRC_DIR}" ]; then
                SRC_DIR="$1"
            else
                echo "[ERRO] Argumento extra inesperado: $1" >&2
                exit 2
            fi
            shift
            ;;
    esac
done

case "${DOMAIN}" in
    work|vault|untrusted|soc|gaming) ;;
    *)
        echo "[ERRO] Dominio invalido '${DOMAIN}'. Use: work, vault, untrusted, soc ou gaming." >&2
        exit 2
        ;;
esac

case "${ROLE}" in
    viewer|auditor|operator|admin) ;;
    *)
        echo "[ERRO] Papel RBAC invalido '${ROLE}'. Use: viewer, auditor, operator ou admin." >&2
        exit 2
        ;;
esac

case "${AUTOSTART}" in
    desktop|console|off) ;;
    *)
        echo "[ERRO] Modo --autostart invalido '${AUTOSTART}'. Use: desktop, console ou off." >&2
        exit 2
        ;;
esac

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -z "${SRC_DIR}" ]; then
    SRC_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
fi

detect_pkg_mgr() {
    if command -v apt-get >/dev/null 2>&1; then
        echo "apt"
    elif command -v dnf >/dev/null 2>&1; then
        echo "dnf"
    elif command -v pacman >/dev/null 2>&1; then
        echo "pacman"
    elif command -v zypper >/dev/null 2>&1; then
        echo "zypper"
    elif command -v apk >/dev/null 2>&1; then
        echo "apk"
    else
        echo "unknown"
    fi
}

is_wsl_env() {
    if [ -n "${WSL_DISTRO_NAME:-}" ] || [ -n "${WSL_INTEROP:-}" ]; then
        return 0
    fi
    if [ -r /proc/version ] && grep -qiE "microsoft|wsl" /proc/version 2>/dev/null; then
        return 0
    fi
    return 1
}

detect_wsl_version() {
    if [ -n "${WSL_INTEROP:-}" ] || [ -d /run/WSL ]; then
        echo "WSL2"
    elif is_wsl_env; then
        echo "WSL1"
    else
        echo "Linux-Nativo"
    fi
}

has_wslg() {
    if [ -d /mnt/wslg ] || [ -n "${WAYLAND_DISPLAY:-}" ] || [ -n "${DISPLAY:-}" ]; then
        return 0
    fi
    return 1
}

detect_installed_version() {
    if [ -r "${CONF_DIR}/onix.conf" ]; then
        local v
        v="$(awk -F= '/^ONIX_VERSION=/{print $2}' "${CONF_DIR}/onix.conf" 2>/dev/null | tail -n 1 || true)"
        if [ -n "${v}" ]; then
            echo "${v}"
            return
        fi
    fi
    if [ -d "${TARGET_DIR}" ] || [ -x /usr/local/bin/onix ]; then
        echo "legada"
        return
    fi
    echo "nenhuma"
}

run_diagnostics() {
    local pm wsl_ver pid1_comm wslg_st py_ver gcc_st node_st cargo_st inst_ver kali_st
    pm="$(detect_pkg_mgr)"
    wsl_ver="$(detect_wsl_version)"
    pid1_comm="$(cat /proc/1/comm 2>/dev/null || echo 'desconhecido')"
    wslg_st="$(has_wslg && echo 'ATIVO' || echo 'indisponivel')"
    py_ver="$(python3 --version 2>/dev/null || echo 'ausente')"
    gcc_st="$(command -v gcc >/dev/null 2>&1 && echo 'ok' || echo 'ausente')"
    node_st="$(node --version 2>/dev/null || echo 'ausente')"
    cargo_st="$(command -v cargo >/dev/null 2>&1 && echo 'ok' || echo 'ausente')"
    inst_ver="$(detect_installed_version)"
    kali_st="nao (compatibilidade Kali SecOps embutida)"
    if [ -r /etc/os-release ] && grep -qiE '^ID=kali|^NAME=.*Kali' /etc/os-release 2>/dev/null; then
        kali_st="SIM (kali-rolling | Win-KeX=$(command -v kex >/dev/null 2>&1 && echo OK || echo WSLg))"
    fi

    echo "============================================================"
    echo "  ONIX OS - Diagnostico de Ambiente WSL v${VERSION}"
    echo "============================================================"
    echo "  Ambiente        : ${wsl_ver} (distro=${WSL_DISTRO_NAME:-n/a})"
    echo "  Kali Linux      : ${kali_st}"
    echo "  Versao anterior : ${inst_ver} (sera removida antes da nova instalacao)"
    echo "  Gerenciador Pkg : ${pm}"
    echo "  PID 1 (init)    : ${pid1_comm}"
    echo "  WSLg / Display  : ${wslg_st} (DISPLAY=${DISPLAY:-vazio} WAYLAND=${WAYLAND_DISPLAY:-vazio})"
    echo "  Python 3        : ${py_ver}"
    echo "  GCC (C11 FFI)   : ${gcc_st}"
    echo "  Node.js (HUD)   : ${node_st}"
    echo "  Cargo (Rust)    : ${cargo_st}"
    echo "  Origem          : ${SRC_DIR}"
    echo "  Dominio / Papel : domain=${DOMAIN} | role=${ROLE}"
    echo "  Inicio direto   : ${AUTOSTART} (desktop=WSLg com fallback console)"
    echo "  GUI/Web/Rust/All: GUI=${WITH_GUI} WEB=${WITH_WEB} RUST=${WITH_RUST} TOOLS=${WITH_TOOLS} SYSTEMD=${ENABLE_SYSTEMD} CLEAN_STATE=${CLEAN_STATE}"
    echo "============================================================"
}

if [ "${CHECK_ONLY}" -eq 1 ]; then
    run_diagnostics
    exit 0
fi

if [ "${DRY_RUN}" -eq 1 ]; then
    run_diagnostics
    echo "[DRY-RUN] Plano de atualizacao limpa validado:"
    echo "  0. Parar servicos/processos antigos, fazer backup de /etc/onix e remover ${TARGET_DIR} + launchers antigos"
    echo "  1. Instalar TODAS as dependencias necessarias via $(detect_pkg_mgr) (python3, gcc, make, rsync, rust/cargo=${WITH_RUST}, GUI=${WITH_GUI}, WEB=${WITH_WEB}, SecOps/Sandbox/Tools=${WITH_TOOLS})"
    echo "  2. Instalar copia limpa de ${SRC_DIR} -> ${TARGET_DIR} (normalizando CRLF -> LF)"
    echo "  3. Compilar C11 Sandbox (libonix_sandbox.so) e Rust Guard FFI (libonix_guard.so) se habilitado (${WITH_RUST})"
    echo "  4. Criar ${CONF_DIR}/onix.json + mcp-clients.json (domain=${DOMAIN}) e estrutura ${DATA_DIR}/state (clean_state=${CLEAN_STATE})"
    echo "  5. Instalar launchers globais: onix, onix-desktop, onix-office, onix-web, onix-mcp, onix-amnesic, onix-autostart, onix-uninstall"
    echo "  6. Configurar inicio direto (${AUTOSTART}), hardening sysctl, systemd (${ENABLE_SYSTEMD}) e selftest"
    exit 0
fi

if [ "${EUID:-$(id -u)}" -ne 0 ]; then
    echo "[ERRO] Execute como root dentro do WSL (ex.: sudo bash scripts/install_onix_wsl.sh)." >&2
    exit 1
fi

if [ "${DO_UNINSTALL}" -eq 1 ]; then
    echo "=== Onix OS - Desinstalacao no WSL ==="
    if command -v systemctl >/dev/null 2>&1 && [ "$(cat /proc/1/comm 2>/dev/null || true)" = "systemd" ]; then
        systemctl disable --now onix-os.service >/dev/null 2>&1 || true
        rm -f /etc/systemd/system/onix-os.service
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    rm -rf "${TARGET_DIR}"
    rm -f /usr/local/bin/onix /usr/local/bin/onix-desktop /usr/local/bin/onix-office \
          /usr/local/bin/onix-web /usr/local/bin/onix-mcp /usr/local/bin/onix-amnesic \
          /usr/local/bin/onix-autostart /usr/local/bin/onix-update \
          /usr/local/bin/onix-rollback /usr/local/bin/onix-uninstall \
          /etc/sysctl.d/99-onix-hardening.conf /etc/profile.d/onix-motd.sh /etc/profile.d/onix-autostart.sh \
          /usr/share/applications/onix-desktop.desktop /usr/share/applications/onix-office.desktop \
          /usr/share/icons/hicolor/scalable/apps/onixos.svg
    if [ "${PURGE_DATA}" -eq 1 ]; then
        rm -rf "${DATA_DIR}" "${CONF_DIR}"
        echo "[OK] Onix OS e todos os dados/auditorias removidos (--purge)."
    else
        echo "[OK] Binarios do Onix OS removidos. Auditoria preservada em ${DATA_DIR}."
    fi
    exit 0
fi

if [ "${DO_ROLLBACK}" -eq 1 ]; then
    echo "=== Onix OS - Rollback Atomico no WSL ==="
    LATEST_ARC="$(find "${DATA_DIR}/backups" -maxdepth 1 -type f -name 'release-*.tar.gz' 2>/dev/null | sort | tail -n 1 || true)"
    if [ -z "${LATEST_ARC}" ] || [ ! -f "${LATEST_ARC}" ]; then
        echo "[ERRO] Nenhum arquivo de release anterior encontrado em ${DATA_DIR}/backups." >&2
        exit 1
    fi
    echo "[1/3] Restaurando snapshot: $(basename "${LATEST_ARC}")..."
    if command -v pkill >/dev/null 2>&1; then
        pkill -f "/opt/onixos/main.py" >/dev/null 2>&1 || true
        pkill -f "/opt/onixos/web-dashboard/server.mjs" >/dev/null 2>&1 || true
    fi
    rm -rf "${TARGET_DIR}"
    tar -xzf "${LATEST_ARC}" -C /
    echo "[2/3] Registrando rollback em install_history.jsonl..."
    mkdir -p "${DATA_DIR}/state"
    printf '{"ts_utc":"%s","action":"rollback","archive":"%s"}\n' \
        "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$(basename "${LATEST_ARC}")" \
        >> "${DATA_DIR}/state/install_history.jsonl"
    echo "[3/3] Validando saude pos-rollback (onix --doctor)..."
    /usr/local/bin/onix --doctor || true
    echo "[OK] Rollback concluido a partir de $(basename "${LATEST_ARC}")."
    exit 0
fi

if [ ! -f "${SRC_DIR}/main.py" ] || [ ! -d "${SRC_DIR}/onixos" ]; then
    echo "[ERRO] Origem invalida ('${SRC_DIR}'): main.py ou onixos/ nao encontrados." >&2
    exit 1
fi

install_optional_apt_pkgs() {
    local opt_pkgs=("$@")
    local avail=()
    local p
    for p in "${opt_pkgs[@]}"; do
        if apt-cache show "${p}" >/dev/null 2>&1; then
            avail+=("${p}")
        fi
    done
    if [ "${#avail[@]}" -gt 0 ]; then
        echo "      Instalando ferramentas do ecossistema/seguranca (${#avail[@]} pacotes): ${avail[*]}"
        apt-get install -y --no-install-recommends "${avail[@]}" >/dev/null || {
            for p in "${avail[@]}"; do
                apt-get install -y --no-install-recommends "${p}" >/dev/null 2>&1 || true
            done
        }
    fi
}

install_packages() {
    local pm="$1"
    echo "[1/8] Instalando TODAS as dependencias necessarias (${pm}) [GUI=${WITH_GUI}, WEB=${WITH_WEB}, RUST=${WITH_RUST}, TOOLS=${WITH_TOOLS}]..."
    case "${pm}" in
        apt)
            export DEBIAN_FRONTEND=noninteractive
            # Auto-cura caso uma instalacao anterior do apt/dpkg tenha sido interrompida
            dpkg --configure -a >/dev/null 2>&1 || true
            apt-get install -f -y --no-install-recommends >/dev/null 2>&1 || true
            apt-get update -qq
            local pkgs=(python3 gcc libc6-dev make rsync ca-certificates curl git openssl sqlite3 procps iproute2 file unzip zip)
            if [ "${WITH_GUI}" -eq 1 ]; then
                pkgs+=(python3-tk fonts-dejavu-core)
            fi
            if [ "${WITH_WEB}" -eq 1 ]; then
                pkgs+=(nodejs)
            fi
            apt-get install -y --no-install-recommends "${pkgs[@]}" >/dev/null
            if [ "${WITH_RUST}" -eq 1 ]; then
                echo "      Instalando toolchain Rust (rustc + cargo) para FFI nativo..."
                apt-get install -y --no-install-recommends rustc cargo >/dev/null || \
                    echo "      [AVISO] Falha ao instalar rustc/cargo via apt; continuando com C11 + Python stdlib."
            fi
            if [ "${WITH_TOOLS}" -eq 1 ]; then
                install_optional_apt_pkgs \
                    bubblewrap ripgrep jq fd-find bat fzf age yara nmap \
                    dnsutils libcap2-bin keyutils espeak-ng gnupg x11-xserver-utils
            fi
            ;;
        dnf)
            local pkgs=(python3 gcc glibc-devel make rsync ca-certificates curl git openssl sqlite procps-ng iproute file unzip zip)
            if [ "${WITH_GUI}" -eq 1 ]; then
                pkgs+=(python3-tkinter dejavu-sans-fonts)
            fi
            if [ "${WITH_WEB}" -eq 1 ]; then
                pkgs+=(nodejs)
            fi
            if [ "${WITH_RUST}" -eq 1 ]; then
                pkgs+=(rust cargo)
            fi
            dnf install -y -q "${pkgs[@]}" >/dev/null
            if [ "${WITH_TOOLS}" -eq 1 ]; then
                dnf install -y -q --skip-broken bubblewrap ripgrep jq fd-find bat fzf age yara nmap bind-utils keyutils espeak-ng gnupg2 >/dev/null 2>&1 || true
            fi
            ;;
        pacman)
            local pkgs=(python gcc make rsync ca-certificates curl git openssl sqlite procps-ng iproute2 file unzip zip)
            if [ "${WITH_GUI}" -eq 1 ]; then
                pkgs+=(tk ttf-dejavu)
            fi
            if [ "${WITH_WEB}" -eq 1 ]; then
                pkgs+=(nodejs)
            fi
            if [ "${WITH_RUST}" -eq 1 ]; then
                pkgs+=(rust)
            fi
            pacman -Sy --noconfirm --needed "${pkgs[@]}" >/dev/null
            if [ "${WITH_TOOLS}" -eq 1 ]; then
                pacman -S --noconfirm --needed bubblewrap ripgrep jq fd bat fzf age yara nmap keyutils espeak-ng gnupg >/dev/null 2>&1 || true
            fi
            ;;
        zypper)
            local pkgs=(python3 gcc glibc-devel make rsync ca-certificates curl git openssl sqlite3 procps iproute2 file unzip zip)
            if [ "${WITH_GUI}" -eq 1 ]; then
                pkgs+=(python3-tk dejavu-fonts)
            fi
            if [ "${WITH_WEB}" -eq 1 ]; then
                pkgs+=(nodejs)
            fi
            if [ "${WITH_RUST}" -eq 1 ]; then
                pkgs+=(rust cargo)
            fi
            zypper --non-interactive install -y "${pkgs[@]}" >/dev/null
            if [ "${WITH_TOOLS}" -eq 1 ]; then
                zypper --non-interactive install -y bubblewrap ripgrep jq fd bat fzf age yara nmap keyutils espeak-ng gpg2 >/dev/null 2>&1 || true
            fi
            ;;
        apk)
            local pkgs=(python3 gcc musl-dev make rsync ca-certificates bash curl git openssl sqlite procps iproute2 file unzip zip)
            if [ "${WITH_GUI}" -eq 1 ]; then
                pkgs+=(py3-tkinter font-dejavu)
            fi
            if [ "${WITH_WEB}" -eq 1 ]; then
                pkgs+=(nodejs)
            fi
            if [ "${WITH_RUST}" -eq 1 ]; then
                pkgs+=(rust cargo)
            fi
            apk add --no-cache "${pkgs[@]}" >/dev/null
            if [ "${WITH_TOOLS}" -eq 1 ]; then
                apk add --no-cache bubblewrap ripgrep jq fd bat fzf age yara nmap keyutils espeak-ng gnupg >/dev/null 2>&1 || true
            fi
            ;;
        *)
            echo "[AVISO] Gerenciador de pacotes nao reconhecido; verificando python3/gcc/node/cargo existentes..."
            ;;
    esac
    echo "      [OK] Ferramentas instaladas: python3=$(python3 --version 2>/dev/null || echo n/a) | gcc=$(command -v gcc >/dev/null && echo OK || echo n/a) | node=$(node --version 2>/dev/null || echo n/a) | cargo=$(cargo --version 2>/dev/null | awk '{print $2}' || echo n/a) | bwrap=$(command -v bwrap >/dev/null && echo OK || echo n/a)"
}

cleanup_previous_version() {
    PREV_VERSION="$(detect_installed_version)"
    if [ "${PREV_VERSION}" = "nenhuma" ] && [ ! -d "${TARGET_DIR}" ] && [ ! -e /usr/local/bin/onix ]; then
        echo "[0/8] Nenhuma versao anterior encontrada; iniciando instalacao limpa v${VERSION}..."
        return
    fi

    echo "[0/8] Versao anterior detectada (${PREV_VERSION}) -> removendo instalacao antiga antes de instalar v${VERSION}..."

    # 1. Para servico systemd e processos antigos executando em /opt/onixos
    if command -v systemctl >/dev/null 2>&1 && [ "$(cat /proc/1/comm 2>/dev/null || true)" = "systemd" ]; then
        systemctl stop onix-os.service >/dev/null 2>&1 || true
        systemctl disable onix-os.service >/dev/null 2>&1 || true
        rm -f /etc/systemd/system/onix-os.service
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    if command -v pkill >/dev/null 2>&1; then
        pkill -f "/opt/onixos/main.py" >/dev/null 2>&1 || true
        pkill -f "/opt/onixos/web-dashboard/server.mjs" >/dev/null 2>&1 || true
    fi

    # 2. Snapshot de rollback comprimido (/opt/onixos + /etc/onix) e backup (mantem ultimos 3)
    local ts bk_dir rel_arc
    ts="$(date -u +%Y%m%dT%H%M%SZ)"
    bk_dir="${DATA_DIR}/backups/prev-${PREV_VERSION}-${ts}"
    mkdir -p "${DATA_DIR}/backups"
    if [ -d "${TARGET_DIR}" ] && [ -d "${CONF_DIR}" ]; then
        rel_arc="${DATA_DIR}/backups/release-${PREV_VERSION}-${ts}.tar.gz"
        tar -czf "${rel_arc}" --exclude='__pycache__' --exclude='*.pyc' -C / opt/onixos etc/onix 2>/dev/null || true
        if [ -f "${rel_arc}" ]; then
            echo "      Snapshot de rollback salvo em ${rel_arc}"
        fi
    fi
    if [ -d "${CONF_DIR}" ]; then
        mkdir -p "${bk_dir}"
        cp -a "${CONF_DIR}/." "${bk_dir}/" 2>/dev/null || true
    fi
    if [ "${CLEAN_STATE}" -eq 1 ] && [ -d "${DATA_DIR}/state" ]; then
        mkdir -p "${bk_dir}"
        cp -a "${DATA_DIR}/state" "${bk_dir}/state" 2>/dev/null || true
        rm -rf "${DATA_DIR}/state"
        echo "      Estado anterior arquivado e reiniciado (--clean-state)."
    fi
    find "${DATA_DIR}/backups" -mindepth 1 -maxdepth 1 -type d | sort | head -n -5 | xargs -r rm -rf 2>/dev/null || true
    find "${DATA_DIR}/backups" -mindepth 1 -maxdepth 1 -type f -name 'release-*.tar.gz' | sort | head -n -3 | xargs -r rm -f 2>/dev/null || true

    # 3. Remove completamente binarios antigos, .so, caches __pycache__, launchers e hooks antigos
    rm -rf "${TARGET_DIR}"
    rm -f /usr/local/bin/onix /usr/local/bin/onix-desktop /usr/local/bin/onix-office \
          /usr/local/bin/onix-web /usr/local/bin/onix-mcp /usr/local/bin/onix-amnesic \
          /usr/local/bin/onix-autostart /usr/local/bin/onix-update \
          /usr/local/bin/onix-rollback /usr/local/bin/onix-uninstall \
          /etc/sysctl.d/99-onix-hardening.conf /etc/profile.d/onix-motd.sh /etc/profile.d/onix-autostart.sh
    echo "      [OK] Versao antiga (${PREV_VERSION}) removida com seguranca."
}

run_diagnostics
cleanup_previous_version
PKG_MGR="$(detect_pkg_mgr)"
install_packages "${PKG_MGR}"

if ! python3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" 2>/dev/null; then
    echo "[ERRO] Python 3.10+ obrigatorio; encontrado: $(python3 --version 2>&1 || echo nenhum)." >&2
    exit 1
fi

echo "[2/8] Sincronizando Onix OS para ${TARGET_DIR}..."
mkdir -p "${TARGET_DIR}"
if command -v rsync >/dev/null 2>&1; then
    rsync -a --delete \
        --exclude '.git' \
        --exclude 'dist' \
        --exclude '__pycache__' \
        --exclude '*.pyc' \
        --exclude '*.db-wal' \
        --exclude '*.db-shm' \
        --exclude '*.exe' \
        --exclude '*.dll' \
        --exclude '*.zip' \
        --exclude '*.pyz' \
        --exclude '.onix_timetravel' \
        --exclude '.onix_audit.jsonl' \
        --exclude '.onix_audit.jsonl.lock' \
        --exclude '.onix_semantic_memory.db' \
        --exclude '.onix_brain_plasticity.json' \
        --exclude '.onix_v7_decision_ledger.db' \
        --exclude '.onix_v7_decision_ledger.db.lock' \
        --exclude '.onix_vault.json' \
        --exclude '.onix_fim_baseline.json' \
        --exclude '.onix_canaries.json' \
        "${SRC_DIR}/" "${TARGET_DIR}/"
else
    rm -rf "${TARGET_DIR:?}"/*
    cp -a "${SRC_DIR}/." "${TARGET_DIR}/"
    rm -rf "${TARGET_DIR}/.git" "${TARGET_DIR}/dist"
fi

# Normaliza CRLF -> LF apenas na copia Linux (nunca modifica o repo Windows)
find "${TARGET_DIR}" -type f \( -name '*.sh' -o -name '*.conf' -o -name '*.py' -o -name '*.c' -o -name '*.h' \) -exec sed -i 's/\r$//' {} +
chmod -R a+rX "${TARGET_DIR}"

echo "[3/8] Compilando motores nativos FFI (C11 Seccomp-BPF + Landlock)..."
if command -v gcc >/dev/null 2>&1 && command -v make >/dev/null 2>&1; then
    make -C "${TARGET_DIR}/native/onix-sandbox-c" clean >/dev/null 2>&1 || true
    make -C "${TARGET_DIR}/native/onix-sandbox-c"
    ls -lh "${TARGET_DIR}/native/onix-sandbox-c/libonix_sandbox.so"
else
    echo "[AVISO] gcc/make ausentes; Onix OS usara fallback Python stdlib."
fi

if [ "${WITH_RUST}" -eq 1 ] && command -v cargo >/dev/null 2>&1 && [ -f "${TARGET_DIR}/native/onix-guard-rs/Cargo.toml" ]; then
    echo "      Compilando motor Rust Guard FFI (libonix_guard.so, zero crates externas)..."
    if (cd "${TARGET_DIR}/native/onix-guard-rs" && cargo build --release --offline --quiet 2>/dev/null || cargo build --release --quiet); then
        if [ -f "${TARGET_DIR}/native/onix-guard-rs/target/release/libonix_guard.so" ]; then
            cp -f "${TARGET_DIR}/native/onix-guard-rs/target/release/libonix_guard.so" \
                  "${TARGET_DIR}/native/onix-guard-rs/libonix_guard.so"
            ls -lh "${TARGET_DIR}/native/onix-guard-rs/libonix_guard.so"
        fi
    else
        echo "[AVISO] Compilacao Rust FFI retornou aviso (usando C11 + Python stdlib)."
    fi
elif [ "${WITH_RUST}" -eq 1 ]; then
    echo "[AVISO] Rust FFI solicitado, mas 'cargo' nao encontrado no WSL (usando C11 + Python)."
fi

echo "[4/8] Criando estrutura FHS Zero-Trust, configuracao JSON e permissoes..."
if ! id -u "${ONIX_USER}" >/dev/null 2>&1; then
    useradd -m -s /bin/bash "${ONIX_USER}"
fi

mkdir -p "${DATA_DIR}/state" "${DATA_DIR}/docs" "${CONF_DIR}" /usr/local/bin
chown -R "${ONIX_USER}:${ONIX_USER}" "${DATA_DIR}"
chmod 750 "${DATA_DIR}"

python3 - "${CONF_DIR}/onix.json" "${DATA_DIR}" "${DOMAIN}" "${ROLE}" "${JAIL_DIRS}" <<'PYEOF'
import json, sys
out_path, data_dir, domain, role, jail_raw = sys.argv[1:6]
roots = [p.strip() for p in jail_raw.split(":") if p.strip()]
cfg = {
    "system_name": "Onix OS (WSL2)",
    "workdir": data_dir + "/docs",
    "audit_log_path": data_dir + "/state/audit.jsonl",
    "fim_baseline_path": data_dir + "/state/fim_baseline.json",
    "canary_db_path": data_dir + "/state/canaries.json",
    "vault_path": data_dir + "/state/vault.json",
    "tcc_policy_path": data_dir + "/state/app_perms.json",
    "firewall_l7_path": data_dir + "/state/firewall_l7.json",
    "declarative_policy_path": "/etc/onix/policies.json",
    "generations_dir": data_dir + "/state/generations",
    "default_mode": "defesa",
    "default_theme": "aether",
    "security_domain": domain,
    "role": role,
    "file_jail_roots": roots,
}
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump(cfg, fh, indent=2)
    fh.write("\n")
PYEOF
chmod 644 "${CONF_DIR}/onix.json"

cat > "${CONF_DIR}/onix.conf" <<EOF
ONIX_VERSION=${VERSION}
ONIX_PREV_VERSION=${PREV_VERSION}
ONIX_UPDATED_UTC=$(date -u +%Y-%m-%dT%H:%M:%SZ)
ONIX_DIR=${TARGET_DIR}
ONIX_SRC_DIR=${SRC_DIR}
ONIX_DATA_DIR=${DATA_DIR}
ONIX_USER=${ONIX_USER}
ONIX_DOMAIN=${DOMAIN}
ONIX_ROLE=${ROLE}
ONIX_AUTOSTART=${AUTOSTART}
ONIX_CONFIG=${CONF_DIR}/onix.json
EOF
chmod 644 "${CONF_DIR}/onix.conf"

echo "[5/8] Instalando launchers globais e entradas nativas WSLg no Menu Iniciar..."
cat > /usr/local/bin/onix <<EOF
#!/usr/bin/env bash
set -euo pipefail
export ONIX_AUDIT_LOG="\${ONIX_AUDIT_LOG:-${DATA_DIR}/state/audit.jsonl}"
export ONIX_FIM_BASELINE="\${ONIX_FIM_BASELINE:-${DATA_DIR}/state/fim_baseline.json}"
export ONIX_CANARY_DB="\${ONIX_CANARY_DB:-${DATA_DIR}/state/canaries.json}"
export ONIX_VAULT_PATH="\${ONIX_VAULT_PATH:-${DATA_DIR}/state/vault.json}"
export ONIX_DOMAIN="\${ONIX_DOMAIN:-${DOMAIN}}"
export ONIX_ROLE="\${ONIX_ROLE:-${ROLE}}"
exec /usr/bin/python3 "${TARGET_DIR}/main.py" --config "${CONF_DIR}/onix.json" "\$@"
EOF

cat > /usr/local/bin/onix-desktop <<EOF
#!/usr/bin/env bash
set -euo pipefail
if [ -z "\${DISPLAY:-}" ] && [ -d /mnt/wslg ]; then
    export DISPLAY=":0"
fi
exec /usr/local/bin/onix --gui "\$@"
EOF

cat > /usr/local/bin/onix-office <<EOF
#!/usr/bin/env bash
set -euo pipefail
if [ -z "\${DISPLAY:-}" ] && [ -d /mnt/wslg ]; then
    export DISPLAY=":0"
fi
exec /usr/local/bin/onix --office "\$@"
EOF

cat > /usr/local/bin/onix-web <<EOF
#!/usr/bin/env bash
set -euo pipefail
if ! command -v node >/dev/null 2>&1; then
    echo "[ERRO] Node.js nao encontrado. Instale nodejs ou execute install_onix_wsl.sh sem --no-web." >&2
    exit 1
fi
export ONIX_DOMAIN="\${ONIX_DOMAIN:-${DOMAIN}}"
export ONIX_CONFIG="\${ONIX_CONFIG:-${CONF_DIR}/onix.json}"
exec node "${TARGET_DIR}/web-dashboard/server.mjs" "\$@"
EOF

cat > /usr/local/bin/onix-mcp <<EOF
#!/usr/bin/env bash
set -euo pipefail
exec /usr/local/bin/onix --mcp "\$@"
EOF

cat > /usr/local/bin/onix-amnesic <<EOF
#!/usr/bin/env bash
set -euo pipefail
exec /usr/local/bin/onix --amnesic "\$@"
EOF

cat > "${CONF_DIR}/mcp-clients.json" <<EOF
{
  "mcpServers": {
    "onix-os-wsl": {
      "command": "/usr/local/bin/onix-mcp",
      "args": []
    }
  }
}
EOF
chmod 644 "${CONF_DIR}/mcp-clients.json"

cat > /usr/local/bin/onix-autostart <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
CONF="/etc/onix/onix.conf"
MODE="${1:-status}"
case "${MODE}" in
    status)
        grep -E '^ONIX_AUTOSTART=' "${CONF}" 2>/dev/null || echo "ONIX_AUTOSTART=off"
        ;;
    desktop|console|off)
        if [ "${EUID:-$(id -u)}" -ne 0 ]; then
            exec sudo "$0" "${MODE}"
        fi
        if grep -qE '^ONIX_AUTOSTART=' "${CONF}" 2>/dev/null; then
            sed -i "s/^ONIX_AUTOSTART=.*/ONIX_AUTOSTART=${MODE}/" "${CONF}"
        else
            echo "ONIX_AUTOSTART=${MODE}" >> "${CONF}"
        fi
        echo "[OK] Inicio direto do Onix OS no WSL definido para: ${MODE}"
        ;;
    *)
        echo "Uso: onix-autostart [desktop | console | off | status]" >&2
        exit 2
        ;;
esac
EOF

cat > /usr/local/bin/onix-update <<EOF
#!/usr/bin/env bash
set -euo pipefail
SRC="\${1:-${SRC_DIR}}"
if [ ! -f "\${SRC}/scripts/install_onix_wsl.sh" ]; then
    echo "[ERRO] Repositorio fonte nao encontrado em: \${SRC}" >&2
    exit 1
fi
TMP_UPD="/tmp/onix_upd_\$\$.sh"
trap 'rm -f "\$TMP_UPD"' EXIT
tr -d '\r' < "\${SRC}/scripts/install_onix_wsl.sh" > "\$TMP_UPD"
exec sudo bash "\$TMP_UPD" --src "\${SRC}" --user "${ONIX_USER}" --domain "${DOMAIN}" --role "${ROLE}" --autostart "${AUTOSTART}"
EOF

cat > /usr/local/bin/onix-rollback <<EOF
#!/usr/bin/env bash
exec sudo bash "${TARGET_DIR}/scripts/install_onix_wsl.sh" --rollback "\$@"
EOF

cat > /usr/local/bin/onix-uninstall <<EOF
#!/usr/bin/env bash
exec sudo bash "${TARGET_DIR}/scripts/install_onix_wsl.sh" --uninstall "\$@"
EOF

chmod 755 /usr/local/bin/onix /usr/local/bin/onix-desktop /usr/local/bin/onix-office \
          /usr/local/bin/onix-web /usr/local/bin/onix-mcp /usr/local/bin/onix-amnesic \
          /usr/local/bin/onix-autostart /usr/local/bin/onix-update \
          /usr/local/bin/onix-rollback /usr/local/bin/onix-uninstall

# Integracao nativa no Menu Iniciar do Windows via WSLg (.desktop + icone SVG)
if [ "${WITH_GUI}" -eq 1 ]; then
    mkdir -p /usr/share/applications /usr/share/icons/hicolor/scalable/apps
    cat > /usr/share/icons/hicolor/scalable/apps/onixos.svg <<'SVGEOF'
<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <rect width="64" height="64" rx="14" fill="#05070E"/>
  <polygon points="32,8 53,20 53,44 32,56 11,44 11,20" fill="#0D1528" stroke="#38BDF8" stroke-width="3"/>
  <polygon points="32,16 46,24 46,40 32,48 18,40 18,24" fill="none" stroke="#C084FC" stroke-width="2"/>
  <circle cx="32" cy="32" r="6" fill="#2DD4BF"/>
</svg>
SVGEOF
    cat > /usr/share/applications/onix-desktop.desktop <<'DKEOF'
[Desktop Entry]
Type=Application
Name=Onix OS Concept Desktop
Comment=Ambiente Desktop Zero-Trust do Onix OS (WSL2/WSLg)
Exec=/usr/local/bin/onix-desktop
Icon=onixos
Terminal=false
Categories=System;Utility;Security;
DKEOF
    cat > /usr/share/applications/onix-office.desktop <<'OFEOF'
[Desktop Entry]
Type=Application
Name=Onix Office Concept Suite
Comment=Writer (.docx), Calc (.xlsx) e Slides (.html) Zero-Trust
Exec=/usr/local/bin/onix-office
Icon=onixos
Terminal=false
Categories=Office;Spreadsheet;WordProcessor;
OFEOF
    chmod 644 /usr/share/icons/hicolor/scalable/apps/onixos.svg \
              /usr/share/applications/onix-desktop.desktop \
              /usr/share/applications/onix-office.desktop
fi

echo "[6/8] Aplicando hardening de kernel (sysctl), inicio direto no WSL e systemd..."
if [ -f "${TARGET_DIR}/linux/sysctl-onix-hardening.conf" ]; then
    mkdir -p /etc/sysctl.d
    install -m 0644 "${TARGET_DIR}/linux/sysctl-onix-hardening.conf" /etc/sysctl.d/99-onix-hardening.conf
    sysctl --system >/dev/null 2>&1 || true
fi

cat > /etc/profile.d/onix-autostart.sh <<'EOF'
# Onix OS - Inicio direto seguro em sessoes interativas WSL
# Ignorado em scripts nao-interativos, VS Code Remote, root ou quando ONIX_NO_AUTOSTART=1
if [ -n "${PS1:-}" ] && [ -t 0 ] && [ -t 1 ] \
   && [ "${EUID:-$(id -u)}" -ne 0 ] \
   && [ -z "${ONIX_NO_AUTOSTART:-}" ] \
   && [ -z "${ONIX_IN_SESSION:-}" ] \
   && [ -z "${VSCODE_IPC_HOOK_CLI:-}" ] \
   && [ -x /usr/local/bin/onix ]; then
    _onix_auto="off"
    if [ -r /etc/onix/onix.conf ]; then
        _onix_auto="$(awk -F= '/^ONIX_AUTOSTART=/{print $2}' /etc/onix/onix.conf 2>/dev/null | tail -n 1)"
    fi
    if [ "${_onix_auto}" = "desktop" ]; then
        export ONIX_IN_SESSION=1
        if [ -d /mnt/wslg ] || [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ]; then
            printf '\033[1;36m<> ONIX OS (WSL2)\033[0m iniciando Concept Desktop via WSLg... (dica: ONIX_NO_AUTOSTART=1 para bash puro)\n'
            /usr/local/bin/onix-desktop || /usr/local/bin/onix
        else
            /usr/local/bin/onix
        fi
    elif [ "${_onix_auto}" = "console" ]; then
        export ONIX_IN_SESSION=1
        /usr/local/bin/onix
    else
        printf '\033[1;36m<> ONIX OS (WSL2)\033[0m  |  Comandos: \033[1monix\033[0m | \033[1monix-desktop\033[0m | \033[1monix-office\033[0m | \033[1monix-web\033[0m\n'
    fi
    unset _onix_auto
fi
EOF
chmod 644 /etc/profile.d/onix-autostart.sh
rm -f /etc/profile.d/onix-motd.sh

# Garante execucao tambem em shells interativos nao-login (~/.bashrc do usuario WSL)
USER_HOME="$(getent passwd "${ONIX_USER}" | cut -d: -f6 || true)"
if [ -n "${USER_HOME}" ] && [ -d "${USER_HOME}" ]; then
    BASHRC="${USER_HOME}/.bashrc"
    touch "${BASHRC}"
    if ! grep -q "onix-autostart.sh" "${BASHRC}" 2>/dev/null; then
        cat >> "${BASHRC}" <<'EOF'

# Onix OS - Inicio direto automatico ao abrir o WSL
if [ -r /etc/profile.d/onix-autostart.sh ]; then
    . /etc/profile.d/onix-autostart.sh
fi
EOF
        chown "${ONIX_USER}:${ONIX_USER}" "${BASHRC}"
    fi
fi

if [ "${ENABLE_SYSTEMD}" -eq 1 ]; then
    if [ -f /etc/wsl.conf ]; then
        cp -a /etc/wsl.conf "/etc/wsl.conf.onix.bak.$(date +%s)"
    fi
    if ! grep -qE '^\s*systemd\s*=\s*true' /etc/wsl.conf 2>/dev/null; then
        printf '\n[boot]\nsystemd=true\n' >> /etc/wsl.conf
        echo "      [INFO] systemd=true gravado em /etc/wsl.conf (reinicie WSL via 'wsl --shutdown' no Windows)."
    fi
fi

if [ "$(cat /proc/1/comm 2>/dev/null || true)" = "systemd" ] && [ -d /etc/systemd/system ]; then
    cat > /etc/systemd/system/onix-os.service <<EOF
[Unit]
Description=Onix OS Zero-Trust Verification Service (WSL2)
After=network-online.target

[Service]
Type=oneshot
User=${ONIX_USER}
WorkingDirectory=${DATA_DIR}
ExecStart=/usr/local/bin/onix --exec "sistema snapshot ; auditoria verificar"
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ReadWritePaths=${DATA_DIR}

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl enable onix-os.service >/dev/null 2>&1 || true
fi

echo "[7/8] Executando selftest completo do Onix OS no WSL..."
if [ ! -f "${TARGET_DIR}/integrations/onix_core.py" ]; then
    echo "[ERRO] integrations/onix_core.py ausente em ${TARGET_DIR}; verifique a origem (${SRC_DIR})." >&2
    exit 1
fi
ONIX_LLM_PROVIDER="" python3 "${TARGET_DIR}/main.py" --selftest

if [ "${WITH_WEB}" -eq 1 ] && command -v node >/dev/null 2>&1; then
    node "${TARGET_DIR}/web-dashboard/server.mjs" --selftest || \
        echo "[AVISO] Selftest do Web HUD retornou aviso (verifique versao do Node.js >= 18)."
fi

echo "[8/8] Quality Gate (System Doctor + Snapshot NixOS + Manifesto SHA-256)..."
su - "${ONIX_USER}" -c "onix --doctor"
su - "${ONIX_USER}" -c "onix --exec 'sistema snapshot' > '${DATA_DIR}/state/install_snapshot.json'"
python3 - "${DATA_DIR}/state/install_manifest.json" "${TARGET_DIR}" "${VERSION}" "${PREV_VERSION}" "${DOMAIN}" "${ROLE}" "${AUTOSTART}" <<'PYEOF'
import hashlib, json, os, sys, time
out_p, tdir, ver, pver, dom, role, auto = sys.argv[1:8]
def hfile(p):
    if not os.path.isfile(p):
        return ""
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        h.update(fh.read())
    return h.hexdigest()
man = {
    "schema": "onix-wsl-install/2.3",
    "installed_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "installer_version": ver,
    "previous_version": pver,
    "domain": dom,
    "role": role,
    "autostart": auto,
    "sha256_main_py": hfile(os.path.join(tdir, "main.py")),
    "sha256_c11_sandbox": hfile(os.path.join(tdir, "native", "onix-sandbox-c", "libonix_sandbox.so")),
    "sha256_rust_guard": hfile(os.path.join(tdir, "native", "onix-guard-rs", "libonix_guard.so")),
}
with open(out_p, "w", encoding="utf-8") as fh:
    json.dump(man, fh, indent=2, sort_keys=True)
    fh.write("\n")
PYEOF
printf '{"ts_utc":"%s","action":"clean_upgrade","from_version":"%s","to_version":"%s","domain":"%s","role":"%s","autostart":"%s"}\n' \
    "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${PREV_VERSION}" "${VERSION}" "${DOMAIN}" "${ROLE}" "${AUTOSTART}" \
    >> "${DATA_DIR}/state/install_history.jsonl"
chown -R "${ONIX_USER}:${ONIX_USER}" "${DATA_DIR}"

echo "============================================================"
echo " [OK] Onix OS WSL v${VERSION} instalado com sucesso!"
echo "   Upgrade        : ${PREV_VERSION} -> ${VERSION} (rollback disponivel via onix-rollback)"
echo "   Politica       : domain=${DOMAIN} | role=${ROLE} | autostart=${AUTOSTART}"
echo "   Menu Iniciar   : Onix OS Concept Desktop & Onix Office (WSLg)"
echo "   Comandos WSL   : onix | onix-desktop | onix-office | onix-web | onix-mcp | onix-amnesic"
echo "   Manutencao     : onix-update | onix-rollback | onix-autostart | onix-uninstall"
echo "============================================================"
