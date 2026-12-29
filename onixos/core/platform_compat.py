"""Camada de Portabilidade Universal Multi-SO do Onix OS v4.0 (100% stdlib).

Garante operacao nativa em Windows, Linux, WSL2/Kali, macOS (Darwin),
FreeBSD, OpenBSD, NetBSD e illumos/Solaris sem caminhos hardcoded nem
dependencias externas obrigatorias.
"""

import os
import platform
import sys

from onixos import __version__

SUPPORTED_OS_FAMILIES = ("windows", "linux", "macos", "bsd", "solaris", "posix")


def detect_os_family() -> str:
    sys_l = platform.system().lower()
    if sys_l.startswith("win"):
        return "windows"
    if sys_l == "darwin":
        return "macos"
    if any(k in sys_l for k in ("freebsd", "openbsd", "netbsd", "dragonfly")):
        return "bsd"
    if sys_l in ("sunos", "solaris"):
        return "solaris"
    if sys_l == "linux":
        return "linux"
    return "posix"


def is_wsl() -> bool:
    if platform.system().lower() != "linux":
        return False
    rel = platform.release().lower()
    if "microsoft" in rel or "wsl" in rel:
        return True
    return bool(os.environ.get("WSL_DISTRO_NAME"))


def get_portable_dirs(app_name: str = "onixos", portable_root: str = "") -> dict:
    """Resolve diretorios gravaveis de config/data/state/cache em qualquer SO."""
    if portable_root:
        base = os.path.abspath(os.path.expanduser(portable_root))
        return {
            "mode": "portable",
            "config_dir": os.path.join(base, "config"),
            "data_dir": os.path.join(base, "data"),
            "state_dir": os.path.join(base, "state"),
            "cache_dir": os.path.join(base, "cache"),
        }

    fam = detect_os_family()
    home = os.path.expanduser("~")
    if fam == "windows":
        local_app = os.environ.get("LOCALAPPDATA") or os.path.join(home, "AppData", "Local")
        base = os.path.join(local_app, "OnixOS")
        return {
            "mode": "windows-localappdata",
            "config_dir": os.path.join(base, "config"),
            "data_dir": os.path.join(base, "data"),
            "state_dir": os.path.join(base, "state"),
            "cache_dir": os.path.join(base, "cache"),
        }
    if fam == "macos":
        base = os.path.join(home, "Library", "Application Support", "OnixOS")
        return {
            "mode": "macos-app-support",
            "config_dir": os.path.join(base, "config"),
            "data_dir": os.path.join(base, "data"),
            "state_dir": os.path.join(base, "state"),
            "cache_dir": os.path.join(home, "Library", "Caches", "OnixOS"),
        }
    # Linux / BSD / Solaris (XDG Base Directory Specification)
    xdg_cfg = os.environ.get("XDG_CONFIG_HOME") or os.path.join(home, ".config")
    xdg_data = os.environ.get("XDG_DATA_HOME") or os.path.join(home, ".local", "share")
    xdg_state = os.environ.get("XDG_STATE_HOME") or os.path.join(home, ".local", "state")
    xdg_cache = os.environ.get("XDG_CACHE_HOME") or os.path.join(home, ".cache")
    return {
        "mode": "xdg-posix",
        "config_dir": os.path.join(xdg_cfg, app_name),
        "data_dir": os.path.join(xdg_data, app_name),
        "state_dir": os.path.join(xdg_state, app_name),
        "cache_dir": os.path.join(xdg_cache, app_name),
    }


def safe_chmod(path: str, mode: int) -> bool:
    """Aplica chmod POSIX apenas onde suportado sem falhar no Windows."""
    if os.name != "posix":
        return False
    try:
        os.chmod(path, mode)
        return True
    except OSError:
        return False


def platform_profile() -> dict:
    fam = detect_os_family()
    dirs = get_portable_dirs()
    return {
        "os_family": fam,
        "system": platform.system(),
        "release": platform.release(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "posix": os.name == "posix",
        "wsl": is_wsl(),
        "dirs_mode": dirs["mode"],
        "state_dir": dirs["state_dir"],
        "standalone_capable": True,
        "external_os_dependency": False,
        "supported_targets": [
            "Windows (Nativo x64/ARM64)",
            "Linux Bare-Metal / Live ISO / bootc OCI",
            "WSL2 / Kali Linux / Win-KeX",
            "macOS (Darwin Apple Silicon / Intel)",
            "FreeBSD / OpenBSD / NetBSD / DragonFlyBSD",
            "Standalone Portable Bundle (.pyz / --prefix)",
        ],
    }


def format_platform_report() -> str:
    p = platform_profile()
    lines = [
        "=== Onix OS v%s - Camada de Portabilidade Universal Multi-SO ===" % __version__,
        "  SO Detectado       : %s %s (%s) | Familia: %s" % (p["system"], p["release"], p["machine"], p["os_family"].upper()),
        "  Runtime Python     : %s (100%% stdlib, zero dependencias obrigatorias)" % p["python"],
        "  Modo Diretorios    : %s (%s)" % (p["dirs_mode"], p["state_dir"]),
        "  Independencia      : standalone=SIM | depende_de_outro_SO=NAO (instalavel em qualquer SO)",
        "  Alvos Compativeis  : %s" % " | ".join(p["supported_targets"]),
    ]
    return "\n".join(lines)
