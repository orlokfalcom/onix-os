"""Gerenciador de Pacotes & Controle de Permissoes TCC/Flatseal (100% stdlib).

Inspira-se no macOS TCC, Flatseal/Flatpak, GrapheneOS e Nix/APT/WinGet:
- Detecta gerenciadores de pacotes nativos do hospedeiro sem executar mutacoes nao autorizadas.
- Mantem um registro granular de permissoes por aplicativo (camera, microfone, rede,
  filesystem_rw, clipboard, usb, location, notifications) com gravacao atomica.
"""

import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile

SAFE_PKG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+-]{1,63}$")

TCC_CAPABILITIES = (
    "camera",
    "microphone",
    "network",
    "filesystem_rw",
    "clipboard",
    "usb",
    "location",
    "notifications",
)

DOMAIN_TCC_DEFAULTS = {
    "work": {
        "camera": False,
        "microphone": False,
        "network": True,
        "filesystem_rw": True,
        "clipboard": True,
        "usb": False,
        "location": False,
        "notifications": True,
    },
    "vault": {
        "camera": False,
        "microphone": False,
        "network": False,
        "filesystem_rw": True,
        "clipboard": False,
        "usb": False,
        "location": False,
        "notifications": False,
    },
    "untrusted": {
        "camera": False,
        "microphone": False,
        "network": False,
        "filesystem_rw": False,
        "clipboard": False,
        "usb": False,
        "location": False,
        "notifications": False,
    },
    "soc": {
        "camera": False,
        "microphone": False,
        "network": False,
        "filesystem_rw": False,
        "clipboard": True,
        "usb": False,
        "location": False,
        "notifications": True,
    },
    "gaming": {
        "camera": False,
        "microphone": True,
        "network": True,
        "filesystem_rw": False,
        "clipboard": False,
        "usb": True,
        "location": False,
        "notifications": False,
    },
}

CURATED_SANDBOX_CATALOG = [
    {"id": "onix.office", "name": "Onix Office Pro", "category": "Produtividade", "sandbox": "Zero-Trust Stdlib", "default_net": False},
    {"id": "onix.vault", "name": "Onix SecretVault", "category": "Seguranca", "sandbox": "Encrypt-then-MAC + Vault", "default_net": False},
    {"id": "org.mozilla.firefox", "name": "Firefox Hardened", "category": "Navegador", "sandbox": "Flatpak / bwrap + Seccomp", "default_net": True},
    {"id": "com.vscodium.codium", "name": "VSCodium", "category": "Desenvolvimento", "sandbox": "Flatpak / File Jail", "default_net": True},
    {"id": "org.keepassxc.KeePassXC", "name": "KeePassXC", "category": "Seguranca", "sandbox": "Vault Domain (No-Net)", "default_net": False},
    {"id": "org.wireshark.Wireshark", "name": "Wireshark", "category": "SOC / Rede", "sandbox": "SOC Domain (RO)", "default_net": False},
    {"id": "org.videolan.VLC", "name": "VLC Media Player", "category": "Midia", "sandbox": "Untrusted Sandbox (No-Net)", "default_net": False},
    {"id": "org.gimp.GIMP", "name": "GIMP", "category": "Design", "sandbox": "Work Domain (Jail)", "default_net": False},
]


def detect_package_managers() -> dict:
    """Detecta gerenciadores de pacotes e lojas sandbox disponiveis no SO atual."""
    candidates = ("apt", "dpkg-query", "dnf", "pacman", "flatpak", "snap", "nix", "brew", "winget", "choco")
    found = {}
    for name in candidates:
        path = shutil.which(name)
        if path:
            found[name] = path
    return {
        "platform": platform.system(),
        "managers": found,
        "sandbox_store_ready": bool(found.get("flatpak") or found.get("nix") or found.get("snap")),
    }


def list_installed_packages(limit: int = 25, query: str = "") -> tuple:
    """Lista pacotes/apps reais instalados no host (somente leitura). Retorna (backend, itens)."""
    lim = max(1, min(int(limit or 25), 100))
    q = str(query or "").strip().lower()
    items = []

    if sys.platform.startswith("linux"):
        if shutil.which("dpkg-query"):
            try:
                raw = subprocess.check_output(
                    ["dpkg-query", "-W", "-f=${Package}\t${Version}\n"],
                    stderr=subprocess.DEVNULL,
                    timeout=6,
                ).decode("utf-8", errors="replace")
                for ln in raw.splitlines():
                    if not ln.strip():
                        continue
                    if q and q not in ln.lower():
                        continue
                    parts = ln.split("\t", 1)
                    items.append((parts[0], parts[1] if len(parts) > 1 else ""))
                    if len(items) >= lim:
                        break
                return "dpkg/apt", items
            except Exception:
                pass
        if shutil.which("flatpak"):
            try:
                raw = subprocess.check_output(
                    ["flatpak", "list", "--app", "--columns=application,version"],
                    stderr=subprocess.DEVNULL,
                    timeout=6,
                ).decode("utf-8", errors="replace")
                for ln in raw.splitlines():
                    if not ln.strip() or (q and q not in ln.lower()):
                        continue
                    parts = ln.split("\t", 1)
                    items.append((parts[0], parts[1] if len(parts) > 1 else ""))
                    if len(items) >= lim:
                        break
                return "flatpak", items
            except Exception:
                pass
        if shutil.which("pacman"):
            try:
                raw = subprocess.check_output(
                    ["pacman", "-Q"],
                    stderr=subprocess.DEVNULL,
                    timeout=6,
                ).decode("utf-8", errors="replace")
                for ln in raw.splitlines():
                    if not ln.strip() or (q and q not in ln.lower()):
                        continue
                    parts = ln.split(None, 1)
                    items.append((parts[0], parts[1] if len(parts) > 1 else ""))
                    if len(items) >= lim:
                        break
                return "pacman", items
            except Exception:
                pass
        return "linux-fallback", items

    if sys.platform.startswith("win"):
        if shutil.which("winget"):
            try:
                raw = subprocess.check_output(
                    ["winget", "list", "--accept-source-agreements"],
                    stderr=subprocess.DEVNULL,
                    timeout=8,
                ).decode("utf-8", errors="replace")
                for ln in raw.splitlines():
                    s = ln.strip()
                    if not s or s.startswith("-") or s.lower().startswith("name ") or s.lower().startswith("nome "):
                        continue
                    if q and q not in s.lower():
                        continue
                    parts = s.split()
                    if len(parts) >= 2:
                        items.append((" ".join(parts[:-1])[:42], parts[-1][:24]))
                        if len(items) >= lim:
                            break
                if items:
                    return "winget", items
            except Exception:
                pass
        return "windows-registry", items

    return platform.system().lower(), items


class AppPermissionsRegistry:
    """Motor TCC / Flatseal de permissoes granulares por aplicativo com gravacao atomica."""

    def __init__(self, path: str = ".onix_app_perms.json"):
        self.path = os.path.abspath(os.path.expanduser(path))

    def _load(self) -> dict:
        if not os.path.isfile(self.path):
            return {"schema": "onix-tcc/1.0", "apps": {}}
        try:
            with open(self.path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict) and isinstance(data.get("apps"), dict):
                return data
        except Exception:
            pass
        return {"schema": "onix-tcc/1.0", "apps": {}}

    def _save(self, payload: dict) -> None:
        parent = os.path.dirname(self.path) or "."
        os.makedirs(parent, exist_ok=True)
        fd, tmp = tempfile.mkstemp(prefix=".onix_tcc_", dir=parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2, sort_keys=True)
                fh.write("\n")
                fh.flush()
                try:
                    os.fsync(fh.fileno())
                except OSError:
                    pass
            os.replace(tmp, self.path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def get_app_policy(self, app_id: str, domain: str = "work") -> dict:
        dom = str(domain or "work").strip().lower()
        base = dict(DOMAIN_TCC_DEFAULTS.get(dom, DOMAIN_TCC_DEFAULTS["work"]))
        data = self._load()
        overrides = data["apps"].get(str(app_id).strip(), {})
        for cap, val in overrides.items():
            if cap in TCC_CAPABILITIES:
                base[cap] = bool(val)
        return base

    def set_permission(self, app_id: str, capability: str, allowed: bool) -> dict:
        app = str(app_id or "").strip()
        cap = str(capability or "").strip().lower()
        if not app:
            raise ValueError("app_id obrigatorio")
        if cap not in TCC_CAPABILITIES:
            raise ValueError("permissao TCC invalida: %s (validas: %s)" % (cap, ", ".join(TCC_CAPABILITIES)))
        data = self._load()
        entry = dict(data["apps"].get(app, {}))
        entry[cap] = bool(allowed)
        data["apps"][app] = entry
        self._save(data)
        return {"app": app, "capability": cap, "allowed": bool(allowed)}

    def list_policies(self, domain: str = "work") -> dict:
        data = self._load()
        out = {}
        known = sorted(set(list(data["apps"].keys()) + ["onix.office", "onix.vault", "org.mozilla.firefox"]))
        for app in known:
            out[app] = self.get_app_policy(app, domain=domain)
        return out


def build_install_command(app_id: str) -> tuple:
    """Constroi argv seguro (sem shell=True) para instalacao controlada de pacote."""
    aid = str(app_id or "").strip()
    if not SAFE_PKG_RE.match(aid):
        raise ValueError("identificador de pacote invalido: %s" % aid)
    if sys.platform.startswith("linux"):
        if "." in aid and shutil.which("flatpak"):
            return "flatpak", ["flatpak", "install", "-y", "--noninteractive", "flathub", aid]
        if shutil.which("apt-get"):
            return "apt-get", ["sudo", "apt-get", "install", "-y", aid]
        if shutil.which("dnf"):
            return "dnf", ["sudo", "dnf", "install", "-y", aid]
        if shutil.which("pacman"):
            return "pacman", ["sudo", "pacman", "-S", "--noconfirm", aid]
        return "linux-dry", ["echo", "install", aid]
    if sys.platform.startswith("win"):
        if shutil.which("winget"):
            return "winget", ["winget", "install", "--id", aid, "--accept-package-agreements", "--accept-source-agreements"]
        return "win-dry", ["cmd", "/c", "echo", aid]
    return "generic", ["echo", aid]


def install_package_transactional(app_id: str, registry: AppPermissionsRegistry, execute: bool = False) -> dict:
    """Prepara ou executa instalacao controlada e aplica perfil TCC restrito automaticamente."""
    backend, argv = build_install_command(app_id)
    executed = False
    rc = 0
    if execute and backend not in ("linux-dry", "win-dry", "generic"):
        proc = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
        rc = proc.returncode
        executed = True
    # Aplica baseline TCC restrito por padrao (camera/mic/usb negados)
    registry.set_permission(app_id, "camera", False)
    registry.set_permission(app_id, "microphone", False)
    registry.set_permission(app_id, "usb", False)
    return {
        "app": app_id,
        "backend": backend,
        "argv": argv,
        "executed": executed,
        "returncode": rc,
        "tcc_hardened": True,
    }
