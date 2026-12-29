"""Configuracao central do Onix OS (suporta variaveis de ambiente e JSON)."""

import json
import os
import sys
from dataclasses import dataclass, field

from onixos import __version__


def _default_known_apps() -> dict:
    """Lista FECHADA de aplicativos que o AppsAgent pode abrir."""
    if sys.platform.startswith("win"):
        return {
            "notepad": "notepad.exe",
            "calc": "calc.exe",
            "explorer": "explorer.exe",
            "cmd": "cmd.exe",
            "paint": "mspaint.exe",
            "taskmgr": "taskmgr.exe",
        }
    if sys.platform == "darwin":
        return {
            "textedit": "TextEdit",
            "calculator": "Calculator",
            "finder": "Finder",
            "terminal": "Terminal",
        }
    return {
        "gedit": "gedit",
        "editor": "nano",
        "calc": "gnome-calculator",
        "files": "nautilus",
        "terminal": "x-terminal-emulator",
        "monitor": "gnome-system-monitor",
    }


def _env_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if raw.isdigit():
        return int(raw)
    return default


@dataclass
class Config:
    system_name: str = "Onix OS"
    version: str = __version__
    workdir: str = field(default_factory=os.getcwd)
    max_read_chars: int = 4000
    known_apps: dict = field(default_factory=_default_known_apps)
    onix_api_url: str = field(
        default_factory=lambda: os.environ.get(
            "ONIX_API_URL", "http://127.0.0.1:8710/interpret"
        )
    )
    onix_api_token: str = field(
        default_factory=lambda: os.environ.get("ONIX_API_TOKEN", "")
    )
    audit_log_path: str = field(
        default_factory=lambda: os.environ.get("ONIX_AUDIT_LOG", ".onix_audit.jsonl")
    )
    fim_baseline_path: str = field(
        default_factory=lambda: os.environ.get(
            "ONIX_FIM_BASELINE", ".onix_fim_baseline.json"
        )
    )
    canary_db_path: str = field(
        default_factory=lambda: os.environ.get(
            "ONIX_CANARY_DB", ".onix_canaries.json"
        )
    )
    vault_path: str = field(
        default_factory=lambda: os.environ.get(
            "ONIX_VAULT_PATH", ".onix_vault.json"
        )
    )
    tcc_policy_path: str = field(
        default_factory=lambda: os.environ.get(
            "ONIX_TCC_PATH", ".onix_app_perms.json"
        )
    )
    firewall_l7_path: str = field(
        default_factory=lambda: os.environ.get(
            "ONIX_FW_L7_PATH", ".onix_fw_l7.json"
        )
    )
    generations_dir: str = field(
        default_factory=lambda: os.environ.get(
            "ONIX_GENERATIONS_DIR", ".onix_generations"
        )
    )
    declarative_policy_path: str = field(
        default_factory=lambda: os.environ.get(
            "ONIX_POLICY_PATH", ""
        )
    )
    language: str = field(
        default_factory=lambda: os.environ.get("ONIX_LANG", "pt-BR")
    )
    high_contrast: bool = False
    font_scale: float = 1.0
    max_scan_files: int = field(
        default_factory=lambda: _env_int("ONIX_MAX_SCAN_FILES", 500)
    )
    max_scan_bytes: int = field(
        default_factory=lambda: _env_int("ONIX_MAX_SCAN_BYTES", 1048576)
    )
    default_mode: str = field(
        default_factory=lambda: os.environ.get("ONIX_MODE", "padrao")
    )
    default_theme: str = field(
        default_factory=lambda: os.environ.get("ONIX_THEME", "cyber")
    )
    security_domain: str = field(
        default_factory=lambda: os.environ.get("ONIX_DOMAIN", "work").strip().lower() or "work"
    )
    role: str = field(
        default_factory=lambda: os.environ.get("ONIX_ROLE", "operator").strip().lower() or "operator"
    )
    file_jail_roots: list = field(
        default_factory=lambda: [
            os.path.realpath(os.path.expanduser(p.strip()))
            for p in os.environ.get("ONIX_FILE_JAIL_ROOTS", "").split(os.pathsep)
            if p.strip()
        ]
    )

    @classmethod
    def from_file(cls, path: str) -> "Config":
        """Carrega configuracao a partir de um arquivo JSON com defaults seguros."""
        abs_path = os.path.abspath(os.path.expanduser(path))
        with open(abs_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict):
            raise ValueError("arquivo de configuracao deve conter um objeto JSON")
        cfg = cls()
        allowed_str = (
            "system_name",
            "workdir",
            "onix_api_url",
            "onix_api_token",
            "audit_log_path",
            "fim_baseline_path",
            "canary_db_path",
            "vault_path",
            "tcc_policy_path",
            "firewall_l7_path",
            "generations_dir",
            "declarative_policy_path",
            "language",
            "default_mode",
            "default_theme",
            "security_domain",
            "role",
        )
        for key in allowed_str:
            if key in data and isinstance(data[key], str) and data[key].strip():
                val = data[key].strip()
                if key == "security_domain":
                    val = val.lower()
                    if val not in ("work", "vault", "untrusted", "soc", "gaming"):
                        continue
                if key == "role":
                    val = val.lower()
                    if val not in ("viewer", "auditor", "operator", "admin"):
                        continue
                setattr(cfg, key, val)
        for key in ("max_read_chars", "max_scan_files", "max_scan_bytes"):
            if key in data and isinstance(data[key], int) and data[key] > 0:
                setattr(cfg, key, data[key])
        if "known_apps" in data and isinstance(data["known_apps"], dict):
            cleaned = {}
            for k, v in data["known_apps"].items():
                if isinstance(k, str) and isinstance(v, str) and k.strip() and v.strip():
                    cleaned[k.strip().lower()] = v.strip()
            if cleaned:
                cfg.known_apps = cleaned
        if "file_jail_roots" in data and isinstance(data["file_jail_roots"], list):
            roots = [
                os.path.realpath(os.path.expanduser(str(p).strip()))
                for p in data["file_jail_roots"]
                if isinstance(p, str) and p.strip()
            ]
            cfg.file_jail_roots = roots
        return cfg

    def to_public_dict(self) -> dict:
        """Retorna configuracao sanitizada (nunca expoe onix_api_token)."""
        return {
            "system_name": self.system_name,
            "version": self.version,
            "workdir": self.workdir,
            "max_read_chars": self.max_read_chars,
            "known_apps_count": len(self.known_apps),
            "onix_api_url": self.onix_api_url,
            "onix_api_token_set": bool(self.onix_api_token),
            "audit_log_path": self.audit_log_path,
            "fim_baseline_path": self.fim_baseline_path,
            "canary_db_path": self.canary_db_path,
            "vault_path": self.vault_path,
            "max_scan_files": self.max_scan_files,
            "max_scan_bytes": self.max_scan_bytes,
            "default_mode": self.default_mode,
            "default_theme": self.default_theme,
            "security_domain": self.security_domain,
            "role": self.role,
            "file_jail_enabled": bool(self.file_jail_roots),
            "file_jail_roots": list(self.file_jail_roots),
        }
