"""Configuracao central do Onix OS."""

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


@dataclass
class Config:
    system_name: str = "Onix OS"
    version: str = __version__
    workdir: str = field(default_factory=os.getcwd)
    max_read_chars: int = 4000
    known_apps: dict = field(default_factory=_default_known_apps)
    onix_api_url: str = os.environ.get(
        "ONIX_API_URL", "http://127.0.0.1:8710/interpret"
    )
    audit_log_path: str = ".onix_audit.jsonl"
    fim_baseline_path: str = ".onix_fim_baseline.json"
    canary_db_path: str = ".onix_canaries.json"
    max_scan_files: int = 500
    max_scan_bytes: int = 1048576
