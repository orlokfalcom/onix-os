"""SystemAgent - informacoes do sistema e snapshot declarativo (estilo NixOS)."""

import hashlib
import json
import os
import platform
import socket
import sys

from onixos.agents.base_agent import BaseAgent
from onixos.security.native_bridge import get_native_bridge
from onixos.security.permissions import SECURITY_DOMAINS


def _gb(n_bytes) -> str:
    return "%.2f GB" % (n_bytes / (1024 ** 3))


def _memory_info() -> str:
    try:
        if sys.platform.startswith("win"):
            import ctypes

            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                raise OSError("GlobalMemoryStatusEx falhou")
            return "%s livres de %s (%d%% em uso)" % (
                _gb(stat.ullAvailPhys), _gb(stat.ullTotalPhys), stat.dwMemoryLoad
            )
        if os.path.exists("/proc/meminfo"):
            info = {}
            with open("/proc/meminfo", "r", encoding="ascii", errors="replace") as fh:
                for line in fh:
                    key, _, value = line.partition(":")
                    info[key.strip()] = int(value.strip().split()[0]) * 1024
            total = info["MemTotal"]
            avail = info.get("MemAvailable", info.get("MemFree", 0))
            return "%s livres de %s" % (_gb(avail), _gb(total))
        if sys.platform == "darwin":
            total = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
            return "total %s" % _gb(total)
        return "indisponivel (plataforma nao suportada)"
    except Exception as exc:
        return "indisponivel (%s)" % type(exc).__name__


class SystemAgent(BaseAgent):
    name = "system"
    description = "informacoes do sistema e snapshot declarativo de estado"
    capabilities = {"info", "state_snapshot"}

    def __init__(self, config=None, agents_ref=None, policy=None):
        super().__init__(config)
        self.agents_ref = agents_ref if agents_ref is not None else {}
        self.policy = policy

    def do_info(self) -> str:
        sys_name = getattr(self.config, "system_name", "Onix OS")
        version = getattr(self.config, "version", "?")
        dom = getattr(self.policy, "domain", getattr(self.config, "security_domain", "work"))
        dom_meta = SECURITY_DOMAINS.get(dom, SECURITY_DOMAINS["work"])
        lines = [
            "Sistema : %s %s" % (sys_name, version),
            "Dominio : %s (%s)" % (dom_meta["label"], dom_meta["desc"]),
            "Host    : %s" % socket.gethostname(),
            "SO      : %s %s (%s)" % (platform.system(), platform.release(), platform.version()),
            "Arquit. : %s" % platform.machine(),
            "Python  : %s" % platform.python_version(),
            "CPUs    : %s" % (os.cpu_count() or "?"),
            "Memoria : %s" % _memory_info(),
        ]
        return "\n".join(lines)

    def do_state_snapshot(self) -> str:
        """Gera manifesto declarativo deterministico com hash SHA-256 (inspirado no NixOS)."""
        dom = getattr(self.policy, "domain", getattr(self.config, "security_domain", "work"))
        dom_meta = SECURITY_DOMAINS.get(dom, SECURITY_DOMAINS["work"])
        st_nat = get_native_bridge().status()
        agents_map = {}
        for name in sorted(self.agents_ref):
            agents_map[name] = sorted(getattr(self.agents_ref[name], "capabilities", set()))
        core_state = {
            "schema": "onix-state/1.0",
            "system": getattr(self.config, "system_name", "Onix OS"),
            "version": getattr(self.config, "version", "?"),
            "security_domain": dom,
            "domain_readonly": bool(dom_meta["readonly"]),
            "file_jail_enabled": bool(getattr(self.config, "file_jail_roots", [])),
            "file_jail_roots": sorted(getattr(self.config, "file_jail_roots", [])),
            "policy": {
                "denied_verbs": sorted(getattr(self.policy, "denied_verbs", set())),
                "domain_denied_verbs": sorted(getattr(self.policy, "domain_denied_verbs", set())),
                "confirm_verbs": sorted(getattr(self.policy, "confirm_verbs", set())),
            },
            "agents": agents_map,
            "native_engines": {
                "rust_active": bool(st_nat.get("rust_active")),
                "c_sandbox_active": bool(st_nat.get("c_sandbox_active")),
                "csharp_active": bool(st_nat.get("csharp_active")),
            },
        }
        canonical = json.dumps(core_state, sort_keys=True, separators=(",", ":")).encode("utf-8")
        core_state["state_sha256"] = hashlib.sha256(canonical).hexdigest()
        return json.dumps(core_state, indent=2, ensure_ascii=False)
