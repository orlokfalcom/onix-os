"""SystemAgent - informacoes do sistema (SO/CPU/RAM) sem dependencias."""

import os
import platform
import socket
import sys

from onixos.agents.base_agent import BaseAgent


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
    description = "informacoes do sistema"
    capabilities = {"info"}

    def do_info(self) -> str:
        sys_name = getattr(self.config, "system_name", "Onix OS")
        version = getattr(self.config, "version", "?")
        lines = [
            "Sistema : %s %s" % (sys_name, version),
            "Host    : %s" % socket.gethostname(),
            "SO      : %s %s (%s)" % (platform.system(), platform.release(), platform.version()),
            "Arquit. : %s" % platform.machine(),
            "Python  : %s" % platform.python_version(),
            "CPUs    : %s" % (os.cpu_count() or "?"),
            "Memoria : %s" % _memory_info(),
        ]
        return "\n".join(lines)
