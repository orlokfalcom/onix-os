import datetime
import os
import platform

from onixos.agents.base_agent import BaseAgent


class SystemAgent(BaseAgent):
    """Informacoes e saude do proprio sistema."""

    name = "system"
    description = "Informacoes do sistema (SO, CPU, memoria)"
    capabilities = {"info"}

    def __init__(self, config):
        self.config = config

    def describe(self) -> str:
        return f"{self.name}: {self.description}"

    @staticmethod
    def _memory_info() -> str:
        try:
            if platform.system() == "Windows":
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
                ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat))
                total = stat.ullTotalPhys / (1024 ** 3)
                free = stat.ullAvailPhys / (1024 ** 3)
                return f"{free:.1f} GB livres de {total:.1f} GB ({stat.dwMemoryLoad}% em uso)"
            with open("/proc/meminfo", "r", encoding="utf-8") as fh:
                fields = dict(line.split(": ", 1) for line in fh if ": " in line)
            total = int(fields["MemTotal"].split()[0]) / (1024 ** 2)
            free = int(fields["MemAvailable"].split()[0]) / (1024 ** 2)
            return f"{free:.1f} GB disponiveis de {total:.1f} GB"
        except Exception as exc:
            return f"indisponivel ({type(exc).__name__})"

    def do_info(self) -> str:
        lines = [
            f"Sistema    : {self.config.system_name} v{self.config.version}",
            f"Host       : {platform.node()}",
            f"SO         : {platform.system()} {platform.release()} ({platform.machine()})",
            f"Versao SO  : {platform.version()}",
            f"Python     : {platform.python_version()}",
            f"CPUs       : {os.cpu_count()}",
            f"Memoria    : {self._memory_info()}",
        ]
        return "\n".join(lines)
