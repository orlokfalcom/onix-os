"""ThemeEngine - sistema visual moderno para terminal (ANSI) com paletas trocaveis.

Respeita automaticamente TTY e a variavel padrao NO_COLOR.
Ativa modo ANSI nativo no console Windows 10/11 via ctypes (zero dependencias).
"""

import os
import sys

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"

THEMES = {
    "cyber": {
        "desc": "Ciano neon + violeta + esmeralda (padrao arrojado)",
        "primary": "\033[96m",
        "accent": "\033[95m",
        "ok": "\033[92m",
        "warn": "\033[93m",
        "danger": "\033[91m",
        "muted": "\033[90m",
        "text": "\033[97m",
    },
    "obsidian": {
        "desc": "Alto contraste minimalista prata + azul gelo",
        "primary": "\033[97m",
        "accent": "\033[94m",
        "ok": "\033[92m",
        "warn": "\033[93m",
        "danger": "\033[91m",
        "muted": "\033[90m",
        "text": "\033[37m",
    },
    "emerald": {
        "desc": "Terminal tatico verde esmeralda + ciano",
        "primary": "\033[92m",
        "accent": "\033[96m",
        "ok": "\033[32m",
        "warn": "\033[93m",
        "danger": "\033[91m",
        "muted": "\033[90m",
        "text": "\033[97m",
    },
    "amber": {
        "desc": "Retro-futurista ambar + ouro",
        "primary": "\033[93m",
        "accent": "\033[33m",
        "ok": "\033[92m",
        "warn": "\033[93m",
        "danger": "\033[91m",
        "muted": "\033[90m",
        "text": "\033[97m",
    },
    "mono": {
        "desc": "Sem cores ANSI (acessibilidade / TTY basico)",
        "primary": "",
        "accent": "",
        "ok": "",
        "warn": "",
        "danger": "",
        "muted": "",
        "text": "",
    },
}

LOGO_LINES = [
    r"   ___  _   _ _____ __   __    ___  ____  ",
    r"  / _ \| \ | |_   _|\ \ / /   / _ \/ ___| ",
    r" | | | |  \| | | |   \ V /   | | | \___ \ ",
    r" | |_| | |\  |_| |_  / . \   | |_| |___) |",
    r"  \___/|_| \_|_____|/_/ \_\   \___/|____/ ",
]


def _enable_windows_ansi() -> bool:
    if not sys.platform.startswith("win"):
        return True
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        mode = ctypes.c_ulong()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        # ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:
        return False


class ThemeEngine:
    def __init__(self, theme_name: str = "cyber", force_color=None):
        self.name = theme_name if theme_name in THEMES else "cyber"
        if force_color is not None:
            self.enabled = bool(force_color)
        else:
            no_color = bool(os.environ.get("NO_COLOR"))
            is_tty = hasattr(sys.stdout, "isatty") and sys.stdout.isatty()
            self.enabled = (not no_color) and is_tty and _enable_windows_ansi()

    def set_theme(self, name: str) -> str:
        key = (name or "").strip().lower()
        if key not in THEMES:
            return "[ERRO] tema desconhecido: '%s'. Disponiveis: %s" % (
                key,
                ", ".join(sorted(THEMES)),
            )
        self.name = key
        return "Tema visual ativo: %s - %s" % (key, THEMES[key]["desc"])

    def _c(self, role: str) -> str:
        if not self.enabled or self.name == "mono":
            return ""
        return THEMES[self.name].get(role, "")

    def style(self, text: str, role: str = "text", bold: bool = False) -> str:
        code = self._c(role)
        if not code and not (bold and self.enabled and self.name != "mono"):
            return text
        prefix = (BOLD if bold else "") + code
        return "%s%s%s" % (prefix, text, RESET)

    def render_banner(self, sys_name: str, version: str, core_name: str, origin: str, mode: str, agents_count: int, audit_ok: bool) -> str:
        border = self.style("+" + "=" * 58 + "+", "muted")
        logo = "\n".join(self.style(ln, "primary", bold=True) for ln in LOGO_LINES)
        audit_badge = self.style("SHA-256 OK", "ok", bold=True) if audit_ok else self.style("AUDITORIA ALERTA", "danger", bold=True)
        info1 = "  %s %s  |  nucleo ativo: %s (%s)" % (
            self.style(sys_name, "text", bold=True),
            self.style("v" + version, "accent"),
            self.style(core_name, "primary", bold=True),
            origin,
        )
        info2 = "  modo: %s  |  agentes: %d  |  tema: %s  |  %s" % (
            self.style(mode, "accent", bold=True),
            agents_count,
            self.name,
            audit_badge,
        )
        tip = self.style("  dica: /help | /tour | /templates | /theme | --gui", "muted")
        return "\n".join([border, logo, border, info1, info2, tip, border])

    def prompt(self, mode: str = "padrao") -> str:
        if mode == "padrao":
            return self.style("onix", "primary", bold=True) + self.style("> ", "accent", bold=True)
        return (
            self.style("onix", "primary", bold=True)
            + self.style("[%s]" % mode, "accent")
            + self.style("> ", "accent", bold=True)
        )

    def colorize_output(self, text: str) -> str:
        """Aplica colorizacao semantica por linha (preserva texto puro quando sem cor)."""
        if not text or not self.enabled or self.name == "mono":
            return text
        out = []
        for line in text.splitlines():
            upper = line.upper()
            if any(tok in upper for tok in ("[ERRO]", "[NEGADO]", "[INTRUSAO]", "[ALERTA", "[RISCO]", "[ISOLADO]", "FALHOU", "CRITICO")):
                out.append(self.style(line, "danger", bold="[INTRUSAO]" in upper or "CRITICO" in upper))
            elif any(tok in upper for tok in ("[OK]", "SELFTEST OK", "HEALTHY", "MUITO FORTE", "FORTE")):
                out.append(self.style(line, "ok"))
            elif any(tok in upper for tok in ("[AVISO]", "[DRY-RUN]", "[CANCELADO]", "[SIMULACAO]", "[EXPOSTA]")):
                out.append(self.style(line, "warn"))
            elif line.startswith(("[ONIX", "[TEMPLATE", "===", "---", "+===")):
                out.append(self.style(line, "primary", bold=True))
            else:
                out.append(line)
        return "\n".join(out)
