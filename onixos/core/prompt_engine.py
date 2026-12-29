"""PromptEngine - recursos avancados de prompts para o Onix OS.

Recursos (100% stdlib, sem execucao arbitraria):
- Perfis/modos de prompt: padrao, defesa, linux, conciso
- Templates multi-acao reutilizaveis (planos defensivos e de diagnostico)
- Encadeamento seguro de prompts separados por ';'
- Expansao deterministica de variaveis ($PWD, $HOME, $USER, $OS, $HOST)
- Historico de prompts em memoria com reexecucao (!n e !!)
"""

import getpass
import os
import platform
import socket

from onixos.core.intent import Action, Intent

PROMPT_MODES = {
    "padrao": "Modo equilibrado para administracao e consultas gerais.",
    "defesa": "Foco em seguranca defensiva, hardening, integridade e auditoria.",
    "linux": "Foco em base Linux/Debian, kernel, servicos e diagnostico POSIX.",
    "kali": "Foco em auditoria defensiva, DFIR, SecOps e ferramentas Kali Linux.",
    "conciso": "Respostas curtas e objetivas.",
}

PROMPT_TEMPLATES = {
    "auditoria-completa": {
        "description": "Hardening local + cadeia SHA-256 + servicos TCP + privacidade",
        "actions": lambda arg: [
            Action("defense", "hardening_check", {}, description="avaliar postura defensiva"),
            Action("defense", "audit_verify", {}, description="verificar cadeia de auditoria"),
            Action("linux", "services_audit", {}, description="auditar servicos TCP locais"),
            Action("linux", "privacy_check", {}, description="verificar postura de privacidade"),
        ],
    },
    "kali-auditoria": {
        "description": "Suite Kali SecOps + portas loopback + Firewall L7 + Runtime Watch eBPF",
        "actions": lambda arg: [
            Action("secops", "kali_status", {}, description="inventario Kali SecOps"),
            Action("secops", "local_ports", {"host": "127.0.0.1"}, description="auditar portas loopback"),
            Action("network", "l7_status", {}, description="status Firewall L7"),
            Action("defense", "runtime_watch", {}, description="runtime watch eBPF"),
        ],
    },
    "triagem-pasta": {
        "description": "Lista pasta + scanner de segredos + analise de entropia (arg: pasta)",
        "actions": lambda arg: [
            Action("files", "list", {"path": arg or "."}, description="listar %s" % (arg or ".")),
            Action("defense", "secret_scan", {"path": arg or "."}, description="escanear segredos em %s" % (arg or ".")),
            Action("defense", "entropy_scan", {"path": arg or "."}, description="analisar entropia em %s" % (arg or ".")),
        ],
    },
    "saude-sistema": {
        "description": "Telemetria de SO/CPU/RAM + base Linux + recursos + kernel hardening",
        "actions": lambda arg: [
            Action("system", "info", {}, description="informacoes do sistema"),
            Action("linux", "distro_info", {}, description="informacoes da base Linux"),
            Action("linux", "resources", {}, description="carga, uptime e disco"),
            Action("linux", "kernel_hardening", {}, description="hardening do kernel Linux"),
        ],
    },
    "snapshot-defensivo": {
        "description": "Verificacao de auditoria + snapshot forense JSON",
        "actions": lambda arg: [
            Action("defense", "audit_verify", {}, description="verificar cadeia de auditoria"),
            Action("linux", "forensic_snapshot", {}, description="gerar snapshot forense"),
        ],
    },
    "contra-espionagem": {
        "description": "Verificacao de canarios + persistencia/hijack + auditoria anti-exfiltracao",
        "actions": lambda arg: [
            Action("shield", "canary_check", {}, description="verificar honeytokens"),
            Action("shield", "persistence_audit", {}, description="auditar vetores de persistencia"),
            Action("shield", "net_exfil_audit", {}, description="auditar exfiltracao de rede"),
        ],
    },
    "relatorio-executivo": {
        "description": "Relatorio executivo consolidado de postura, conformidade e telemetria",
        "actions": lambda arg: [
            Action("defense", "security_report", {"fmt": arg or "text"}, description="gerar relatorio executivo"),
        ],
    },
    "auditoria-so": {
        "description": "Auditoria completa de SO: processos, cgroups, hardware/USB, discos, rede e firewall",
        "actions": lambda arg: [
            Action("process", "list", {"limit": 10}, description="listar top 10 processos"),
            Action("process", "cgroups", {}, description="auditar cgroups v2"),
            Action("hardware", "inventory", {}, description="inventario de hardware"),
            Action("hardware", "storage_health", {}, description="auditar discos e montagens"),
            Action("network", "firewall_status", {}, description="verificar postura de firewall"),
            Action("network", "dns_check", {}, description="auditar DNS local"),
        ],
    },
    "diagnostico-enterprise": {
        "description": "System Doctor + Snapshot NixOS SHA-256 + SIEM CEF + Status do Cofre",
        "actions": lambda arg: [
            Action("system", "doctor", {}, description="executar System Doctor"),
            Action("system", "state_snapshot", {}, description="gerar snapshot declarativo NixOS"),
            Action("defense", "siem_export", {"limit": 5}, description="exportar 5 eventos SIEM CEF"),
            Action("vault", "status", {}, description="verificar cofre criptografico"),
        ],
    },
    "office-benchmark": {
        "description": "Status do Onix Office + avaliacao da planilha Benchmark SOs",
        "actions": lambda arg: [
            Action("office", "status", {}, description="status do Onix Office Suite"),
            Action("office", "calc_eval", {"path": arg or "docs/benchmark_sistemas_operacionais.onixsheet"}, description="avaliar planilha benchmark"),
        ],
    },
    "auditoria-unix": {
        "description": "Auditoria completa Unix/BSD + GitHub OS (Pledge, Veriexec, SMF, TCB, Ed25519, 9P e DTrace)",
        "actions": lambda arg: [
            Action("system", "unix_audit", {}, description="auditoria arquitetura Unix/BSD"),
            Action("defense", "pledge_status", {}, description="status OpenBSD pledge/unveil"),
            Action("defense", "veriexec_audit", {}, description="auditoria NetBSD Veriexec SSV"),
            Action("system", "smf_status", {}, description="grafo SMF e Reincarnation Server"),
            Action("defense", "tcb_audit", {}, description="auditoria TCB Asterinas"),
            Action("defense", "attestation", {}, description="atestacao remota Ed25519"),
            Action("files", "plan9_read", {"vpath": arg or "/onix/pledge"}, description="ler Plan 9 9P"),
            Action("system", "dtrace_summary", {}, description="sondas dinamicas DTrace"),
        ],
    },
    "sistema-completo": {
        "description": "Integracao total v6.0: Hub + Doctor 11 Pilares + Compliance + Cerebro 16D + Unix/BSD + Kali + Office",
        "actions": lambda arg: [
            Action("system", "hub_status", {"fmt": "text"}, description="status Hub Unificado v6.0"),
            Action("system", "doctor", {}, description="System Doctor 11 Pilares"),
            Action("defense", "compliance_audit", {"fmt": "text"}, description="auditoria conformidade NIST/OWASP/ISO/CIS"),
            Action("system", "brain_status", {}, description="Cerebro Onix IA 16D"),
            Action("defense", "pledge_status", {}, description="OpenBSD pledge/unveil"),
            Action("defense", "veriexec_audit", {}, description="NetBSD Veriexec SSV"),
            Action("secops", "kali_status", {}, description="Suite Kali SecOps & DFIR"),
            Action("office", "status", {}, description="Onix Office Pro"),
            Action("system", "dtrace_summary", {}, description="Sondas DTrace da execucao"),
        ],
    },
    "auditoria-executiva": {
        "description": "Pacote executivo CISO/Investidor: Compliance NIST/OWASP/ISO + Doctor 11 + Watchdog 6 + Timeline + MCP",
        "actions": lambda arg: [
            Action("defense", "compliance_audit", {"fmt": "text"}, description="auditoria conformidade internacional"),
            Action("system", "doctor", {}, description="System Doctor 11 Pilares"),
            Action("system", "watchdog", {"auto_heal": True}, description="SystemWatchdog 6 Invariantes"),
            Action("system", "timeline", {"limit": 10}, description="Time-Travel Timeline"),
            Action("system", "mcp_status", {}, description="Kernel MCP Zero-Trust"),
        ],
    },
}


def is_sensitive_command(line: str) -> bool:
    """Identifica comandos com credenciais (inclusive encadeados com ';') que nao podem ir para historico."""
    for seg in (line or "").split(";"):
        tokens = seg.strip().lower().split()
        if not tokens:
            continue
        if tokens[0] in ("senha", "password", "shamir"):
            return True
        if tokens[0] in ("cofre", "vault") and len(tokens) >= 2 and tokens[1] in ("selar", "seal", "abrir", "unseal", "shamir", "recuperar", "recover"):
            return True
        if tokens[0] == "sync" and len(tokens) >= 2 and tokens[1] in ("exportar", "export", "importar", "import"):
            return True
    return False


def _is_prompt_shield_inspection(line: str) -> bool:
    """Detecta comando de inspecao forense do Prompt Shield (preserva bytes suspeitos)."""
    tokens = (line or "").strip().lower().split()
    return len(tokens) >= 2 and tokens[0] in ("escudo", "shield") and tokens[1] in ("analisar", "prompt", "scan")


class PromptEngine:
    def __init__(self, mode: str = "padrao"):
        self.mode = mode if mode in PROMPT_MODES else "padrao"
        self.history = []
        self.sanitized_count = 0

    def set_mode(self, mode: str) -> str:
        key = (mode or "").strip().lower()
        if key not in PROMPT_MODES:
            opts = ", ".join(sorted(PROMPT_MODES))
            return "[ERRO] modo desconhecido: '%s'. Opcoes: %s" % (key, opts)
        self.mode = key
        return "Modo de prompt ativo: %s - %s" % (key, PROMPT_MODES[key])

    def list_templates(self) -> str:
        lines = ["Templates de prompt disponiveis (use /run <nome> [arg] ou @<nome> [arg]):"]
        for name, meta in sorted(PROMPT_TEMPLATES.items()):
            lines.append("  %-20s %s" % (name, meta["description"]))
        return "\n".join(lines)

    def expand_vars(self, text: str) -> str:
        """Expande variaveis de contexto seguras ($PWD, $HOME, $USER, $OS, $HOST)."""
        try:
            user = getpass.getuser()
        except Exception:
            user = os.environ.get("USER") or os.environ.get("USERNAME") or "user"
        mapping = {
            "$PWD": os.getcwd(),
            "$HOME": os.path.expanduser("~"),
            "$USER": user,
            "$OS": platform.system(),
            "$HOST": socket.gethostname(),
        }
        out = text
        for var, val in mapping.items():
            if var in out:
                out = out.replace(var, val)
        return out

    def resolve_history(self, line: str) -> str:
        """Resolve !! (ultimo comando) e !n (comando #n do historico)."""
        stripped = (line or "").strip()
        if stripped == "!!":
            if not self.history:
                raise ValueError("historico vazio")
            return self.history[-1]
        if stripped.startswith("!") and stripped[1:].isdigit():
            idx = int(stripped[1:])
            if idx < 1 or idx > len(self.history):
                raise ValueError("indice de historico invalido: %d (total: %d)" % (idx, len(self.history)))
            return self.history[idx - 1]
        return line

    def record(self, line: str) -> None:
        cleaned = (line or "").strip()
        if cleaned and not cleaned.startswith("!"):
            if is_sensitive_command(cleaned):
                cleaned = "%s [REDIGIDO]" % cleaned.split()[0]
            self.history.append(cleaned)
            if len(self.history) > 200:
                self.history = self.history[-200:]

    def run_template(self, name: str, arg: str = "") -> Intent:
        key = (name or "").strip().lower()
        meta = PROMPT_TEMPLATES.get(key)
        if meta is None:
            opts = ", ".join(sorted(PROMPT_TEMPLATES))
            return Intent(
                raw_input="@%s %s" % (name, arg),
                reply="[ERRO] template desconhecido: '%s'. Disponiveis: %s" % (key, opts),
            )
        expanded_arg = self.expand_vars(arg.strip()) if arg else ""
        actions = meta["actions"](expanded_arg)
        return Intent(
            raw_input="@%s %s" % (key, expanded_arg),
            reply="[TEMPLATE:%s] Executando plano com %d acao(oes)..." % (key, len(actions)),
            actions=actions,
        )

    def _apply_mode_reply(self, reply: str) -> str:
        if not reply:
            return reply
        if self.mode == "conciso":
            lines = [ln for ln in reply.splitlines() if ln.strip()]
            return "\n".join(lines[:4])
        return reply

    def _split_commands(self, text: str) -> list:
        """Divide comandos por ';' respeitando aspas simples e duplas."""
        segments = []
        buf = []
        quote = None
        for ch in text:
            if ch in ("'", '"'):
                if quote is None:
                    quote = ch
                elif quote == ch:
                    quote = None
                buf.append(ch)
            elif ch == ";" and quote is None:
                part = "".join(buf).strip()
                if part:
                    segments.append(part)
                buf = []
            else:
                buf.append(ch)
        tail = "".join(buf).strip()
        if tail:
            segments.append(tail)
        return segments or [text]

    def sanitize_input(self, text: str) -> str:
        """Remove caracteres de controle perigosos e overrides bidi (Trojan Source)."""
        blocked = {
            "\x00", "\x1b",
            "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
            "\u2066", "\u2067", "\u2068", "\u2069",
            "\u200b", "\u200c", "\u200d", "\ufeff",
        }
        src = text or ""
        out = "".join(ch for ch in src if ch not in blocked)
        if len(out) != len(src):
            self.sanitized_count += 1
        return out

    def interpret(self, core, raw_line: str) -> Intent:
        """Executa sanitizacao, expansao de variaveis, templates (@nome) e encadeamento."""
        raw = raw_line or ""
        # Preserva caracteres suspeitos apenas quando o usuario pede inspecao forense no Prompt Shield
        if _is_prompt_shield_inspection(raw):
            intent = core.interpret(raw.strip())
            intent.reply = self._apply_mode_reply(intent.reply)
            return intent

        cleaned = self.sanitize_input(raw).strip()
        if not cleaned:
            return Intent(raw_input=raw, reply="")

        # Nao expande variaveis ($USER/$PWD) dentro de comandos 'senha'/'password'
        lower_clean = cleaned.lower()
        if lower_clean.startswith(("senha ", "password ")):
            intent = core.interpret(cleaned)
            intent.reply = self._apply_mode_reply(intent.reply)
            return intent

        expanded = self.expand_vars(cleaned)
        if not expanded:
            return Intent(raw_input=raw, reply="")

        # Encadeamento seguro com ';' respeitando aspas (exceto em 'escrever ... : ...' ou 'senha ...')
        segments = [expanded]
        lower_exp = expanded.lower()
        if ";" in expanded and not lower_exp.startswith(("escrever ", "senha ", "password ")):
            segments = self._split_commands(expanded)

        if len(segments) == 1:
            seg = segments[0]
            if seg.startswith("@"):
                parts = seg[1:].split(None, 1)
                tpl_name = parts[0] if parts else ""
                tpl_arg = parts[1] if len(parts) > 1 else ""
                return self.run_template(tpl_name, tpl_arg)
            intent = core.interpret(seg)
            intent.reply = self._apply_mode_reply(intent.reply)
            return intent

        # Multi-etapas: consolida replies e actions em um unico Intent
        replies = []
        actions = []
        for seg in segments:
            if seg.startswith("@"):
                parts = seg[1:].split(None, 1)
                sub = self.run_template(parts[0] if parts else "", parts[1] if len(parts) > 1 else "")
            else:
                sub = core.interpret(seg)
            if sub.reply:
                replies.append(self._apply_mode_reply(sub.reply))
            actions.extend(sub.actions)

        return Intent(
            raw_input=raw,
            reply="\n".join(replies),
            actions=actions,
        )
