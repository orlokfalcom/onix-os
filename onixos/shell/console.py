"""Console - REPL interativo do Onix OS com suporte a prompts avancados e Linux/POSIX."""

import os
import signal
import sys

from onixos.core.help_system import HelpSystem
from onixos.core.prompt_engine import (
    PROMPT_MODES,
    PROMPT_TEMPLATES,
    PromptEngine,
    is_sensitive_command,
)
from onixos.shell.theme import THEMES, ThemeEngine

YES = {"s", "sim", "y", "yes"}

COMPLETION_WORDS = [
    "/help",
    "/commands",
    "/comandos",
    "/guide",
    "/tour",
    "/status",
    "/agents",
    "/core",
    "/audit",
    "/doctor",
    "/siem",
    "/vault",
    "/health",
    "/events",
    "/reset",
    "/mode",
    "/theme",
    "/templates",
    "/run",
    "/history",
    "/exit",
    "comandos",
    "onix-ia",
    "v7",
    "v7 status",
    "v7 provas",
    "v7 pensar",
    "v7 orcamento",
    "pensar-v7",
    "tautologia",
    "bhaskara",
    "provas",
    "quantico",
    "sre",
    "sre preflight",
    "sre metrics",
    "sre backup",
    "office guard",
    "compliance",
    "compliance json",
    "timeline",
    "diff",
    "proof",
    "rollback",
    "rollback-burst",
    "replay",
    "replay-matrix",
    "merkle",
    "branch",
    "branch listar",
    "branch criar",
    "branch merge",
    "shamir",
    "cofre shamir",
    "office typst",
    "sandbox",
    "hwkey",
    "hwkey test",
    "formal-verify",
    "llm",
    "p2p-sync",
    "amnesic",
    "plugins",
    "politicas",
    "a2a",
    "pqc",
    "slsa",
    "mitre",
    "sigma",
    "chaos-drill",
    "quarentena",
    "mcp",
    "hub",
    "watchdog",
    "memoria",
    "ferramentas",
    "plataforma",
    "kali",
    "escudo ips",
    "escudo lockdown",
    "escudo liberar",
    "forense-pack",
    "forense-verificar",
    "sistema",
    "sistema snapshot",
    "sistema doctor",
    "doctor",
    "snapshot",
    "cofre status",
    "cofre listar",
    "auditoria siem",
    "office status",
    "office calc",
    "office doc",
    "office xlsx",
    "office slides",
    "listar",
    "ler",
    "metadados",
    "buscar",
    "escrever",
    "copiar",
    "mover",
    "recortar",
    "criar pasta",
    "abrir",
    "processos",
    "processo",
    "cgroups",
    "portas-pid",
    "hardware inventario",
    "hardware usb",
    "hardware energia",
    "hardware discos",
    "rede interfaces",
    "rede rotas",
    "rede dns",
    "rede firewall",
    "hardening",
    "relatorio",
    "relatorio json",
    "nativos",
    "fim baseline",
    "fim verificar",
    "segredos",
    "entropia",
    "auditoria",
    "simular",
    "senha",
    "hexdump",
    "cabecalho",
    "escudo matriz",
    "escudo persistencia",
    "escudo exfiltracao",
    "escudo isca",
    "escudo verificar",
    "escudo analisar",
    "linux info",
    "linux servicos",
    "linux kernel",
    "linux forense",
    "linux privacidade",
    "linux recursos",
    "linux systemd",
    "linux compat",
    "ajuda",
    "guia",
    "tour",
] + ["@" + k for k in sorted(PROMPT_TEMPLATES)]


def confirm_prompt(action) -> bool:
    try:
        answer = input(
            "Confirmar: %s? (s/N) "
            % (action.description or "%s.%s" % (action.agent, action.verb))
        )
    except (KeyboardInterrupt, EOFError):
        print()
        return False
    return answer.strip().lower() in YES


class Console:
    def __init__(self, config, core, origin, router, prompt_engine=None, theme=None):
        self.config = config
        self.core = core
        self.origin = origin
        self.router = router
        self.prompt_engine = prompt_engine or PromptEngine()
        self.help_system = HelpSystem()
        self.theme = theme or ThemeEngine()
        self._running = True
        self._readline = None
        self._history_file = os.path.join(os.path.expanduser("~"), ".onix_history")

    def _setup_posix_and_readline(self) -> None:
        # Sinais POSIX para encerramento gracioso em Linux/Docker/systemd
        def _stop_handler(signum, frame):
            self._running = False
            raise EOFError

        for sig_name in ("SIGTERM", "SIGHUP"):
            sig = getattr(signal, sig_name, None)
            if sig is not None:
                try:
                    signal.signal(sig, _stop_handler)
                except (OSError, ValueError):
                    pass

        # Readline nativo no Linux/macOS (tab-completion e historico com setas)
        if not sys.stdin.isatty():
            return
        try:
            import readline

            self._readline = readline
            if os.path.isfile(self._history_file):
                try:
                    readline.read_history_file(self._history_file)
                except OSError:
                    pass
            readline.set_history_length(200)

            def _completer(text, state):
                matches = [w for w in COMPLETION_WORDS if w.startswith(text)]
                # Completa IDs reais da timeline Time-Travel (step-XXXX)
                if text.startswith("step-") and getattr(self.router, "time_travel", None) is not None:
                    try:
                        for row in self.router.time_travel.list_steps(limit=40):
                            sid = str(row.get("step_id", ""))
                            if sid.startswith(text) and sid not in matches:
                                matches.append(sid)
                    except Exception:
                        pass
                if not matches and text:
                    # Completa caminhos locais respeitando File Jail quando ativo
                    from onixos.security.permissions import check_file_jail

                    dirname = os.path.dirname(text) or "."
                    prefix = os.path.basename(text)
                    try:
                        for entry in sorted(os.listdir(dirname)):
                            if entry.startswith(prefix):
                                cand = os.path.join(dirname, entry) if dirname != "." else entry
                                if not check_file_jail(self.config, os.path.abspath(cand)):
                                    matches.append(cand)
                    except OSError:
                        pass
                return matches[state] if state < len(matches) else None

            readline.set_completer(_completer)
            readline.parse_and_bind("tab: complete")
        except Exception:
            self._readline = None

    def _save_history(self) -> None:
        if self._readline is None:
            return
        try:
            self._readline.write_history_file(self._history_file)
            if os.name == "posix":
                os.chmod(self._history_file, 0o600)
        except OSError:
            pass

    def _prompt_label(self) -> str:
        return self.theme.prompt(self.prompt_engine.mode)

    def banner(self) -> str:
        audit_ok = True
        if self.router.audit_log is not None:
            audit_ok, _, _ = self.router.audit_log.verify_chain()
        return self.theme.render_banner(
            self.config.system_name,
            self.config.version,
            self.core.name,
            self.origin,
            self.prompt_engine.mode,
            len(self.router.agents),
            audit_ok,
        )

    def handle_internal(self, line: str) -> bool:
        """Processa comando /x. Retorna False para encerrar."""
        parts = line.split(None, 2)
        cmd = parts[0].lower()
        if cmd in ("/exit", "/sair", "/quit"):
            return False
        if cmd in ("/help", "/ajuda"):
            query = line[len(cmd):].strip()
            print(self.help_system.search(query, active_mode=self.prompt_engine.mode))
        elif cmd in ("/commands", "/comandos"):
            cat = line[len(cmd):].strip()
            print(self.help_system.list_commands(cat))
        elif cmd in ("/guide", "/guia"):
            topic = line[len(cmd):].strip()
            print(self.help_system.guide(topic))
        elif cmd == "/tour":
            print(self.help_system.tour())
        elif cmd == "/status":
            print("nucleo  : %s (%s)" % (self.core.name, self.origin))
            print("dominio : %s" % getattr(self.router.policy, "domain", getattr(self.config, "security_domain", "work")))
            print("papel   : %s" % getattr(self.router.policy, "role", getattr(self.config, "role", "operator")))
            print("agentes : %d" % len(self.router.agents))
            print("modo    : %s" % self.prompt_engine.mode)
            print("dry-run : %s" % ("sim" if self.router.dry_run else "nao"))
        elif cmd == "/doctor":
            self.process("sistema doctor")
        elif cmd == "/siem":
            self.process("auditoria siem 10")
        elif cmd == "/vault":
            self.process("cofre status")
        elif cmd == "/agents":
            for name, agent in sorted(self.router.agents.items()):
                print("  %-8s %s" % (name, ", ".join(sorted(agent.capabilities))))
        elif cmd == "/core":
            print("nucleo ativo: %s (%s)" % (self.core.name, self.origin))
        elif cmd == "/audit":
            audit = self.router.audit_log
            if audit is None:
                print("auditoria: desativada")
            else:
                ok, _, msg = audit.verify_chain()
                print("[%s] %s" % ("OK" if ok else "ALERTA", msg))
        elif cmd == "/health":
            print(self.router.supervisor.report(self.router.agents.keys()))
        elif cmd == "/events":
            limit = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 10
            events = self.router.event_bus.recent(limit)
            if not events:
                print("Nenhum evento no EventBus.")
            else:
                for ev in events:
                    print("  %s [%-16s] %s" % (ev["ts"], ev["topic"], ev["payload"]))
        elif cmd == "/reset":
            target = parts[1] if len(parts) > 1 else ""
            print(self.router.supervisor.reset(target))
        elif cmd == "/mode":
            if len(parts) < 2:
                print("Modo atual: %s" % self.prompt_engine.mode)
                for m, desc in sorted(PROMPT_MODES.items()):
                    print("  %-8s %s" % (m, desc))
            else:
                print(self.prompt_engine.set_mode(parts[1]))
        elif cmd == "/theme":
            if len(parts) < 2:
                print("Tema atual: %s (ANSI: %s)" % (self.theme.name, "ativo" if self.theme.enabled else "off"))
                for tname, meta in sorted(THEMES.items()):
                    print("  %-10s %s" % (tname, meta["desc"]))
            else:
                print(self.theme.set_theme(parts[1]))
        elif cmd == "/templates":
            print(self.prompt_engine.list_templates())
        elif cmd == "/run":
            if len(parts) < 2:
                print("Uso: /run <template> [arg]")
            else:
                arg = parts[2] if len(parts) > 2 else ""
                self.process("@%s %s" % (parts[1], arg))
        elif cmd == "/history":
            limit = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 15
            hist = self.prompt_engine.history
            if not hist:
                print("Historico vazio.")
            else:
                start = max(0, len(hist) - limit)
                for idx in range(start, len(hist)):
                    print("  %3d  %s" % (idx + 1, hist[idx]))
        else:
            print("comando interno desconhecido: %s (use /help)" % cmd)
        return True

    def _scrub_readline_secret(self, line: str) -> None:
        """Remove linha sensivel (ex.: senha ...) do historico readline antes de persistir."""
        if self._readline is None or not is_sensitive_command(line):
            return
        try:
            length = self._readline.get_current_history_length()
            if length > 0:
                self._readline.remove_history_item(length - 1)
        except Exception:
            pass

    def process(self, line: str) -> None:
        self._scrub_readline_secret(line)
        resolved = self.prompt_engine.resolve_history(line)
        if resolved != line:
            print("[HIST] %s" % resolved)
        self.prompt_engine.record(resolved)
        intent = self.prompt_engine.interpret(self.core, resolved)
        if intent.reply and intent.actions:
            print(self.theme.colorize_output(intent.reply))
        result = self.router.execute(intent, confirm_fn=confirm_prompt)
        if result:
            print(self.theme.colorize_output(result))

    def run(self) -> None:
        self._setup_posix_and_readline()
        print(self.banner())
        try:
            while self._running:
                try:
                    line = input(self._prompt_label()).strip()
                except (KeyboardInterrupt, EOFError):
                    print()
                    break
                if not line:
                    continue
                if line.startswith("/"):
                    if not self.handle_internal(line):
                        break
                    continue
                try:
                    self.process(line)
                except Exception as exc:
                    print("[ERRO] %s: %s" % (type(exc).__name__, exc))
        finally:
            self._save_history()
            try:
                self.core.shutdown()
            except Exception as exc:
                print("[AVISO] erro no shutdown do nucleo: %s" % exc)
            print("Ate logo.")
