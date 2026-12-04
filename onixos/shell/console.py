"""Console - REPL interativo do Onix OS."""

YES = {"s", "sim", "y", "yes"}

INTERNAL_HELP = (
    "Comandos internos:\n"
    "  /help    esta ajuda\n"
    "  /status  nucleo, agentes e modo dry-run\n"
    "  /agents  agentes e capabilities\n"
    "  /core    nucleo de IA ativo\n"
    "  /audit   integridade da trilha de auditoria\n"
    "  /exit    sair (tambem /sair, /quit, Ctrl+C, Ctrl+D)\n"
    "Qualquer outra linha e enviada ao nucleo de IA."
)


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
    def __init__(self, config, core, origin, router):
        self.config = config
        self.core = core
        self.origin = origin
        self.router = router

    def banner(self) -> str:
        return (
            "==============================================\n"
            " %s v%s\n"
            " nucleo ativo: %s (%s)\n"
            " digite /help para ajuda\n"
            "=============================================="
            % (self.config.system_name, self.config.version, self.core.name, self.origin)
        )

    def handle_internal(self, line: str) -> bool:
        """Processa comando /x. Retorna False para encerrar."""
        cmd = line.split()[0].lower()
        if cmd in ("/exit", "/sair", "/quit"):
            return False
        if cmd == "/help":
            print(INTERNAL_HELP)
        elif cmd == "/status":
            print("nucleo  : %s (%s)" % (self.core.name, self.origin))
            print("agentes : %d" % len(self.router.agents))
            print("dry-run : %s" % ("sim" if self.router.dry_run else "nao"))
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
        else:
            print("comando interno desconhecido: %s (use /help)" % cmd)
        return True

    def process(self, line: str) -> None:
        intent = self.core.interpret(line)
        if intent.reply and intent.actions:
            print(intent.reply)
        result = self.router.execute(intent, confirm_fn=confirm_prompt)
        if result:
            print(result)

    def run(self) -> None:
        print(self.banner())
        try:
            while True:
                try:
                    line = input("onix> ").strip()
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
            try:
                self.core.shutdown()
            except Exception as exc:
                print("[AVISO] erro no shutdown do nucleo: %s" % exc)
            print("Ate logo.")
