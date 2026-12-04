class Console:
    """Shell interativo do Onix OS.

    Toda entrada livre do usuario vai para o nucleo ativo (stub ou Onix).
    Comandos internos comecam com '/':
      /help   - ajuda
      /status - estado do sistema
      /agents - agentes carregados e capabilities
      /core   - nucleo ativo
      /exit   - encerrar
    """

    def __init__(self, config, core, core_origin: str, router):
        self.config = config
        self.core = core
        self.core_origin = core_origin
        self.router = router

    def _banner(self) -> str:
        return (
            "\n=========================================\n"
            f"  {self.config.system_name} v{self.config.version}\n"
            f"  nucleo ativo: {self.core.name} ({self.core_origin})\n"
            "=========================================\n"
            "  /help  /status  /agents  /core  /exit"
        )

    def _confirm(self, action) -> bool:
        try:
            ans = input(f"  Confirmar: {action.description}? (s/N): ")
        except (EOFError, KeyboardInterrupt):
            print()
            return False
        return ans.strip().lower() in ("s", "sim", "y", "yes")

    def _builtin(self, line: str) -> bool:
        low = line.lower()
        if low in ("/exit", "/sair", "/quit"):
            return False
        if low == "/help":
            print(
                "Digite qualquer frase/comando para o nucleo interpretar.\n"
                "Com o nucleo stub: abrir <app> | listar <pasta> | ler <arquivo> | "
                "escrever <arquivo> : <texto> | criar pasta <nome> | sistema"
            )
        elif low == "/status":
            print(f"nucleo: {self.core.name} ({self.core_origin}) | agentes: {len(self.router.agents)} | dry-run: {self.router.dry_run}")
        elif low == "/agents":
            for agent in self.router.agents.values():
                caps = ", ".join(sorted(agent.capabilities))
                print(f"  {agent.name:<8} [{caps}]")
        elif low == "/core":
            print(f"nucleo ativo: {self.core.name} (origem: {self.core_origin})")
        else:
            return True
        return True

    def run(self) -> None:
        print(self._banner())
        while True:
            try:
                line = input("onix> ").strip()
            except (EOFError, KeyboardInterrupt):
                print()
                break

            if not line:
                continue

            if line.startswith("/"):
                if not self._builtin(line):
                    break
                continue

            intent = self.core.interpret(line)
            result = self.router.execute(intent, confirm_fn=self._confirm)
            if intent.reply:
                print(intent.reply)
            if result and result != "(nada a fazer)":
                print(result)

        print("Encerrando...")
        self.core.shutdown()
