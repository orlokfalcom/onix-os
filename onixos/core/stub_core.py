from onixos.core.ai_core import AICore
from onixos.core.intent import Intent, Action


class StubCore(AICore):
    """Nucleo provisorio, sem IA.

    Interpreta comandos diretos em portugues simples e os converte em
    Actions. Serve para:
      1. provar que toda a base (agents, permissoes, shell) funciona;
      2. servir de referencia exata do formato que a Onix deve produzir.
    """

    name = "stub"

    def startup(self) -> None:
        pass

    def shutdown(self) -> None:
        pass

    def interpret(self, user_input: str) -> Intent:
        text = user_input.strip()
        low = text.lower()
        intent = Intent(raw_input=text)

        if low.startswith(("abrir ", "open ")):
            app = text.split(" ", 1)[1].strip()
            intent.actions.append(
                Action("apps", "open", {"app": app}, f"Abrir aplicativo: {app}")
            )
            intent.reply = f"Abrindo {app}..."

        elif low.startswith("listar ") or low == "listar":
            parts = text.split(" ", 1)
            path = parts[1].strip() if len(parts) > 1 else "."
            intent.actions.append(Action("files", "list", {"path": path}, f"Listar {path}"))
            intent.reply = f"Listando {path}..."

        elif low.startswith("ler "):
            path = text.split(" ", 1)[1].strip()
            intent.actions.append(Action("files", "read", {"path": path}, f"Ler {path}"))
            intent.reply = f"Lendo {path}..."

        elif low.startswith("escrever "):
            # formato: escrever <arquivo> : <conteudo>
            rest = text.split(" ", 1)[1]
            if ":" in rest:
                path, content = rest.split(":", 1)
                intent.actions.append(
                    Action(
                        "files", "write",
                        {"path": path.strip(), "content": content.strip()},
                        f"Escrever em {path.strip()}",
                    )
                )
                intent.reply = f"Preparando gravacao em {path.strip()}..."
            else:
                intent.reply = "Uso: escrever <arquivo> : <conteudo>"

        elif low.startswith("criar pasta "):
            path = text.split(" ", 2)[2].strip()
            intent.actions.append(Action("files", "mkdir", {"path": path}, f"Criar pasta {path}"))
            intent.reply = f"Criando pasta {path}..."

        elif low in ("sistema", "status", "sysinfo"):
            intent.actions.append(
                Action("system", "info", {}, "Coletar informacoes do sistema")
            )
            intent.reply = "Coletando informacoes do sistema..."

        elif low.startswith(("eco ", "echo ")):
            intent.reply = text.split(" ", 1)[1]

        else:
            intent.reply = (
                "[stub] Nao entendi. Comandos que o stub entende:\n"
                "  abrir <app> | listar <pasta> | ler <arquivo>\n"
                "  escrever <arquivo> : <texto> | criar pasta <nome>\n"
                "  sistema | eco <texto>"
            )

        return intent
