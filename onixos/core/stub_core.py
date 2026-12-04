"""StubCore - nucleo provisorio deterministico (sem IA).

Tambem serve de referencia do formato de Intent/Action que a Onix
deve produzir.
"""

from onixos.core.ai_core import AICore
from onixos.core.intent import Action, Intent

HELP_TEXT = (
    "Comandos suportados:\n"
    "  abrir <app>\n"
    "  listar [pasta]\n"
    "  ler <arquivo>\n"
    "  escrever <arquivo> : <conteudo>\n"
    "  criar pasta <nome>\n"
    "  sistema | status | sysinfo\n"
    "  eco <texto>"
)


class StubCore(AICore):
    name = "stub"

    def interpret(self, user_input: str) -> Intent:
        text = (user_input or "").strip()
        intent = Intent(raw_input=user_input or "")
        if not text:
            intent.reply = HELP_TEXT
            return intent

        parts = text.split(None, 1)
        cmd = parts[0].lower()
        rest = parts[1].strip() if len(parts) > 1 else ""

        if cmd == "abrir" and rest:
            app = rest.lower()
            intent.reply = "Abrindo %s..." % app
            intent.actions.append(
                Action("apps", "open", {"app": app}, description="abrir %s" % app)
            )
        elif cmd == "listar":
            path = rest or "."
            intent.reply = "Listando %s..." % path
            intent.actions.append(
                Action("files", "list", {"path": path}, description="listar %s" % path)
            )
        elif cmd == "ler" and rest:
            intent.reply = "Lendo %s..." % rest
            intent.actions.append(
                Action("files", "read", {"path": rest}, description="ler %s" % rest)
            )
        elif cmd == "escrever" and ":" in rest:
            path, content = rest.split(":", 1)
            path, content = path.strip(), content.strip()
            if not path:
                intent.reply = "Uso: escrever <arquivo> : <conteudo>"
                return intent
            intent.reply = "Escrevendo em %s..." % path
            intent.actions.append(
                Action(
                    "files",
                    "write",
                    {"path": path, "content": content},
                    description="escrever %d caracteres em %s" % (len(content), path),
                )
            )
        elif cmd == "criar" and rest.lower().startswith("pasta "):
            name = rest[6:].strip()
            if not name:
                intent.reply = "Uso: criar pasta <nome>"
                return intent
            intent.reply = "Criando pasta %s..." % name
            intent.actions.append(
                Action("files", "mkdir", {"path": name}, description="criar pasta %s" % name)
            )
        elif cmd in ("sistema", "status", "sysinfo"):
            intent.reply = "Coletando informacoes do sistema..."
            intent.actions.append(
                Action("system", "info", {}, description="informacoes do sistema")
            )
        elif cmd == "eco":
            intent.reply = rest
        else:
            intent.reply = "Nao entendi '%s'.\n%s" % (text, HELP_TEXT)
        return intent
