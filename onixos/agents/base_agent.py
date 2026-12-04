"""Contrato BaseAgent.

Um verbo so executa se estiver em `capabilities` E existir o metodo
`do_<verb>`. Nao ha caminho de execucao arbitraria.
"""

from abc import ABC


class BaseAgent(ABC):
    name: str = "base"
    description: str = ""
    capabilities: set = set()

    def __init__(self, config=None):
        self.config = config

    def handle(self, action) -> str:
        verb = action.verb
        if verb not in self.capabilities:
            return "[ERRO] verbo '%s' nao suportado pelo agente '%s'" % (verb, self.name)
        method = getattr(self, "do_" + verb, None)
        if method is None or not callable(method):
            return "[ERRO] agente '%s' nao implementa '%s'" % (self.name, verb)
        args = action.args if action.args is not None else {}
        if not isinstance(args, dict):
            return "[ERRO] argumentos invalidos para %s.%s (esperado dict)" % (self.name, verb)
        return method(**args)

    def describe(self) -> str:
        caps = ", ".join(sorted(self.capabilities))
        return "%s: %s [%s]" % (self.name, self.description, caps)
