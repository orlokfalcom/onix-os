from abc import ABC, abstractmethod


class BaseAgent(ABC):
    """Agente = as 'maos' do sistema.

    O nucleo de IA decide o que fazer; o agente executa no mundo real.
    Cada agente declara suas capabilities (verbos que sabe executar).
    Verbos nao declarados sao negados pela politica de permissoes.
    """

    name: str = "base"
    description: str = ""
    capabilities: set = set()

    def handle(self, action) -> str:
        method = getattr(self, f"do_{action.verb}", None)
        if method is None:
            raise NotImplementedError(f"agente '{self.name}' nao implementa '{action.verb}'")
        return method(**action.args)

    @abstractmethod
    def describe(self) -> str:
        ...
