from abc import ABC, abstractmethod

from onixos.core.intent import Intent


class AICore(ABC):
    """CONTRATO DO NUCLEO DE IA.

    Toda inteligencia que quiser ser o cerebro deste sistema implementa
    esta interface. O resto do OS (agents, router, shell) conversa apenas
    com esta interface - nunca com um modelo especifico.

    Para integrar a Onix futuramente: crie integrations/onix_core.py
    implementando esta classe. O sistema carrega automaticamente.
    """

    name: str = "abstract"

    @abstractmethod
    def startup(self) -> None:
        """Chamado uma vez, ao iniciar o sistema (carregar modelo, conectar API...)."""
        ...

    @abstractmethod
    def interpret(self, user_input: str) -> Intent:
        """Recebe a entrada do usuario e devolve um Intent.

        O Intent contem:
          - reply: texto de resposta para o usuario
          - actions: lista de Action(agent, verb, args) para o sistema executar
        """
        ...

    @abstractmethod
    def shutdown(self) -> None:
        """Chamado ao encerrar o sistema."""
        ...
