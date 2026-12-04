"""Contrato abstrato AICore - O CONTRATO DA ONIX.

Regra de ouro: todo o resto do sistema conversa apenas com AICore,
nunca com um modelo, API ou biblioteca especifica.
"""

from abc import ABC, abstractmethod

from onixos.core.intent import Intent


class AICore(ABC):
    name: str = "abstract"

    def startup(self) -> None:
        """Chamado 1x no boot (carregar modelo, conectar API...)."""

    @abstractmethod
    def interpret(self, user_input: str) -> Intent:
        """Converte texto livre do usuario em Intent (reply + actions)."""
        raise NotImplementedError

    def shutdown(self) -> None:
        """Chamado no encerramento do sistema."""
