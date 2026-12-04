from dataclasses import dataclass, field
from typing import Any


@dataclass
class Action:
    """Uma acao concreta que o sistema deve executar.

    agent  -> nome do agente executor ("files", "apps", "system", ...)
    verb   -> o que fazer ("list", "open", "read", "write", "info", ...)
    args   -> argumentos do verbo
    description -> texto legivel sobre a acao (usado em confirmacoes/log)
    """

    agent: str
    verb: str
    args: dict[str, Any] = field(default_factory=dict)
    description: str = ""
    requires_confirm: bool = False


@dataclass
class Intent:
    """Resultado da interpretacao de uma entrada do usuario pelo nucleo."""

    raw_input: str = ""
    reply: str = ""          # resposta textual da Onix para o usuario
    actions: list[Action] = field(default_factory=list)
