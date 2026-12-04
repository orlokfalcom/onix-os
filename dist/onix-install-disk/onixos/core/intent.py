"""Linguagem franca do sistema: Action e Intent.

Todo nucleo de IA (stub ou Onix) produz Intent contendo Actions.
Nenhum nucleo executa nada: so descreve o que deve ser feito.
"""

from dataclasses import dataclass, field


@dataclass
class Action:
    agent: str                      # "files" | "apps" | "system" | ...
    verb: str                       # "list" | "read" | "write" | "mkdir" | "open" | "info"
    args: dict = field(default_factory=dict)
    description: str = ""           # texto legivel (confirmacoes e logs)
    requires_confirm: bool = False


@dataclass
class Intent:
    raw_input: str = ""             # entrada original do usuario
    reply: str = ""                 # resposta textual da IA
    actions: list = field(default_factory=list)  # list[Action]
