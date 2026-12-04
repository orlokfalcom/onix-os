"""Onix OS - sistema orientado a IA (base executavel).

Camadas:
    shell     -> console interativo (REPL)
    core      -> AICore (nucleo plugavel), Intent/Action, Router
    security  -> politica central de permissoes
    agents    -> executores de verbos fechados (files, apps, system)

O nucleo de IA apenas DECIDE (produz Intent/Action).
Quem EXECUTA sao os agentes, sempre sob a politica de permissoes.
"""

__version__ = "0.1.0"
__all__ = ["__version__"]
