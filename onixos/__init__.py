"""Onix OS - sistema operacional orientado a IA com arquitetura Zero-Trust.

Camadas:
    shell     -> Console REPL com temas ANSI + OnixDesktop HUD (tkinter)
    core      -> AICore (nucleo plugavel), Intent/Action, PromptEngine,
                 Router, AgentSupervisor (Circuit Breaker), EventBus, HelpSystem
    security  -> PermissionPolicy (negar por padrao) + AuditLog (SHA-256 encadeado)
    agents    -> executores de verbos fechados (files, apps, system, defense, linux, shield)

Regra de ouro:
    O nucleo de IA apenas DECIDE (produz Intent/Action).
    Quem EXECUTA sao os agentes, sempre sob politica central e auditoria imutavel.
"""

__version__ = "1.0.0"
__all__ = ["__version__"]
