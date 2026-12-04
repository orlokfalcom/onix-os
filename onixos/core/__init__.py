"""Nucleo: contrato AICore, linguagem franca (Intent/Action), PromptEngine e Router."""

from onixos.core.ai_core import AICore
from onixos.core.event_bus import EventBus
from onixos.core.help_system import HelpSystem
from onixos.core.intent import Action, Intent
from onixos.core.prompt_engine import PROMPT_MODES, PROMPT_TEMPLATES, PromptEngine
from onixos.core.supervisor import AgentSupervisor

__all__ = [
    "Action",
    "Intent",
    "AICore",
    "EventBus",
    "AgentSupervisor",
    "HelpSystem",
    "PromptEngine",
    "PROMPT_MODES",
    "PROMPT_TEMPLATES",
]
