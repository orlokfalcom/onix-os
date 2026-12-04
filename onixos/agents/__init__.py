"""Agentes executores (verbos fechados)."""

from onixos.agents.base_agent import BaseAgent
from onixos.agents.files_agent import FilesAgent
from onixos.agents.apps_agent import AppsAgent
from onixos.agents.system_agent import SystemAgent


def build_agents(config):
    """Instancia todos os agentes padrao."""
    return [FilesAgent(config), AppsAgent(config), SystemAgent(config)]


__all__ = ["BaseAgent", "FilesAgent", "AppsAgent", "SystemAgent", "build_agents"]
