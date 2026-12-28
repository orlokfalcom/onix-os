"""Agentes executores (verbos fechados)."""

from onixos.agents.apps_agent import AppsAgent
from onixos.agents.base_agent import BaseAgent
from onixos.agents.defense_agent import DefenseAgent
from onixos.agents.files_agent import FilesAgent
from onixos.agents.hardware_agent import HardwareAgent
from onixos.agents.linux_agent import LinuxAgent
from onixos.agents.network_agent import NetworkAgent
from onixos.agents.process_agent import ProcessAgent
from onixos.agents.shield_agent import ShieldAgent
from onixos.agents.system_agent import SystemAgent


def build_agents(config, audit_log=None, policy=None):
    """Instancia todos os agentes padrao e conecta referencias defensivas."""
    files = FilesAgent(config)
    apps = AppsAgent(config)
    system = SystemAgent(config)
    linux = LinuxAgent(config, audit_log=audit_log)
    shield = ShieldAgent(config)
    process = ProcessAgent(config)
    hardware = HardwareAgent(config)
    network = NetworkAgent(config)
    registry = {}
    defense = DefenseAgent(config, audit_log=audit_log, agents_ref=registry, policy=policy)
    agents = [files, apps, system, defense, linux, shield, process, hardware, network]
    for agent in agents:
        registry[agent.name] = agent
    return agents


__all__ = [
    "BaseAgent",
    "FilesAgent",
    "AppsAgent",
    "SystemAgent",
    "DefenseAgent",
    "LinuxAgent",
    "ShieldAgent",
    "ProcessAgent",
    "HardwareAgent",
    "NetworkAgent",
    "build_agents",
]
