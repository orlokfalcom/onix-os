import os
import platform
import subprocess

from onixos.agents.base_agent import BaseAgent


class AppsAgent(BaseAgent):
    """Abre aplicativos conhecidos definidos na configuracao."""

    name = "apps"
    description = "Abrir aplicativos da lista conhecida (config.known_apps)"
    capabilities = {"open"}

    def __init__(self, config):
        self.config = config

    def describe(self) -> str:
        return f"{self.name}: {self.description} | apps: {', '.join(sorted(self.config.known_apps))}"

    def do_open(self, app: str) -> str:
        key = app.strip().lower()
        target = self.config.known_apps.get(key)
        if target is None:
            return (
                f"[ERRO] app desconhecido: '{app}'. "
                f"Conhecidos: {', '.join(sorted(self.config.known_apps))}"
            )

        if platform.system() == "Windows":
            os.startfile(target)  # noqa: S606 - lista fechada em config.known_apps
        elif platform.system() == "Darwin":
            subprocess.Popen(["open", target])
        else:
            subprocess.Popen([target])

        return f"[OK] aberto: {target}"
