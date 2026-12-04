"""AppsAgent - abre apenas aplicativos da lista fechada config.known_apps."""

import os
import subprocess
import sys

from onixos.agents.base_agent import BaseAgent


class AppsAgent(BaseAgent):
    name = "apps"
    description = "abre aplicativos da lista fechada"
    capabilities = {"open"}

    def _known(self) -> dict:
        return dict(getattr(self.config, "known_apps", {}) or {})

    def do_open(self, app) -> str:
        known = self._known()
        key = str(app or "").strip().lower()
        exe = known.get(key)
        if exe is None:
            options = ", ".join(sorted(known)) or "(nenhum)"
            return "[ERRO] app desconhecido: '%s'. Permitidos: %s" % (key, options)

        if sys.platform.startswith("win"):
            os.startfile(exe)  # noqa: S606 - lista fechada
        elif sys.platform == "darwin":
            subprocess.Popen(["open", "-a", exe])
        else:
            subprocess.Popen([exe], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return "Aplicativo aberto: %s (%s)" % (key, exe)
