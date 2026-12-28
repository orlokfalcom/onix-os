"""AppsAgent - abre aplicativos da lista fechada com isolamento por dominio + TCC."""

import os
import subprocess
import sys

from onixos.agents.base_agent import BaseAgent
from onixos.core.packages import AppPermissionsRegistry
from onixos.security.isolation import build_isolated_command


class AppsAgent(BaseAgent):
    name = "apps"
    description = "abre aplicativos da lista fechada sob isolamento de dominio e TCC"
    capabilities = {"open", "launch_plan"}

    def _known(self) -> dict:
        return dict(getattr(self.config, "known_apps", {}) or {})

    def _domain(self) -> str:
        return getattr(self.config, "security_domain", "work") if self.config else "work"

    def _tcc_policy(self, app_key: str) -> dict:
        tcc_p = getattr(self.config, "tcc_policy_path", ".onix_app_perms.json") if self.config else ".onix_app_perms.json"
        return AppPermissionsRegistry(tcc_p).get_app_policy(app_key, domain=self._domain())

    def _build_launch(self, exe: str, app_key: str) -> tuple:
        dom = self._domain()
        tcc = self._tcc_policy(app_key)
        rw_paths = list(getattr(self.config, "file_jail_roots", []) or []) if tcc.get("filesystem_rw") else []
        eff_dom = "untrusted" if (dom == "untrusted" or not tcc.get("network", True)) else dom
        argv = build_isolated_command(eff_dom, [exe], rw_paths=rw_paths)
        return argv, eff_dom, tcc

    def do_launch_plan(self, app: str = "") -> str:
        known = self._known()
        key = str(app or "").strip().lower()
        exe = known.get(key)
        if exe is None:
            options = ", ".join(sorted(known)) or "(nenhum)"
            return "[ERRO] app desconhecido: '%s'. Permitidos: %s" % (key, options)
        argv, eff_dom, tcc = self._build_launch(exe, key)
        return (
            "Plano de execucao confinada para '%s':\n"
            "  Dominio efetivo : %s\n"
            "  TCC Rede/FS-RW  : net=%s | fs_rw=%s | cam=%s | mic=%s\n"
            "  Comando argv    : %s"
            % (
                key,
                eff_dom,
                "ON" if tcc.get("network") else "OFF",
                "ON" if tcc.get("filesystem_rw") else "RO",
                "ON" if tcc.get("camera") else "OFF",
                "ON" if tcc.get("microphone") else "OFF",
                " ".join(argv),
            )
        )

    def do_open(self, app) -> str:
        known = self._known()
        key = str(app or "").strip().lower()
        exe = known.get(key)
        if exe is None:
            options = ", ".join(sorted(known)) or "(nenhum)"
            return "[ERRO] app desconhecido: '%s'. Permitidos: %s" % (key, options)

        argv, eff_dom, _tcc = self._build_launch(exe, key)
        if sys.platform.startswith("win"):
            os.startfile(exe)  # noqa: S606 - lista fechada
            return "Aplicativo aberto: %s (%s) [dominio=%s]" % (key, exe, eff_dom)
        if sys.platform == "darwin":
            subprocess.Popen(["open", "-a", exe])
            return "Aplicativo aberto: %s (%s) [dominio=%s]" % (key, exe, eff_dom)
        subprocess.Popen(argv, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        sandbox_tag = "bwrap/unshare" if argv and argv[0] != exe else "padrao"
        return "Aplicativo aberto: %s (%s) [dominio=%s, sandbox=%s]" % (key, exe, eff_dom, sandbox_tag)
