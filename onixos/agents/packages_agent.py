"""Agente de Pacotes, Loja Sandbox & Permissoes TCC (12o agente fechado Zero-Trust)."""

from onixos.agents.base_agent import BaseAgent
from onixos.core.packages import (
    CURATED_SANDBOX_CATALOG,
    TCC_CAPABILITIES,
    AppPermissionsRegistry,
    build_install_command,
    detect_package_managers,
    install_package_transactional,
    list_installed_packages,
)


class PackagesAgent(BaseAgent):
    name = "packages"
    description = "gerenciador de pacotes, catalogo sandbox e permissoes TCC/Flatseal por app"
    capabilities = {"backends", "list_installed", "tcc_status", "tcc_set", "store_catalog", "install_plan", "install_app"}

    def _registry(self) -> AppPermissionsRegistry:
        path = getattr(self.config, "tcc_policy_path", ".onix_app_perms.json") if self.config else ".onix_app_perms.json"
        return AppPermissionsRegistry(path)

    def _domain(self) -> str:
        return getattr(self.config, "security_domain", "work") if self.config else "work"

    def do_backends(self) -> str:
        info = detect_package_managers()
        lines = [
            "=== Gerenciadores de Pacotes & Sandbox Store ===",
            "  Plataforma    : %s" % info["platform"],
            "  Sandbox Store : %s" % ("PRONTA (Flatpak/Nix/Snap)" if info["sandbox_store_ready"] else "modo nativo/offline"),
        ]
        if info["managers"]:
            for name, path in sorted(info["managers"].items()):
                lines.append("  [OK] %-12s -> %s" % (name, path))
        else:
            lines.append("  [INFO] Nenhum gerenciador CLI detectado no PATH.")
        return "\n".join(lines)

    def do_list_installed(self, limit: int = 20, query: str = "") -> str:
        backend, items = list_installed_packages(limit=limit, query=query)
        lines = ["Pacotes instalados (backend=%s, filtro='%s', exibindo %d):" % (backend, query or "*", len(items))]
        if not items:
            lines.append("  (nenhum pacote retornado pelo backend nesta plataforma)")
        for pkg, ver in items:
            lines.append("  - %-38s %s" % (pkg[:38], ver[:24]))
        return "\n".join(lines)

    def do_store_catalog(self) -> str:
        lines = ["=== Catalogo Curado Onix Sandbox Store ==="]
        for app in CURATED_SANDBOX_CATALOG:
            net = "REDE=ON" if app["default_net"] else "REDE=OFF"
            lines.append("  - %-26s | %-15s | %-28s | %s" % (app["id"], app["category"], app["sandbox"], net))
        return "\n".join(lines)

    def do_tcc_status(self, app: str = "") -> str:
        reg = self._registry()
        dom = self._domain()
        if app:
            pol = reg.get_app_policy(app, domain=dom)
            lines = ["Politica TCC para '%s' (dominio=%s):" % (app, dom)]
            for cap in TCC_CAPABILITIES:
                lines.append("  %-16s : %s" % (cap, "PERMITIDO" if pol.get(cap) else "NEGADO"))
            return "\n".join(lines)
        all_pols = reg.list_policies(domain=dom)
        lines = ["=== Matriz de Permissoes TCC / Flatseal (dominio=%s) ===" % dom]
        for app_id, pol in sorted(all_pols.items()):
            allowed = [c for c in TCC_CAPABILITIES if pol.get(c)]
            lines.append("  %-24s -> [%s]" % (app_id, ", ".join(allowed) if allowed else "TUDO BLOQUEADO"))
        return "\n".join(lines)

    def do_tcc_set(self, app: str = "", capability: str = "", allowed: bool = False) -> str:
        reg = self._registry()
        try:
            res = reg.set_permission(app, capability, bool(allowed))
        except ValueError as exc:
            return "[ERRO] %s" % exc
        state = "PERMITIDO" if res["allowed"] else "NEGADO"
        return "[OK] TCC atualizado: app='%s' | permissao='%s' -> %s" % (res["app"], res["capability"], state)

    def do_install_plan(self, app: str = "") -> str:
        try:
            backend, argv = build_install_command(app)
        except ValueError as exc:
            return "[ERRO] %s" % exc
        return (
            "Plano transacional de instalacao para '%s':\n"
            "  Backend : %s\n"
            "  Comando : %s\n"
            "  Pos-inst: TCC restrito (camera=OFF, microphone=OFF, usb=OFF)"
            % (app, backend, " ".join(argv))
        )

    def do_install_app(self, app: str = "", execute: bool = False) -> str:
        reg = self._registry()
        try:
            res = install_package_transactional(app, reg, execute=bool(execute))
        except Exception as exc:
            return "[ERRO] %s" % exc
        mode_lbl = "EXECUTADO (rc=%d)" % res["returncode"] if res["executed"] else "TRANSACAO PREPARADA (dry-safe)"
        return "[OK] Loja Transacional '%s' (%s) | backend=%s | TCC restrito aplicado" % (
            res["app"], mode_lbl, res["backend"]
        )
