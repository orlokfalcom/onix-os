"""SMF Service Graph (illumos/Solaris) + Reincarnation Server (MINIX 3).

Gerencia subsistemas do Onix OS como servicos declarativos com FMRI
(`svc:/onix/<nome>:default`), grafo de dependencias, estados formais
(`online`, `degraded`, `maintenance`, `offline`) e auto-cura por reincarnacao.
"""

import time

SMF_STATES = ("online", "degraded", "maintenance", "offline")

DEFAULT_ONIX_SERVICES = (
    ("svc:/onix/audit-log:default", "Trilha Criptografica SHA-256", ()),
    ("svc:/onix/policy-engine:default", "Politica Zero-Trust & RBAC", ("svc:/onix/audit-log:default",)),
    ("svc:/onix/pledge-guard:default", "Sandbox Pledge/Unveil & Capsicum", ("svc:/onix/policy-engine:default",)),
    ("svc:/onix/agent-files:default", "Agente Files & File Jail", ("svc:/onix/policy-engine:default",)),
    ("svc:/onix/agent-defense:default", "Agente Defense, FIM & Veriexec", ("svc:/onix/policy-engine:default", "svc:/onix/audit-log:default")),
    ("svc:/onix/agent-secops:default", "Agente Kali SecOps & DFIR", ("svc:/onix/policy-engine:default",)),
    ("svc:/onix/office-engine:default", "Onix Office Pro (OOXML/Calc/IA)", ("svc:/onix/agent-files:default",)),
    ("svc:/onix/web-hud:default", "Spatial Web Shell Loopback", ("svc:/onix/policy-engine:default",)),
)


class ServiceGraphManager:
    """Supervisiona servicos SMF com dependencias e reincarnacao estilo MINIX 3."""

    def __init__(self, max_reincarnations: int = 3):
        self.max_reincarnations = max(1, int(max_reincarnations))
        self._services = {}
        for fmri, desc, deps in DEFAULT_ONIX_SERVICES:
            self.register(fmri, desc, deps=deps, state="online")

    def register(self, fmri: str, description: str, deps=(), state: str = "online") -> None:
        st = state if state in SMF_STATES else "online"
        self._services[fmri] = {
            "fmri": fmri,
            "description": str(description),
            "deps": list(deps),
            "state": st,
            "reincarnations": 0,
            "last_event": "registered",
            "updated_at": time.strftime("%H:%M:%S"),
        }

    def boot_order(self) -> list:
        """Retorna ordem topologica de inicializacao respeitando dependencias SMF."""
        visited = set()
        order = []

        def _visit(fmri):
            if fmri in visited or fmri not in self._services:
                return
            visited.add(fmri)
            for dep in self._services[fmri]["deps"]:
                _visit(dep)
            order.append(fmri)

        for key in sorted(self._services.keys()):
            _visit(key)
        return order

    def report_fault(self, fmri: str, reason: str = "fault") -> dict:
        """Reporta falha em um servico e dispara o Reincarnation Server (MINIX 3)."""
        if fmri not in self._services:
            raise KeyError("FMRI desconhecido: %s" % fmri)
        svc = self._services[fmri]
        svc["updated_at"] = time.strftime("%H:%M:%S")
        if svc["reincarnations"] < self.max_reincarnations:
            # Verifica se todas as dependencias estao online
            deps_ok = all(
                self._services.get(d, {}).get("state") == "online"
                for d in svc["deps"]
            )
            if deps_ok:
                svc["reincarnations"] += 1
                svc["state"] = "online"
                svc["last_event"] = "reincarnated (%s) #%d" % (reason, svc["reincarnations"])
            else:
                svc["state"] = "degraded"
                svc["last_event"] = "dep_degraded (%s)" % reason
        else:
            svc["state"] = "maintenance"
            svc["last_event"] = "max_reincarnations_reached (%s)" % reason
            # Propaga degradacao para dependentes (SMF dependency graph)
            for other in self._services.values():
                if fmri in other["deps"] and other["state"] == "online":
                    other["state"] = "degraded"
                    other["last_event"] = "upstream_maintenance:%s" % fmri
        return dict(svc)

    def clear_maintenance(self, fmri: str) -> dict:
        """Restaura servico de maintenance para online (como `svcadm clear`)."""
        if fmri not in self._services:
            raise KeyError("FMRI desconhecido: %s" % fmri)
        svc = self._services[fmri]
        svc["state"] = "online"
        svc["reincarnations"] = 0
        svc["last_event"] = "svcadm_clear"
        svc["updated_at"] = time.strftime("%H:%M:%S")
        for other in self._services.values():
            if fmri in other["deps"] and other["state"] == "degraded":
                other["state"] = "online"
                other["last_event"] = "upstream_restored"
        return dict(svc)

    def format_svcs(self) -> str:
        lines = [
            "=== SMF Service Graph (illumos/Solaris) & Reincarnation Server (MINIX 3) ===",
            "  %-12s %-8s %-34s %s" % ("STATE", "REINC", "FMRI", "EVENTO / DESCRICAO"),
            "  " + "-" * 78,
        ]
        for fmri in self.boot_order():
            s = self._services[fmri]
            lines.append(
                "  %-12s %-8d %-34s %s (%s)"
                % (s["state"].upper(), s["reincarnations"], fmri, s["description"], s["last_event"])
            )
        online = sum(1 for s in self._services.values() if s["state"] == "online")
        lines.append("  Resumo SMF: %d/%d servicos ONLINE | max_reincarnations=%d" % (online, len(self._services), self.max_reincarnations))
        return "\n".join(lines)
