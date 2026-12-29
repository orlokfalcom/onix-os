"""OnixSystemHub - Barramento Unificado do Ecossistema Onix OS v3.0.

Conecta todos os 8 subsistemas em uma unica fonte de verdade no boot:
  1. Nucleo Cognitivo Onix IA 16D / 512 camadas (`OnixCore` / `OnixBrain`)
  2. Router Zero-Trust + 13 Agentes Fechados + RBAC + Dominios
  3. Enforcement Unix/BSD (OpenBSD Pledge/Unveil, FreeBSD Capsicum, NetBSD Veriexec,
     illumos SMF + MINIX 3 Reincarnation Server, Plan 9 9P, DTrace quantize())
  4. Padroes GitHub OS (seL4 Capabilities, Flatcar Ignition, Haiku BFS, Asterinas TCB,
     GrapheneOS Ed25519, bootc)
  5. Onix Office Pro + Assistente IA conectado ao OnixBrain
  6. Suite Kali Linux SecOps & DFIR (8 categorias + Undercover)
  7. Motores Nativos Poliglotas (C11, Rust, C#, Node.js ESM)
  8. Telemetria RAM/Swap/Disco + Trilha SHA-256 + EventBus
"""

import json
import os
import platform
import time

from onixos import __version__
from onixos.agents import build_agents
from onixos.core.dtrace_probes import get_dtrace_engine
from onixos.core.logging_core import log_recoverable
from onixos.core.mcp_server import MCP_PROTOCOL_VERSION, MCP_TOOLS_SPEC
from onixos.core.prompt_engine import PromptEngine
from onixos.core.router import Router
from onixos.core.time_travel import TimeTravelEngine
from onixos.core.watchdog import SystemWatchdog
from onixos.core_loader import load_core
from onixos.security.audit import AuditLog
from onixos.security.native_bridge import get_native_bridge
from onixos.security.permissions import PermissionPolicy


class OnixSystemHub:
    """Orquestrador unificado que interliga todos os subsistemas do Onix OS."""

    def __init__(self, config, core, origin: str, policy, audit_log, router, prompt_engine):
        self.config = config
        self.core = core
        self.origin = origin
        self.policy = policy
        self.audit_log = audit_log
        self.router = router
        self.prompt_engine = prompt_engine
        self.booted_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        self.security_alerts = []
        self.watchdog = SystemWatchdog()
        self.time_travel = getattr(router, "time_travel", None)

        # Conecta referencia do Hub ao Router e a todos os agentes
        setattr(self.router, "_hub_ref", self)
        for ag in self.router.agents.values():
            try:
                setattr(ag, "_hub_ref", self)
            except Exception as exc:
                log_recoverable("system_hub", "falha ao anexar _hub_ref", exc)

        # Ponte EventBus -> Telemetria central de alertas (D8 / SMF / DENY)
        self.router.event_bus.subscribe("action.deny", self._on_security_event)
        self.router.event_bus.subscribe("smf.maintenance", self._on_security_event)

    def _on_security_event(self, event: dict) -> None:
        self.security_alerts.append(event)
        if len(self.security_alerts) > 100:
            self.security_alerts.pop(0)

    @classmethod
    def boot(cls, config, mode: str = None, dry_run: bool = False, core_override=None, origin_override: str = ""):
        """Inicializa todo o Onix OS de forma unificada e deterministica."""
        if core_override is not None:
            core, origin = core_override, origin_override or getattr(core_override, "name", "custom")
        else:
            core, origin = load_core(config)
        policy = PermissionPolicy(domain=config.security_domain, role=config.role)
        audit_log = AuditLog(config.audit_log_path)
        agents = build_agents(config, audit_log=audit_log, policy=policy)
        tt_dir = os.path.join(os.path.dirname(os.path.abspath(config.audit_log_path)), ".onix_timetravel")
        tt_engine = TimeTravelEngine(tt_dir)
        from onixos.security.crypto_advanced import DeclarativePolicyEngine

        dp_path = getattr(config, "declarative_policy_path", "") or ""
        decl_pol = DeclarativePolicyEngine(policy_path=dp_path)
        router = Router(
            agents,
            policy,
            dry_run=dry_run,
            audit_log=audit_log,
            time_travel=tt_engine,
            declarative_policy=decl_pol,
        )
        prompt_engine = PromptEngine(mode=mode or config.default_mode)
        return cls(config, core, origin, policy, audit_log, router, prompt_engine)

    def run(self, command: str, confirm_fn=None) -> tuple:
        """Executa um comando ou frase em linguagem natural pelo pipeline unificado."""
        intent = self.prompt_engine.interpret(self.core, command)
        output = self.router.execute(intent, confirm_fn=confirm_fn)
        return intent, output

    def run_watchdog(self, auto_heal: bool = True) -> dict:
        return self.watchdog.run_cycle(hub=self, auto_heal=auto_heal)

    def health_matrix(self) -> dict:
        """Retorna matriz estruturada de todos os 8 subsistemas integrados."""
        from onixos.agents.system_agent import get_disk_stats, get_memory_stats
        from onixos.brain import OnixBrain
        from onixos.security.attestation import compute_tcb_metrics

        root_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        audit_ok, audit_events, _ = self.audit_log.verify_chain()
        brain_obj = getattr(self.core, "brain", None) or OnixBrain()
        brain_st = brain_obj.status()
        smf_on = sum(1 for s in self.router.smf._services.values() if s["state"] == "online")
        smf_tot = len(self.router.smf._services)
        tcb = compute_tcb_metrics(root_dir)
        nat = get_native_bridge().status()
        mem = get_memory_stats()
        dsk = get_disk_stats(getattr(self.config, "workdir", ".") or ".")
        dt = get_dtrace_engine().stats()
        tt_steps = self.time_travel.list_steps(limit=200) if self.time_travel is not None else []
        tt_undo = sum(1 for x in tt_steps if x.get("undo_ready"))
        tt_chain_ok = self.time_travel.verify_chain()[0] if self.time_travel is not None else False

        return {
            "schema": "onix-system-hub/5.0",
            "system": getattr(self.config, "system_name", "Onix OS"),
            "version": __version__,
            "booted_utc": self.booted_utc,
            "platform": "%s %s" % (platform.system(), platform.release()),
            "core": {"name": self.core.name, "origin": self.origin},
            "security": {
                "domain": self.policy.domain,
                "role": self.policy.role,
                "audit_chain_ok": audit_ok,
                "audit_events": audit_events,
                "pledge_promises": len(self.router.pledge_guard.promises),
                "capsicum_mode": self.router.pledge_guard.capsicum_mode,
                "sel4_caps_total": len(self.router.cap_broker._caps),
                "security_alerts": len(self.security_alerts),
            },
            "subsystems": {
                "brain_16d": {
                    "ok": bool(brain_st["state_loaded"]),
                    "layers": brain_st["total_layers"],
                    "dimensions": brain_st["dimensions_count"],
                    "memories": brain_st["semantic_memories"],
                    "wiki_articles": brain_st["encyclopedia_articles"],
                    "d8_vigilance": brain_st["immune_vigilance"],
                },
                "agents_router": {
                    "ok": len(self.router.agents) >= 13,
                    "count": len(self.router.agents),
                    "names": sorted(self.router.agents.keys()),
                },
                "unix_bsd": {
                    "ok": smf_on == smf_tot,
                    "smf_online": smf_on,
                    "smf_total": smf_tot,
                    "dtrace_probes": len(dt),
                },
                "github_os": {
                    "ok": tcb["memory_safe_pct"] >= 90.0,
                    "memory_safe_pct": tcb["memory_safe_pct"],
                    "c11_tcb_loc": tcb["c11_tcb_loc"],
                    "external_deps": tcb["external_dependencies"],
                },
                "office_pro": {"ok": "office" in self.router.agents, "ai_brain_linked": True},
                "kali_secops": {"ok": "secops" in self.router.agents, "categories": 8},
                "native_ffi": {
                    "ok": True,
                    "c11": bool(nat.get("c_active")),
                    "rust": bool(nat.get("rust_active")),
                    "csharp": bool(nat.get("csharp_active")),
                },
                "resources": {
                    "ok": bool(mem.get("ok") and dsk.get("ok")),
                    "ram_pct": mem.get("pct", 0),
                    "disk_pct": dsk.get("pct", 0),
                },
                "time_travel": {
                    "ok": (self.time_travel is not None) and tt_chain_ok,
                    "chain_ok": tt_chain_ok,
                    "steps": len(tt_steps),
                    "undo_ready": tt_undo,
                },
                "mcp_zero_trust": {
                    "ok": True,
                    "protocol": MCP_PROTOCOL_VERSION,
                    "tools_count": len(MCP_TOOLS_SPEC),
                },
            },
        }

    def format_unified_report(self, fmt: str = "text") -> str:
        m = self.health_matrix()
        if str(fmt or "").strip().lower() == "json":
            return json.dumps(m, indent=2, ensure_ascii=False)
        s = m["subsystems"]
        sec = m["security"]
        b = s["brain_16d"]
        u = s["unix_bsd"]
        g = s["github_os"]
        n = s["native_ffi"]
        r = s["resources"]
        tt = s["time_travel"]
        mc = s["mcp_zero_trust"]
        nat_list = [k.upper() for k in ("c11", "rust", "csharp") if n[k]] or ["PYTHON-STDLIB"]
        return "\n".join([
            "====================================================================",
            "  ONIX OS v%s - HUB UNIFICADO (10 SUBSISTEMAS INTEGRADOS)" % m["version"],
            "====================================================================",
            "  Nucleo IA Ativo   : %s (origem=%s) | Plataforma: %s" % (m["core"]["name"], m["core"]["origin"], m["platform"]),
            "  Zero-Trust Ativo  : dom=%s | role=%s | SHA-256=%s (%d eventos)"
            % (sec["domain"].upper(), sec["role"].upper(), "OK" if sec["audit_chain_ok"] else "ALERTA", sec["audit_events"]),
            "  [1] Cerebro 16D   : %dD / %dL | Mem=%d | Wiki=%d | D8=%.2f"
            % (b["dimensions"], b["layers"], b["memories"], b["wiki_articles"], b["d8_vigilance"]),
            "  [2] Agentes Core  : %d agentes fechados (%s)" % (s["agents_router"]["count"], ", ".join(s["agents_router"]["names"])),
            "  [3] Unix / BSD    : SMF=%d/%d ONLINE | Pledge=%d promessas | Capsicum=%s | DTrace=%d sondas"
            % (u["smf_online"], u["smf_total"], sec["pledge_promises"], "ON" if sec["capsicum_mode"] else "OFF", u["dtrace_probes"]),
            "  [4] GitHub OS     : TCB Memory-Safe=%.2f%% (%dL C11) | Deps=%d | seL4 Caps=%d"
            % (g["memory_safe_pct"], g["c11_tcb_loc"], g["external_deps"], sec["sel4_caps_total"]),
            "  [5] Office Pro IA : Writer/Calc/Slides/Pivot/OOXML/PDF conectado ao OnixBrain 16D",
            "  [6] Kali SecOps   : %d categorias DFIR/SecOps + Loopback Guard + Undercover" % s["kali_secops"]["categories"],
            "  [7] Nativos FFI   : %s + Spatial Web Shell Loopback" % " + ".join(nat_list),
            "  [8] Recursos Host : RAM=%s%% | Disco=%s%% | Alertas EventBus=%d" % (r["ram_pct"], r["disk_pct"], sec["security_alerts"]),
            "  [9] Time-Travel   : SHA-256=%s | %d passo(s) | %d checkpoint(s) reversiveis (Diff/Undo/Replay/Proof)"
            % ("OK" if tt.get("chain_ok") else "ALERTA", tt["steps"], tt["undo_ready"]),
            "  [10] MCP Kernel   : MCP %s | %d ferramentas Zero-Trust (stdio + HTTP POST /mcp)"
            % (mc["protocol"], mc["tools_count"]),
            "====================================================================",
        ])

    def shutdown(self) -> None:
        self.core.shutdown()
