"""Namespace Virtual 9P 'Everything is a File' (inspirado no Plan 9 / 9front).

Expoe telemetria, seguranca e estado vivo do Onix OS como uma arvore virtual
somente-leitura sob `/onix/`, sem acesso ao filesystem real do host:
  /onix/version
  /onix/domain
  /onix/role
  /onix/agents
  /onix/mem
  /onix/disk
  /onix/pledge
  /onix/caps
  /onix/dtrace
  /onix/audit/status
  /onix/smf/status
  /onix/tcb
"""

import os

from onixos import __version__


class Plan9VirtualFS:
    """Arvore virtual 9P somente-leitura conectada ao estado vivo do Router/SO."""

    def __init__(self, config=None, audit_log=None, agents_names=None, smf=None, root_dir: str = "", router_ref=None):
        self.router_ref = router_ref
        self.config = config
        self.audit_log = audit_log if audit_log is not None else getattr(router_ref, "audit_log", None)
        if agents_names is not None:
            self.agents_names = sorted(agents_names)
        elif router_ref is not None and getattr(router_ref, "agents", None):
            self.agents_names = sorted(router_ref.agents.keys())
        else:
            self.agents_names = []
        self.smf = smf if smf is not None else getattr(router_ref, "smf", None)
        self.root_dir = root_dir or os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

    def _normalize(self, vpath: str) -> str:
        raw = str(vpath or "/onix").strip().replace("\\", "/")
        if "\x00" in raw:
            raise PermissionError("[NEGADO] null-byte bloqueado no namespace 9P: %r" % vpath)
        if not raw.startswith("/"):
            raw = "/onix/" + raw.lstrip("/")
        parts = []
        for seg in raw.split("/"):
            if not seg or seg == ".":
                continue
            if seg == "..":
                raise PermissionError("[NEGADO] traversal bloqueado no namespace 9P: %s" % vpath)
            parts.append(seg)
        norm = "/" + "/".join(parts)
        if norm != "/onix" and not norm.startswith("/onix/"):
            raise PermissionError("[NEGADO] acesso fora do namespace virtual /onix bloqueado: %s" % vpath)
        return norm

    def _nodes(self) -> dict:
        return {
            "/onix": ["version", "domain", "role", "agents", "mem", "disk", "pledge", "caps", "dtrace", "brain", "hub", "watchdog", "ecosystem", "platform", "timeline", "mcp", "compliance", "ips", "mitre", "merkle", "plugins", "a2a", "pqc", "sigma", "v7/", "sre/", "audit/", "smf/", "tcb"],
            "/onix/v7": ["status", "ledger"],
            "/onix/sre": ["preflight", "metrics"],
            "/onix/audit": ["status"],
            "/onix/smf": ["status"],
            "/onix/version": self._read_version,
            "/onix/domain": self._read_domain,
            "/onix/role": self._read_role,
            "/onix/agents": self._read_agents,
            "/onix/mem": self._read_mem,
            "/onix/disk": self._read_disk,
            "/onix/pledge": self._read_pledge,
            "/onix/caps": self._read_caps,
            "/onix/dtrace": self._read_dtrace,
            "/onix/brain": self._read_brain,
            "/onix/hub": self._read_hub,
            "/onix/status": self._read_hub,
            "/onix/watchdog": self._read_watchdog,
            "/onix/ecosystem": self._read_ecosystem,
            "/onix/platform": self._read_platform,
            "/onix/timeline": self._read_timeline,
            "/onix/mcp": self._read_mcp,
            "/onix/compliance": self._read_compliance,
            "/onix/ips": self._read_ips,
            "/onix/mitre": self._read_mitre,
            "/onix/merkle": self._read_merkle,
            "/onix/plugins": self._read_plugins,
            "/onix/a2a": self._read_a2a,
            "/onix/pqc": self._read_pqc,
            "/onix/sigma": self._read_sigma,
            "/onix/v7/status": self._read_v7_status,
            "/onix/v7/ledger": self._read_v7_ledger,
            "/onix/sre/preflight": self._read_sre_preflight,
            "/onix/sre/metrics": self._read_sre_metrics,
            "/onix/audit/status": self._read_audit,
            "/onix/smf/status": self._read_smf,
            "/onix/tcb": self._read_tcb,
        }

    def _read_version(self) -> str:
        return "Onix OS v%s (9P Virtual Namespace)" % __version__

    def _read_domain(self) -> str:
        if self.router_ref is not None and getattr(self.router_ref, "policy", None):
            return getattr(self.router_ref.policy, "domain", "work")
        return getattr(self.config, "security_domain", "work") if self.config else "work"

    def _read_role(self) -> str:
        if self.router_ref is not None and getattr(self.router_ref, "policy", None):
            return getattr(self.router_ref.policy, "role", "operator")
        return getattr(self.config, "role", "operator") if self.config else "operator"

    def _read_agents(self) -> str:
        if not self.agents_names:
            return "(nenhum agente listado)"
        return "\n".join(self.agents_names)

    def _read_mem(self) -> str:
        from onixos.agents.system_agent import get_memory_stats

        st = get_memory_stats()
        if not st.get("ok"):
            return "mem_unavailable"
        return "total_mb=%d used_mb=%d avail_mb=%d pct=%.1f%%" % (
            st["total_bytes"] // (1024 * 1024),
            st["used_bytes"] // (1024 * 1024),
            st["avail_bytes"] // (1024 * 1024),
            st["pct"],
        )

    def _read_disk(self) -> str:
        from onixos.agents.system_agent import get_disk_stats

        st = get_disk_stats(getattr(self.config, "workdir", ".") if self.config else ".")
        if not st.get("ok"):
            return "disk_unavailable"
        return "total_gb=%.2f used_gb=%.2f free_gb=%.2f pct=%.1f%%" % (
            st["total_bytes"] / (1024.0 ** 3),
            st["used_bytes"] / (1024.0 ** 3),
            st["free_bytes"] / (1024.0 ** 3),
            st["pct"],
        )

    def _read_pledge(self) -> str:
        pg = getattr(self.router_ref, "pledge_guard", None)
        if pg is not None:
            return pg.summary()
        from onixos.security.unix_pledge import PledgeUnveilGuard

        return PledgeUnveilGuard(domain=self._read_domain()).summary()

    def _read_caps(self) -> str:
        cb = getattr(self.router_ref, "cap_broker", None)
        if cb is not None:
            return cb.summary()
        from onixos.security.capabilities import CapabilityBroker

        return CapabilityBroker().summary()

    def _read_dtrace(self) -> str:
        from onixos.core.dtrace_probes import get_dtrace_engine

        return get_dtrace_engine().format_report()

    def _read_brain(self) -> str:
        from onixos.brain import OnixBrain

        return OnixBrain().format_status()

    def _read_hub(self) -> str:
        hub = getattr(self.router_ref, "_hub_ref", None) if self.router_ref is not None else None
        if hub is not None:
            return hub.format_unified_report(fmt="text")
        from onixos.config import Config
        from onixos.core.system_hub import OnixSystemHub

        tmp = OnixSystemHub.boot(self.config or Config())
        try:
            return tmp.format_unified_report(fmt="text")
        finally:
            tmp.shutdown()

    def _read_watchdog(self) -> str:
        from onixos.core.watchdog import SystemWatchdog

        hub = getattr(self.router_ref, "_hub_ref", None) if self.router_ref is not None else None
        wd = getattr(hub, "watchdog", None) if hub is not None else SystemWatchdog()
        rep = wd.run_cycle(hub=hub, auto_heal=False)
        return wd.format_report(rep)

    def _read_ecosystem(self) -> str:
        from onixos.core.toolchain_ecosystem import format_ecosystem_report

        return format_ecosystem_report()

    def _read_platform(self) -> str:
        from onixos.core.platform_compat import format_platform_report

        return format_platform_report()

    def _read_timeline(self) -> str:
        tt = getattr(self.router_ref, "time_travel", None) if self.router_ref is not None else None
        if tt is not None:
            return tt.format_timeline(limit=12)
        from onixos.core.time_travel import TimeTravelEngine

        base = getattr(self.config, "audit_log_path", ".onix_audit.jsonl") if self.config else ".onix_audit.jsonl"
        return TimeTravelEngine(os.path.join(os.path.dirname(os.path.abspath(base)), ".onix_timetravel")).format_timeline(limit=12)

    def _read_mcp(self) -> str:
        from onixos.core.mcp_server import format_mcp_status

        return format_mcp_status(allow_mutations=False)

    def _read_compliance(self) -> str:
        from onixos.security.compliance_engine import evaluate_compliance, format_compliance_report

        hub = getattr(self.router_ref, "_hub_ref", None) if self.router_ref is not None else None
        res = evaluate_compliance(hub=hub, config=self.config, router=self.router_ref, audit_log=self.audit_log)
        return format_compliance_report(res, fmt="text")

    def _read_ips(self) -> str:
        ips = getattr(self.router_ref, "active_defense", None) if self.router_ref is not None else None
        if ips is not None:
            return ips.format_status()
        from onixos.security.active_defense import ActiveDefenseEngine

        return ActiveDefenseEngine().format_status()

    def _read_mitre(self) -> str:
        ips = getattr(self.router_ref, "active_defense", None) if self.router_ref is not None else None
        if ips is not None:
            return ips.format_mitre_heatmap(fmt="text")
        from onixos.security.active_defense import ActiveDefenseEngine

        return ActiveDefenseEngine().format_mitre_heatmap(fmt="text")

    def _read_merkle(self) -> str:
        if self.audit_log is None:
            return "merkle_unattached"
        anc = self.audit_log.merkle_anchor()
        p = anc["anchor"]["payload"]
        return "root=%s leaves=%d ed25519_ok=%s pub=%s" % (
            p["merkle_root"], p["leaves_count"], anc["verified"], anc["public_key_hex"][:24]
        )

    def _read_plugins(self) -> str:
        from onixos.core.plugin_sdk import SignedPluginRegistry

        return SignedPluginRegistry().format_status()

    def _read_a2a(self) -> str:
        import json as _json
        from onixos.security.standards_2026 import build_a2a_agent_card

        hub = getattr(self.router_ref, "_hub_ref", None) if self.router_ref is not None else None
        return _json.dumps(build_a2a_agent_card(hub=hub), indent=2, ensure_ascii=False)

    def _read_pqc(self) -> str:
        from onixos.security.standards_2026 import pqc_posture

        st = pqc_posture()
        return "mode=%s quantum_ready=%s standards=%s" % (st["mode"], st["quantum_migration_ready"], ",".join(st["standards"]))

    def _read_sigma(self) -> str:
        from onixos.security.active_defense import SigmaRuleEngine

        events = self.audit_log.tail(50) if self.audit_log is not None else []
        return SigmaRuleEngine().format_scan(events)

    def _read_v7_status(self) -> str:
        hub = getattr(self.router_ref, "_hub_ref", None) if self.router_ref is not None else None
        brain = getattr(hub.core, "brain", None) if hub is not None else None
        if brain is None:
            from onixos.brain import OnixBrain

            brain = OnixBrain()
        ver = brain.verify_reasoning_ledger()
        return (
            brain.format_status()
            + "\n  Proof Ledger v7.0  : %s (%d recibo(s))"
            % ("INTEGRA" if ver["chain_valid"] else "ADULTERADA", ver["receipts_verified"])
        )

    def _read_v7_ledger(self) -> str:
        hub = getattr(self.router_ref, "_hub_ref", None) if self.router_ref is not None else None
        brain = getattr(hub.core, "brain", None) if hub is not None else None
        if brain is None:
            from onixos.brain import OnixBrain

            brain = OnixBrain()
        ver = brain.verify_reasoning_ledger()
        return "chain_valid=%s receipts_verified=%d broken_at_seq=%s head=%s" % (
            ver["chain_valid"], ver["receipts_verified"], ver["broken_at_seq"], ver["head_receipt_sha256"]
        )

    def _read_sre_preflight(self) -> str:
        from onixos.core.sre_readiness import format_preflight_report, run_production_preflight

        hub = getattr(self.router_ref, "_hub_ref", None) if self.router_ref is not None else None
        return format_preflight_report(run_production_preflight(hub=hub, config=self.config))

    def _read_sre_metrics(self) -> str:
        from onixos.core.sre_readiness import render_prometheus_metrics

        hub = getattr(self.router_ref, "_hub_ref", None) if self.router_ref is not None else None
        return render_prometheus_metrics(hub=hub)

    def _read_audit(self) -> str:
        if self.audit_log is None:
            return "audit_unattached"
        ok, total, msg = self.audit_log.verify_chain()
        return "chain_ok=%s total_events=%d detail=%s" % (ok, total, msg)

    def _read_smf(self) -> str:
        from onixos.core.smf_reincarnator import ServiceGraphManager

        mgr = self.smf if self.smf is not None else ServiceGraphManager()
        return mgr.format_svcs()

    def _read_tcb(self) -> str:
        from onixos.security.attestation import compute_tcb_metrics

        m = compute_tcb_metrics(self.root_dir)
        return "memory_safe_pct=%.2f%% memory_safe_loc=%d c11_tcb_loc=%d external_deps=%d" % (
            m["memory_safe_pct"], m["memory_safe_loc"], m["c11_tcb_loc"], m["external_dependencies"]
        )

    def read(self, vpath: str = "/onix") -> str:
        norm = self._normalize(vpath)
        nodes = self._nodes()
        if norm not in nodes:
            return "[ERRO] no virtual 9P nao encontrado: %s (tente /onix)" % norm
        entry = nodes[norm]
        if isinstance(entry, list):
            lines = ["=== Plan 9 Virtual Namespace (9P): %s ===" % norm]
            for item in entry:
                tag = "[DIR] " if item.endswith("/") else "[FILE]"
                lines.append("  %s %s/%s" % (tag, norm.rstrip("/"), item.rstrip("/")))
            return "\n".join(lines)
        return "=== 9P %s ===\n%s" % (norm, entry())
