"""Router - orquestrador Zero-Trust com Enforcement Real Unix/BSD + GitHub OS.

Integra em tempo de execucao:
- PermissionPolicy (RBAC + dominios Qubes/OpenBSD)
- PledgeUnveilGuard (OpenBSD pledge(2)/unveil(2) + FreeBSD Capsicum)
- CapabilityBroker (seL4 capabilities delegaveis/revogaveis via _cap_token)
- ServiceGraphManager (illumos SMF + MINIX 3 Reincarnation Server em falhas)
- AgentSupervisor (Circuit Breaker) + EventBus + AuditLog SHA-256 + DTrace Probes
"""

import time

from onixos.core.dtrace_probes import get_dtrace_engine
from onixos.core.event_bus import EventBus
from onixos.core.logging_core import log_recoverable
from onixos.core.smf_reincarnator import ServiceGraphManager
from onixos.core.supervisor import AgentSupervisor
from onixos.security.active_defense import ActiveDefenseEngine
from onixos.security.capabilities import CapabilityBroker
from onixos.security.crypto_advanced import DeclarativePolicyEngine
from onixos.security.permissions import PermissionPolicy
from onixos.security.unix_pledge import PledgeUnveilGuard

AGENT_FMRI_MAP = {
    "files": "svc:/onix/agent-files:default",
    "defense": "svc:/onix/agent-defense:default",
    "secops": "svc:/onix/agent-secops:default",
    "office": "svc:/onix/office-engine:default",
}


LOCKDOWN_SAFE_VERBS = frozenset({
    "ips_status",
    "ips_release",
    "audit_verify",
    "audit_tail",
    "canary_check",
    "threat_matrix",
    "compliance_audit",
    "doctor",
    "watchdog",
    "timeline",
    "time_diff",
    "time_proof",
    "time_merkle",
    "hub_status",
    "mcp_status",
    "pledge_status",
    "veriexec_audit",
    "plan9_read",
    "export_incident_bundle",
    "verify_incident_bundle",
    "mitre_heatmap",
    "sigma_scan",
    "a2a_card",
    "pqc_status",
    "slsa_attest",
    "sandbox_status",
    "hw_security",
    "formal_verify",
    "amnesic_status",
    "v7_status",
    "v7_think",
    "v7_ledger_verify",
    "v7_budget",
    "sre_preflight",
    "sre_verify_backup",
    "sre_metrics",
    "sovereign_guard",
    "quarantine_status",
    "quarantine_release",
})


class Router:
    def __init__(
        self,
        agents,
        policy=None,
        dry_run=False,
        audit_log=None,
        event_bus=None,
        supervisor=None,
        pledge_guard=None,
        smf=None,
        cap_broker=None,
        time_travel=None,
        active_defense=None,
        declarative_policy=None,
    ):
        if isinstance(agents, dict):
            self.agents = dict(agents)
        else:
            self.agents = {a.name: a for a in agents}
        self.policy = policy or PermissionPolicy()
        self.dry_run = dry_run
        self.audit_log = audit_log
        self.event_bus = event_bus or EventBus()
        self.supervisor = supervisor or AgentSupervisor(event_bus=self.event_bus)
        self.pledge_guard = pledge_guard or PledgeUnveilGuard(domain=getattr(self.policy, "domain", "work"))
        self.smf = smf or ServiceGraphManager(max_reincarnations=3)
        self.cap_broker = cap_broker or CapabilityBroker()
        self.time_travel = time_travel
        self.active_defense = active_defense or ActiveDefenseEngine()
        self.declarative_policy = declarative_policy or DeclarativePolicyEngine()
        for ag in self.agents.values():
            try:
                setattr(ag, "_router_ref", self)
            except Exception as exc:
                log_recoverable("router", "falha ao anexar _router_ref", exc)

    def pledge(self, promises) -> frozenset:
        """Aplica restricao estritamente monotonica de promessas estilo OpenBSD pledge(2)."""
        return self.pledge_guard.pledge(promises)

    def enter_capsicum(self) -> None:
        """Ativa capability mode estilo FreeBSD cap_enter()."""
        self.pledge_guard.enter_capsicum_mode()

    def _record_tt(self, action, status: str, elapsed_ms: float = 0.0, pre_snaps=None, summary: str = "") -> None:
        if self.time_travel is None:
            return
        if action.verb in ("timeline", "time_replay", "time_diff", "time_proof", "mcp_status"):
            return
        try:
            self.time_travel.record_step(
                action,
                status=status,
                domain=getattr(self.policy, "domain", "work"),
                role=getattr(self.policy, "role", "operator"),
                elapsed_ms=elapsed_ms,
                pre_snapshots=pre_snaps,
                summary=summary,
            )
        except Exception as exc:
            log_recoverable("router.time_travel", "falha ao registrar passo Time-Travel", exc)

    def _audit(self, action, status: str, detail: str = "") -> None:
        self.event_bus.publish(
            "action.%s" % status.lower(),
            {"agent": action.agent, "verb": action.verb, "detail": detail},
        )
        if self.audit_log is None:
            return
        try:
            self.audit_log.record(action.agent, action.verb, status, detail)
        except Exception as exc:
            log_recoverable("router", "falha ao gravar AuditLog", exc)

    def execute(self, intent, confirm_fn=None) -> str:
        if not intent.actions:
            return intent.reply or "(nada a fazer)"

        results = []
        for action in intent.actions:
            desc = action.description or "%s.%s" % (action.agent, action.verb)

            agent = self.agents.get(action.agent)
            if agent is None:
                msg = "[ERRO] agente desconhecido: %s" % action.agent
                self._audit(action, "ERROR", "agente desconhecido")
                results.append(msg)
                continue

            allowed, reason = self.policy.check(agent, action)
            if not allowed:
                msg = "[NEGADO] %s - %s" % (desc, reason)
                get_dtrace_engine().fire("onix:policy:check:deny", 0.0, "%s.%s" % (action.agent, action.verb))
                self._audit(action, "DENY", reason)
                self._record_tt(action, "DENY", 0.0, None, reason)
                if str(action.verb).lower() in getattr(self.policy, "denied_verbs", set()):
                    self.active_defense.record_incident(
                        "denied_destructive_verb", "CRITICAL", "%s.%s" % (action.agent, action.verb), "router", self.event_bus
                    )
                results.append(msg)
                continue

            # Enforcement IPS Auto-Lockdown (bloqueia operacoes nao-essenciais durante contencao ativa)
            if self.active_defense.lockdown_active and str(action.verb).lower() not in LOCKDOWN_SAFE_VERBS:
                msg = "[LOCKDOWN-IPS] %s bloqueado: sistema em contencao ativa DEFCON 1 (use 'escudo liberar' com s/N)." % desc
                self._audit(action, "DENY", "ips_lockdown")
                self._record_tt(action, "DENY", 0.0, None, "ips_lockdown")
                results.append(msg)
                continue

            # Enforcement Quarentena Cirurgica IPS (por agente ou caminho)
            q_ag, q_ag_reason = self.active_defense.is_quarantined("agent", action.agent)
            if q_ag and str(action.verb).lower() not in LOCKDOWN_SAFE_VERBS:
                msg = "[QUARENTENA-IPS] agente '%s' isolado cirurgicamente (%s)." % (action.agent, q_ag_reason)
                self._audit(action, "DENY", "quarantine_agent:" + q_ag_reason)
                self._record_tt(action, "DENY", 0.0, None, msg)
                results.append(msg)
                continue
            q_path_hit = ""
            for pkey in ("path", "src", "dst"):
                pval = (action.args or {}).get(pkey)
                if pval:
                    qp, qp_reason = self.active_defense.is_quarantined("path", str(pval))
                    if qp:
                        q_path_hit = "[QUARENTENA-IPS] caminho '%s' isolado cirurgicamente (%s)." % (pval, qp_reason)
                        break
            if q_path_hit:
                self._audit(action, "DENY", "quarantine_path")
                self._record_tt(action, "DENY", 0.0, None, q_path_hit)
                results.append(q_path_hit)
                continue

            # Enforcement DeclarativePolicyEngine (OPA/Rego-lite)
            if self.declarative_policy is not None and self.declarative_policy.rules:
                dp = self.declarative_policy.evaluate(
                    action.agent,
                    action.verb,
                    domain=getattr(self.policy, "domain", "work"),
                    role=getattr(self.policy, "role", "operator"),
                    args=action.args or {},
                )
                if dp["decision"] == "deny":
                    msg = "[NEGADO] Politica Declarativa (%s) - %s" % (dp["rule_id"], dp["reason"])
                    self._audit(action, "DENY", msg)
                    self._record_tt(action, "DENY", 0.0, None, msg)
                    results.append(msg)
                    continue
                if dp["decision"] in ("require_confirm", "require_fido2", "require_two_person"):
                    action.requires_confirm = True

            # Enforcement OpenBSD pledge(2) / unveil(2) / FreeBSD Capsicum
            ok_pl, pl_reason = self.pledge_guard.check_action(action.agent, action.verb)
            if not ok_pl:
                get_dtrace_engine().fire("onix:pledge:check:deny", 0.0, "%s.%s" % (action.agent, action.verb))
                self._audit(action, "DENY", pl_reason)
                self._record_tt(action, "DENY", 0.0, None, pl_reason)
                self.active_defense.record_incident("pledge_violation", "HIGH", pl_reason, "router", self.event_bus)
                results.append(pl_reason)
                continue

            if self.pledge_guard._unveil_rules or self.pledge_guard.unveil_locked:
                unveil_blocked = ""
                a_args_uv = action.args or {}
                v_low = str(action.verb or "").strip().lower()
                write_verbs = {
                    "write", "mkdir", "copy", "move", "fim_baseline", "canary_deploy",
                    "export_html_report", "export_incident_bundle", "export_docx",
                    "export_xlsx", "export_pdf", "export_pptx", "export_deck_html",
                    "export_typst", "new_doc", "new_deck", "sync_export",
                    "time_rollback", "rollback_burst",
                }
                for pkey in ("path", "src", "dst"):
                    pval = a_args_uv.get(pkey)
                    if not pval:
                        continue
                    mode_req = "w" if (v_low in write_verbs and pkey != "src") else "r"
                    ok_uv, uv_reason = self.pledge_guard.check_path(str(pval), mode=mode_req)
                    if not ok_uv:
                        unveil_blocked = uv_reason
                        break
                if unveil_blocked:
                    get_dtrace_engine().fire("onix:unveil:check:deny", 0.0, "%s.%s" % (action.agent, action.verb))
                    self._audit(action, "DENY", unveil_blocked)
                    self._record_tt(action, "DENY", 0.0, None, unveil_blocked)
                    self.active_defense.record_incident("unveil_violation", "HIGH", unveil_blocked, "router", self.event_bus)
                    results.append(unveil_blocked)
                    continue

            # Enforcement opcional de capability delegavel estilo seL4 (_cap_token)
            raw_args = dict(action.args or {})
            cap_tok = raw_args.pop("_cap_token", None)
            if cap_tok is not None:
                res_hint = str(raw_args.get("path") or raw_args.get("src") or raw_args.get("dst") or "")
                ok_cap, cap_reason = self.cap_broker.verify_and_consume(cap_tok, action.agent, action.verb, res_hint)
                if not ok_cap:
                    msg = "[NEGADO] seL4 capability - %s" % cap_reason
                    get_dtrace_engine().fire("onix:sel4:cap:deny", 0.0, cap_reason)
                    self._audit(action, "DENY", cap_reason)
                    self.active_defense.record_incident("sel4_cap_violation", "HIGH", cap_reason, "router", self.event_bus)
                    results.append(msg)
                    continue

            if self.dry_run:
                msg = "[DRY-RUN] %s.%s %s" % (action.agent, action.verb, raw_args)
                self._audit(action, "DRY_RUN", desc)
                results.append(msg)
                continue

            can_run, cb_reason = self.supervisor.can_execute(agent.name)
            if not can_run:
                msg = "[ISOLADO] %s - %s" % (desc, cb_reason)
                self._audit(action, "ISOLATED", cb_reason)
                results.append(msg)
                continue

            if action.requires_confirm:
                ok = False
                if confirm_fn is not None:
                    try:
                        ok = bool(confirm_fn(action))
                    except (KeyboardInterrupt, EOFError):
                        ok = False
                if not ok:
                    msg = "[CANCELADO] %s" % desc
                    self._audit(action, "CANCEL", desc)
                    self._record_tt(action, "CANCEL", 0.0, None, desc)
                    results.append(msg)
                    continue

            exec_action = action
            if cap_tok is not None:
                from onixos.core.intent import Action as _Action

                exec_action = _Action(
                    action.agent,
                    action.verb,
                    raw_args,
                    requires_confirm=action.requires_confirm,
                    description=action.description,
                )

            # Detector comportamental Anti-Ransomware em tempo real (rajada de mutacoes + alta entropia)
            if exec_action.agent == "files" and exec_action.verb in ("write", "move"):
                a_args = exec_action.args or {}
                rw_res = self.active_defense.inspect_file_mutation(
                    exec_action.verb,
                    target_path=str(a_args.get("path") or a_args.get("dst") or ""),
                    content=str(a_args.get("content") or ""),
                    event_bus=self.event_bus,
                )
                if rw_res.get("blocked"):
                    msg = "[LOCKDOWN-RANSOMWARE] %s bloqueado preventivamente (%s). Use 'timeline' + 'rollback' se necessario." % (
                        desc, rw_res.get("reason", "comportamento anomalo")
                    )
                    self._audit(exec_action, "DENY", "ransomware_guard:" + str(rw_res.get("reason", "")))
                    self._record_tt(exec_action, "DENY", 0.0, None, msg)
                    results.append(msg)
                    continue

            pre_snaps = []
            if self.time_travel is not None:
                try:
                    pre_snaps = self.time_travel.capture_pre_state(exec_action)
                except Exception as exc_tt:
                    log_recoverable("router.time_travel", "falha ao capturar pre-estado", exc_tt)

            t0 = time.monotonic()
            try:
                out = str(agent.handle(exec_action))
                elapsed_ms = (time.monotonic() - t0) * 1000.0
                get_dtrace_engine().fire("onix:router:%s:%s" % (action.agent, action.verb), elapsed_ms, desc)
                self.supervisor.record_success(agent.name, elapsed_ms)
                self._audit(action, "ALLOW", desc)
                self._record_tt(exec_action, "ALLOW", elapsed_ms, pre_snaps, out[:160])
                results.append(out)
            except Exception as exc:  # isolamento de falhas + circuit breaker + MINIX 3 Reincarnation Server
                elapsed_ms = (time.monotonic() - t0) * 1000.0
                err_txt = "%s: %s" % (type(exc).__name__, exc)
                self.supervisor.record_failure(agent.name, elapsed_ms, err_txt)
                fmri = AGENT_FMRI_MAP.get(agent.name, "svc:/onix/policy-engine:default")
                try:
                    svc_res = self.smf.report_fault(fmri, err_txt[:60])
                    self.event_bus.publish(
                        "smf.%s" % svc_res["state"],
                        {"fmri": fmri, "reincarnations": svc_res["reincarnations"], "agent": agent.name},
                    )
                except Exception as exc_smf:
                    log_recoverable("router.smf", "falha ao reportar erro ao SMF", exc_smf)
                msg = "[ERRO] %s" % err_txt
                self._audit(action, "ERROR", err_txt)
                self._record_tt(exec_action, "ERROR", elapsed_ms, None, err_txt)
                results.append(msg)

        return "\n".join(results)
