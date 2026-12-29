"""Router - orquestrador validador com Supervisor (Circuit Breaker) e EventBus.

Recebe um Intent, valida cada Action contra a politica, verifica saude do agente
no Supervisor, registra na trilha de auditoria e publica eventos no EventBus.
Um agente nunca derruba o sistema.
"""

import time

from onixos.core.dtrace_probes import get_dtrace_engine
from onixos.core.event_bus import EventBus
from onixos.core.supervisor import AgentSupervisor
from onixos.security.permissions import PermissionPolicy


class Router:
    def __init__(self, agents, policy=None, dry_run=False, audit_log=None, event_bus=None, supervisor=None):
        if isinstance(agents, dict):
            self.agents = dict(agents)
        else:
            self.agents = {a.name: a for a in agents}
        self.policy = policy or PermissionPolicy()
        self.dry_run = dry_run
        self.audit_log = audit_log
        self.event_bus = event_bus or EventBus()
        self.supervisor = supervisor or AgentSupervisor(event_bus=self.event_bus)

    def _audit(self, action, status: str, detail: str = "") -> None:
        self.event_bus.publish(
            "action.%s" % status.lower(),
            {"agent": action.agent, "verb": action.verb, "detail": detail},
        )
        if self.audit_log is None:
            return
        try:
            self.audit_log.record(action.agent, action.verb, status, detail)
        except Exception:
            pass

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
                results.append(msg)
                continue

            if self.dry_run:
                msg = "[DRY-RUN] %s.%s %s" % (action.agent, action.verb, action.args)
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
                    results.append(msg)
                    continue

            t0 = time.monotonic()
            try:
                out = str(agent.handle(action))
                elapsed_ms = (time.monotonic() - t0) * 1000.0
                get_dtrace_engine().fire("onix:router:%s:%s" % (action.agent, action.verb), elapsed_ms, desc)
                self.supervisor.record_success(agent.name, elapsed_ms)
                self._audit(action, "ALLOW", desc)
                results.append(out)
            except Exception as exc:  # isolamento de falhas + circuit breaker
                elapsed_ms = (time.monotonic() - t0) * 1000.0
                err_txt = "%s: %s" % (type(exc).__name__, exc)
                self.supervisor.record_failure(agent.name, elapsed_ms, err_txt)
                msg = "[ERRO] %s" % err_txt
                self._audit(action, "ERROR", err_txt)
                results.append(msg)

        return "\n".join(results)
