"""Router - orquestrador validador.

Recebe um Intent, valida cada Action contra a politica, registra na
trilha de auditoria e despacha para o agente correspondente.
Um agente nunca derruba o sistema.
"""

from onixos.security.permissions import PermissionPolicy


class Router:
    def __init__(self, agents, policy=None, dry_run=False, audit_log=None):
        if isinstance(agents, dict):
            self.agents = dict(agents)
        else:
            self.agents = {a.name: a for a in agents}
        self.policy = policy or PermissionPolicy()
        self.dry_run = dry_run
        self.audit_log = audit_log

    def _audit(self, action, status: str, detail: str = "") -> None:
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
                self._audit(action, "DENY", reason)
                results.append(msg)
                continue

            if self.dry_run:
                msg = "[DRY-RUN] %s.%s %s" % (action.agent, action.verb, action.args)
                self._audit(action, "DRY_RUN", desc)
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

            try:
                out = str(agent.handle(action))
                self._audit(action, "ALLOW", desc)
                results.append(out)
            except Exception as exc:  # isolamento de falhas
                msg = "[ERRO] %s: %s" % (type(exc).__name__, exc)
                self._audit(action, "ERROR", "%s: %s" % (type(exc).__name__, exc))
                results.append(msg)

        return "\n".join(results)
