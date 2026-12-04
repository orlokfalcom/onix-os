"""Router - orquestrador validador.

Recebe um Intent, valida cada Action contra a politica e despacha
para o agente correspondente. Um agente nunca derruba o sistema.
"""

from onixos.security.permissions import PermissionPolicy


class Router:
    def __init__(self, agents, policy=None, dry_run=False):
        if isinstance(agents, dict):
            self.agents = dict(agents)
        else:
            self.agents = {a.name: a for a in agents}
        self.policy = policy or PermissionPolicy()
        self.dry_run = dry_run

    def execute(self, intent, confirm_fn=None) -> str:
        if not intent.actions:
            return intent.reply or "(nada a fazer)"

        results = []
        for action in intent.actions:
            desc = action.description or "%s.%s" % (action.agent, action.verb)

            agent = self.agents.get(action.agent)
            if agent is None:
                results.append("[ERRO] agente desconhecido: %s" % action.agent)
                continue

            allowed, reason = self.policy.check(agent, action)
            if not allowed:
                results.append("[NEGADO] %s - %s" % (desc, reason))
                continue

            if self.dry_run:
                results.append(
                    "[DRY-RUN] %s.%s %s" % (action.agent, action.verb, action.args)
                )
                continue

            if action.requires_confirm:
                ok = False
                if confirm_fn is not None:
                    try:
                        ok = bool(confirm_fn(action))
                    except (KeyboardInterrupt, EOFError):
                        ok = False
                if not ok:
                    results.append("[CANCELADO] %s" % desc)
                    continue

            try:
                results.append(str(agent.handle(action)))
            except Exception as exc:  # isolamento de falhas
                results.append("[ERRO] %s: %s" % (type(exc).__name__, exc))

        return "\n".join(results)
