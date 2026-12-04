from onixos.core.intent import Intent, Action
from onixos.security.permissions import PermissionPolicy


class Router:
    """Recebe um Intent do nucleo e executa as acoes nos agentes.

    Regras aplicadas a TODA acao, venha de quem vier (stub ou Onix):
      1. agente precisa existir;
      2. politica de permissoes precisa permitir;
      3. acoes perigosas exigem confirmacao humana.
    """

    def __init__(self, agents, policy: PermissionPolicy | None = None, dry_run: bool = False):
        self.agents = {a.name: a for a in agents}
        self.policy = policy or PermissionPolicy()
        self.dry_run = dry_run

    def execute(self, intent: Intent, confirm_fn=None) -> str:
        if not intent.actions:
            return intent.reply or "(nada a fazer)"

        out = []
        for action in intent.actions:
            agent = self.agents.get(action.agent)
            if agent is None:
                out.append(f"[ERRO] agente desconhecido: {action.agent}")
                continue

            allowed, reason = self.policy.check(agent, action)
            if not allowed:
                out.append(f"[NEGADO] {action.description or action.verb} - {reason}")
                continue

            if self.dry_run:
                out.append(f"[DRY-RUN] {action.agent}.{action.verb} {action.args}")
                continue

            if action.requires_confirm:
                if confirm_fn is None or not confirm_fn(action):
                    out.append(f"[CANCELADO] {action.description or action.verb}")
                    continue

            try:
                out.append(agent.handle(action))
            except Exception as exc:  # um agente nao derruba o sistema
                out.append(f"[ERRO] {type(exc).__name__}: {exc}")

        return "\n".join(out)
