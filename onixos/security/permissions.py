"""Politica central de permissoes.

Aplicada a TODA action, venha do stub ou da Onix.
"""


class PermissionPolicy:
    def __init__(self, denied_verbs=None, confirm_verbs=None):
        # NUNCA executados, mesmo com confirmacao humana.
        self.denied_verbs = set(
            denied_verbs
            if denied_verbs is not None
            else {"delete", "remove", "rmdir", "shutdown", "reboot", "format", "kill"}
        )
        # Exigem confirmacao humana (marca requires_confirm).
        self.confirm_verbs = set(
            confirm_verbs
            if confirm_verbs is not None
            else {"write", "mkdir", "fim_baseline", "canary_deploy"}
        )

    def check(self, agent, action):
        """Retorna (permitido, motivo)."""
        verb = str(action.verb or "").strip().lower()
        if not verb:
            return False, "verbo vazio nao permitido"
        if verb in self.denied_verbs:
            return False, "verbo '%s' proibido pela politica" % verb
        if verb not in getattr(agent, "capabilities", set()):
            return False, "verbo '%s' nao declarado pelo agente '%s' (negar por padrao)" % (
                verb,
                getattr(agent, "name", "?"),
            )
        if verb in self.confirm_verbs:
            action.requires_confirm = True
            return True, "permitido mediante confirmacao"
        return True, "permitido"
