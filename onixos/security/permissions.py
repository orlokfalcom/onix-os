class PermissionPolicy:
    """Politica de seguranca central.

    Com um nucleo de IA no comando, o principio e: negar por padrao,
    permitir explicitamente. Tres niveis:

      denied_verbs   -> nunca executa, nem com confirmacao
      confirm_verbs  -> executa so apos confirmacao humana
      capabilities   -> cada agente declara o que sabe fazer; o que nao
                        esta declarado e negado automaticamente
    """

    def __init__(self):
        self.denied_verbs = {
            "delete", "remove", "rmdir", "shutdown", "reboot", "format", "kill",
        }
        self.confirm_verbs = {"write", "mkdir"}

    def check(self, agent, action) -> tuple[bool, str]:
        if action.verb in self.denied_verbs:
            return False, f"verbo '{action.verb}' bloqueado pela politica"

        if action.verb not in agent.capabilities:
            return False, (
                f"agente '{agent.name}' nao declara a capability '{action.verb}'"
            )

        if action.verb in self.confirm_verbs:
            action.requires_confirm = True

        return True, ""
