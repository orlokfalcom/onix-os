"""Politica central de permissoes e confinamento de diretorios (File Jail).

Aplicada a TODA action, venha do stub ou da Onix.
"""

import os


def check_file_jail(config, target: str) -> str:
    """Valida confinamento contra traversal (..) e escape por symlink.

    Retorna string de erro '[NEGADO] ...' se bloqueado, ou '' se permitido.
    """
    roots = getattr(config, "file_jail_roots", None) if config is not None else None
    if not roots:
        return ""
    resolved_roots = [os.path.realpath(os.path.expanduser(str(r))) for r in roots if str(r).strip()]
    if not resolved_roots:
        return ""
    real_target = os.path.realpath(target)
    for root in resolved_roots:
        try:
            if os.path.commonpath([root, real_target]) == root:
                return ""
        except ValueError:
            continue
    return "[NEGADO] acesso bloqueado fora do jail de diretorios: %s" % target


SECURITY_DOMAINS = {
    "work": {
        "label": "WORK",
        "color_key": "cyan",
        "desc": "Dominio padrao de produtividade Zero-Trust",
        "extra_denied": set(),
        "readonly": False,
    },
    "vault": {
        "label": "VAULT",
        "color_key": "emerald",
        "desc": "Cofre isolado (estilo Qubes Vault): bloqueia apps externos",
        "extra_denied": {"open"},
        "readonly": False,
    },
    "untrusted": {
        "label": "UNTRUSTED",
        "color_key": "crimson",
        "desc": "Sandbox somente leitura (Qubes Untrusted / OpenBSD pledge)",
        "extra_denied": {
            "open",
            "write",
            "mkdir",
            "copy",
            "move",
            "fim_baseline",
            "canary_deploy",
            "new_doc",
            "export_docx",
            "export_xlsx",
            "new_deck",
            "export_deck_html",
            "export_pptx",
            "export_pdf",
            "export_html_report",
            "export_incident_bundle",
            "seal",
            "unseal",
            "tcc_set",
            "generation_create",
            "generation_rollback",
            "time_rollback",
            "time_burst_rollback",
            "ips_release",
            "quarantine_set",
            "quarantine_release",
            "deck_from_report",
            "sync_export",
            "sync_import",
            "install_app",
            "set_volume",
            "power_profile",
            "l7_rule_set",
        },
        "readonly": True,
    },
    "soc": {
        "label": "SOC",
        "color_key": "violet",
        "desc": "Operacoes defensivas e forense (bloqueia apps externos)",
        "extra_denied": {"open"},
        "readonly": False,
    },
    "gaming": {
        "label": "GAMING",
        "color_key": "amber",
        "desc": "Dominio isolado de jogos/GPU (Vulkan/Proton; bloqueia cofre, FIM e sync)",
        "extra_denied": {"seal", "unseal", "fim_baseline", "canary_deploy", "sync_export", "sync_import"},
        "readonly": False,
    },
}


RBAC_ROLES = {
    "viewer": {
        "label": "VIEWER",
        "desc": "Observabilidade somente leitura (sem auditoria forense nem mutacoes)",
        "allowed_agents": {"system", "files", "process", "hardware", "network", "office", "packages"},
        "extra_denied": {
            "open",
            "write",
            "mkdir",
            "copy",
            "move",
            "fim_baseline",
            "canary_deploy",
            "new_doc",
            "export_docx",
            "export_xlsx",
            "new_deck",
            "export_deck_html",
            "export_pptx",
            "export_pdf",
            "export_html_report",
            "export_incident_bundle",
            "seal",
            "unseal",
            "tcc_set",
            "generation_create",
            "generation_rollback",
            "time_rollback",
            "time_burst_rollback",
            "ips_release",
            "quarantine_set",
            "quarantine_release",
            "deck_from_report",
            "sync_export",
            "sync_import",
            "install_app",
            "set_volume",
            "power_profile",
            "l7_rule_set",
        },
    },
    "auditor": {
        "label": "AUDITOR",
        "desc": "Auditoria, compliance e forense somente leitura (sem escrita nem apps)",
        "allowed_agents": None,
        "extra_denied": {
            "open",
            "write",
            "mkdir",
            "copy",
            "move",
            "fim_baseline",
            "canary_deploy",
            "new_doc",
            "export_docx",
            "export_xlsx",
            "new_deck",
            "export_deck_html",
            "export_pptx",
            "export_pdf",
            "export_html_report",
            "export_incident_bundle",
            "seal",
            "unseal",
            "tcc_set",
            "generation_create",
            "generation_rollback",
            "time_rollback",
            "time_burst_rollback",
            "ips_release",
            "quarantine_set",
            "quarantine_release",
            "deck_from_report",
            "sync_export",
            "sync_import",
            "install_app",
            "set_volume",
            "power_profile",
            "l7_rule_set",
        },
    },
    "operator": {
        "label": "OPERATOR",
        "desc": "Operacao padrao Zero-Trust com confirmacao humana s/N",
        "allowed_agents": None,
        "extra_denied": set(),
    },
    "admin": {
        "label": "ADMIN",
        "desc": "Administracao completa sob politica imutavel Zero-Trust",
        "allowed_agents": None,
        "extra_denied": set(),
    },
}


class PermissionPolicy:
    def __init__(self, denied_verbs=None, confirm_verbs=None, domain="work", role="operator"):
        dom = str(domain or "work").strip().lower()
        if dom not in SECURITY_DOMAINS:
            dom = "work"
        r = str(role or "operator").strip().lower()
        if r not in RBAC_ROLES:
            r = "operator"
        self.domain = dom
        self.role = r
        self.domain_denied_verbs = set(SECURITY_DOMAINS[dom]["extra_denied"])
        self.role_denied_verbs = set(RBAC_ROLES[r]["extra_denied"])
        self.role_allowed_agents = RBAC_ROLES[r]["allowed_agents"]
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
            else {
                "write",
                "mkdir",
                "copy",
                "move",
                "fim_baseline",
                "canary_deploy",
                "new_doc",
                "export_docx",
                "export_xlsx",
                "new_deck",
                "export_deck_html",
                "export_pptx",
                "export_pdf",
                "export_html_report",
                "export_incident_bundle",
                "seal",
                "tcc_set",
                "generation_create",
                "generation_rollback",
                "time_rollback",
                "ips_release",
                "sync_export",
                "sync_import",
                "install_app",
                "set_volume",
                "power_profile",
                "l7_rule_set",
            }
        )

    def check(self, agent, action):
        """Retorna (permitido, motivo)."""
        verb = str(action.verb or "").strip().lower()
        agent_name = getattr(agent, "name", "?")
        if not verb:
            return False, "verbo vazio nao permitido"
        if verb in self.denied_verbs:
            return False, "verbo '%s' proibido pela politica" % verb
        if self.role_allowed_agents is not None and agent_name not in self.role_allowed_agents:
            return False, "agente '%s' bloqueado para papel RBAC '%s' (%s)" % (
                agent_name,
                self.role,
                RBAC_ROLES[self.role]["desc"],
            )
        if verb in self.role_denied_verbs:
            return False, "verbo '%s' bloqueado para papel RBAC '%s' (%s)" % (
                verb,
                self.role,
                RBAC_ROLES[self.role]["desc"],
            )
        if verb in self.domain_denied_verbs:
            return False, "verbo '%s' bloqueado no dominio de seguranca '%s' (%s)" % (
                verb,
                self.domain,
                SECURITY_DOMAINS[self.domain]["desc"],
            )
        if verb not in getattr(agent, "capabilities", set()):
            return False, "verbo '%s' nao declarado pelo agente '%s' (negar por padrao)" % (
                verb,
                agent_name,
            )
        if verb in self.confirm_verbs:
            action.requires_confirm = True
            return True, "permitido mediante confirmacao"
        return True, "permitido"
