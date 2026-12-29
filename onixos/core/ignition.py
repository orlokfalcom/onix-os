"""Motor Declarativo First-Boot Ignition (inspirado no flatcar/Flatcar Ignition).

Valida e aplica manifestos JSON declarativos (onix-ignition/1.0) sem eval(),
configurando dominio de seguranca, RBAC, politicas TCC, regras L7 e geracao inicial.
"""

import json

from onixos import __version__
from onixos.core.packages import TCC_CAPABILITIES, AppPermissionsRegistry
from onixos.security.firewall_l7 import FirewallL7Engine
from onixos.security.immutability import GenerationStore
from onixos.security.permissions import RBAC_ROLES, SECURITY_DOMAINS


def export_ignition_template(config=None) -> dict:
    """Gera manifesto declarativo onix-ignition/1.0 a partir da configuracao atual."""
    return {
        "schema": "onix-ignition/1.0",
        "system": "Onix OS",
        "version": __version__,
        "security": {
            "domain": getattr(config, "security_domain", "work") if config else "work",
            "role": getattr(config, "role", "operator") if config else "operator",
            "language": getattr(config, "language", "pt-BR") if config else "pt-BR",
        },
        "tcc_rules": [
            {"app": "onix.office", "capability": "network", "allowed": False},
            {"app": "onix.office", "capability": "camera", "allowed": False},
        ],
        "firewall_l7": [
            {"app": "onix.office", "dest": "*", "port": "*", "action": "deny"},
            {"app": "org.mozilla.firefox", "dest": "*", "port": "443", "action": "allow"},
        ],
        "create_initial_generation": True,
    }


def validate_ignition_spec(spec: dict) -> tuple:
    """Valida estritamente um manifesto Ignition antes de aplicar qualquer mudanca."""
    if not isinstance(spec, dict) or spec.get("schema") != "onix-ignition/1.0":
        return False, "schema Ignition invalido (esperado 'onix-ignition/1.0')"
    sec = spec.get("security") or {}
    dom = str(sec.get("domain", "work")).strip().lower()
    role = str(sec.get("role", "operator")).strip().lower()
    if dom not in SECURITY_DOMAINS:
        return False, "dominio invalido no Ignition: %s" % dom
    if role not in RBAC_ROLES:
        return False, "papel RBAC invalido no Ignition: %s" % role
    for item in spec.get("tcc_rules") or []:
        cap = str(item.get("capability", "")).strip().lower()
        if cap not in TCC_CAPABILITIES:
            return False, "permissao TCC invalida no Ignition: %s" % cap
    for rule in spec.get("firewall_l7") or []:
        act = str(rule.get("action", "")).strip().lower()
        if act not in ("allow", "deny"):
            return False, "acao L7 invalida no Ignition: %s" % act
    return True, "manifesto Ignition valido (dom=%s, role=%s)" % (dom, role)


def apply_ignition_spec(spec: dict, config) -> dict:
    """Aplica manifesto Ignition de forma deterministica sobre TCC, Firewall L7 e Geracoes A/B."""
    ok, msg = validate_ignition_spec(spec)
    if not ok:
        raise ValueError(msg)
    sec = spec.get("security") or {}
    config.security_domain = str(sec.get("domain", config.security_domain)).strip().lower()
    config.role = str(sec.get("role", config.role)).strip().lower()
    if sec.get("language"):
        config.language = str(sec["language"])

    tcc_reg = AppPermissionsRegistry(getattr(config, "tcc_policy_path", ".onix_app_perms.json"))
    tcc_applied = 0
    for item in spec.get("tcc_rules") or []:
        tcc_reg.set_permission(item["app"], item["capability"], bool(item.get("allowed", False)))
        tcc_applied += 1

    fw = FirewallL7Engine(getattr(config, "firewall_l7_path", ".onix_fw_l7.json"))
    l7_applied = 0
    for rule in spec.get("firewall_l7") or []:
        fw.set_rule(rule["app"], rule["action"], dest=rule.get("dest", "*"), port=rule.get("port", "*"))
        l7_applied += 1

    gen_id = ""
    if spec.get("create_initial_generation", True):
        gs = GenerationStore(getattr(config, "generations_dir", ".onix_generations"))
        gen = gs.create_generation(
            {"domain": config.security_domain, "role": config.role, "ignition_schema": spec["schema"]},
            label="ignition-firstboot",
        )
        gen_id = gen["id"]

    return {
        "domain": config.security_domain,
        "role": config.role,
        "tcc_applied": tcc_applied,
        "l7_applied": l7_applied,
        "generation_id": gen_id,
    }


def format_ignition_json(config=None) -> str:
    return json.dumps(export_ignition_template(config), indent=2, ensure_ascii=False)
