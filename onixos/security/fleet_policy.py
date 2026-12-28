"""Gestao Corporativa de Frota Zero-Trust (estilo Talos Linux + NixOS, 100% stdlib).

Assina politicas declarativas corporativas com Ed25519 e avalia conformidade CIS/KSPP
de cada estacao Onix OS sem depender de SSH ou agentes externos.
"""

import time

from onixos import __version__
from onixos.security.ed25519 import sign_manifest, verify_manifest


def build_fleet_policy(
    org_name: str = "Onix Enterprise",
    allowed_domains: list = None,
    require_audit_chain: bool = True,
    require_file_jail: bool = False,
    min_agents: int = 12,
) -> dict:
    return {
        "schema": "onix-fleet-policy/1.0",
        "org": str(org_name),
        "issued_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "target_version": __version__,
        "allowed_domains": list(allowed_domains or ["work", "vault", "untrusted", "soc", "gaming"]),
        "require_audit_chain": bool(require_audit_chain),
        "require_file_jail": bool(require_file_jail),
        "min_agents": int(min_agents),
    }


def sign_fleet_policy(policy_doc: dict, private_seed_hex: str) -> dict:
    return sign_manifest(policy_doc, private_seed_hex)


def evaluate_fleet_compliance(
    signed_policy: dict,
    trusted_pub_hex: str,
    config=None,
    agents_count: int = 12,
    audit_chain_ok: bool = True,
) -> tuple:
    """Verifica assinatura Ed25519 da politica corporativa e calcula conformidade local."""
    ok_sig, sig_msg = verify_manifest(signed_policy, expected_public_key_hex=trusted_pub_hex)
    if not ok_sig:
        return False, {"signature_ok": False, "reason": sig_msg, "checks": []}

    pol = signed_policy.get("payload", {})
    dom = getattr(config, "security_domain", "work") if config else "work"
    jail_on = bool(getattr(config, "file_jail_roots", [])) if config else False
    checks = [
        ("Ed25519 Signature", True, sig_msg),
        ("Domain Allowed", dom in (pol.get("allowed_domains") or []), "domain=%s" % dom),
        ("Min Closed Agents", int(agents_count) >= int(pol.get("min_agents", 12)), "agents=%d" % agents_count),
        ("Audit SHA-256 Chain", (not pol.get("require_audit_chain")) or bool(audit_chain_ok), "chain=%s" % audit_chain_ok),
        ("File Jail Policy", (not pol.get("require_file_jail")) or jail_on, "jail=%s" % jail_on),
    ]
    all_ok = all(c[1] for c in checks)
    return all_ok, {
        "signature_ok": True,
        "org": pol.get("org", "?"),
        "compliant": all_ok,
        "checks": checks,
    }
