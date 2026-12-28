"""Portao de Aprovacao Forte FIDO2 / Hardware-Key / Biometria (P2 #10, 100% stdlib)."""

import time

from onixos.security.ed25519 import generate_keypair, sign_manifest, verify_manifest
from onixos.security.identity import identity_posture


class Fido2ApprovalGate:
    """Emite recibos criptograficos Ed25519 de aprovacao forte vinculados a postura FIDO2/TPM."""

    def __init__(self, private_seed_hex: str = ""):
        if private_seed_hex:
            self._priv = private_seed_hex
            from onixos.security.ed25519 import public_key_from_seed

            self.public_key_hex = public_key_from_seed(bytes.fromhex(private_seed_hex)).hex()
        else:
            self._priv, self.public_key_hex = generate_keypair()

    def hardware_status(self, role: str = "operator", domain: str = "work") -> dict:
        id_st = identity_posture(rbac_role=role, security_domain=domain)
        return {
            "fido2_webauthn_ready": id_st["fido2_webauthn_ready"],
            "tpm2_ready": id_st["tpm2_ready"],
            "pam_polkit_ready": id_st["pam_present"] or id_st["polkit_present"],
            "mode": "hardware-backed" if (id_st["fido2_webauthn_ready"] or id_st["tpm2_ready"]) else "software-ed25519-fallback",
            "gate_public_key": self.public_key_hex,
        }

    def issue_receipt(self, action_desc: str, user: str, role: str, domain: str) -> dict:
        payload = {
            "kind": "onix-approval-receipt/1.0",
            "action": str(action_desc),
            "user": str(user),
            "role": str(role),
            "domain": str(domain),
            "approved_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        return sign_manifest(payload, self._priv)

    def verify_receipt(self, receipt: dict) -> tuple:
        return verify_manifest(receipt, expected_public_key_hex=self.public_key_hex)
