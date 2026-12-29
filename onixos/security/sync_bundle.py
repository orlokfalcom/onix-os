"""Sincronizacao Criptografada End-to-End (E2EE .onixsync.enc) - 100% stdlib.

Permite exportar e importar configuracoes do Onix OS, politicas TCC e metadados
de geracoes cifrados com PBKDF2-HMAC-SHA256 + Encrypt-then-MAC (zero-knowledge).
"""

import hashlib
import json
import os
import tempfile
import time

from onixos import __version__
from onixos.security.vault import decrypt_secret, encrypt_secret


def _atomic_write_json(path: str, payload: dict) -> None:
    target = os.path.abspath(os.path.expanduser(path))
    parent = os.path.dirname(target) or "."
    os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".onix_sync_", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.replace(tmp, target)
        if os.name == "posix":
            try:
                os.chmod(target, 0o600)
            except OSError:
                pass
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def export_sync_bundle(dst_path: str, passphrase: str, config=None, tcc_data: dict = None, generations: list = None, iterations: int = 120000) -> dict:
    """Empacota e cifra configuracoes/TCC/geracoes em um bundle E2EE autenticado."""
    if not passphrase or len(str(passphrase)) < 6:
        raise ValueError("passphrase de sincronizacao deve ter pelo menos 6 caracteres")
    inner = {
        "schema": "onix-e2ee-sync/1.0",
        "version": __version__,
        "exported_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "preferences": {
            "default_mode": getattr(config, "default_mode", "padrao") if config else "padrao",
            "default_theme": getattr(config, "default_theme", "cyber") if config else "cyber",
            "security_domain": getattr(config, "security_domain", "work") if config else "work",
            "role": getattr(config, "role", "operator") if config else "operator",
            "language": getattr(config, "language", "pt-BR") if config else "pt-BR",
            "high_contrast": bool(getattr(config, "high_contrast", False)) if config else False,
            "font_scale": float(getattr(config, "font_scale", 1.0)) if config else 1.0,
        },
        "tcc_policies": dict(tcc_data or {}),
        "generations_summary": list(generations or [])[-10:],
    }
    plain = json.dumps(inner, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(plain.encode("utf-8")).hexdigest()
    envelope = {
        "format": "onix-sync-e2ee/1.0",
        "payload_sha256": digest,
        "cipher": encrypt_secret(plain, passphrase, iterations=int(iterations)),
    }
    _atomic_write_json(dst_path, envelope)
    return {"path": os.path.abspath(os.path.expanduser(dst_path)), "payload_sha256": digest}


def import_sync_bundle(src_path: str, passphrase: str) -> dict:
    """Autentica HMAC, decifra e valida integridade SHA-256 de um bundle .onixsync.enc."""
    target = os.path.abspath(os.path.expanduser(src_path))
    with open(target, "r", encoding="utf-8") as fh:
        env = json.load(fh)
    if not isinstance(env, dict) or env.get("format") != "onix-sync-e2ee/1.0":
        raise ValueError("formato de bundle E2EE invalido")
    plain = decrypt_secret(env["cipher"], passphrase)
    calc = hashlib.sha256(plain.encode("utf-8")).hexdigest()
    if calc != env.get("payload_sha256"):
        raise ValueError("integridade SHA-256 do bundle E2EE violada")
    return json.loads(plain)


def lan_sync_manifest(bundle_path: str) -> dict:
    """Gera descritor zero-knowledge (sem senha) para anuncio/sincronizacao LAN ou WebDAV."""
    target = os.path.abspath(os.path.expanduser(bundle_path))
    with open(target, "r", encoding="utf-8") as fh:
        env = json.load(fh)
    if env.get("format") != "onix-sync-e2ee/1.0":
        raise ValueError("bundle nao compativel com sync LAN E2EE")
    with open(target, "rb") as fh:
        raw_bytes = fh.read()
    return {
        "protocol": "onix-lan-sync/1.0",
        "filename": os.path.basename(target),
        "size_bytes": len(raw_bytes),
        "envelope_sha256": hashlib.sha256(raw_bytes).hexdigest(),
        "payload_sha256": env.get("payload_sha256", ""),
        "zero_knowledge": True,
    }


def generate_sas_code(pub_a_hex: str, pub_b_hex: str) -> str:
    """Gera Short Authentication String (SAS) simetrica de 6 digitos + 3 palavras para pareamento P2P LAN."""
    words = (
        "ONIX", "SOLAR", "DELTA", "PRISMA", "CIPHER", "AEGIS", "ATLAS", "NEXUS",
        "QUARTZ", "ORION", "VERTEX", "SHIELD", "NOVA", "KINETIC", "MATRIX", "ZENITH",
    )
    pair = sorted([str(pub_a_hex or "").strip().lower(), str(pub_b_hex or "").strip().lower()])
    digest = hashlib.sha256(("ONIX-P2P-SAS-V1:" + pair[0] + ":" + pair[1]).encode("utf-8")).digest()
    digits = int.from_bytes(digest[:4], "big") % 1000000
    w1, w2, w3 = words[digest[4] % len(words)], words[digest[5] % len(words)], words[digest[6] % len(words)]
    return "%06d-%s-%s-%s" % (digits, w1, w2, w3)


def lan_sync_handshake(local_pub_hex: str, peer_pub_hex: str, bundle_path: str = "") -> dict:
    """Prepara descritor autenticado de handshake P2P LAN E2EE com codigo SAS verificavel."""
    sas = generate_sas_code(local_pub_hex, peer_pub_hex)
    manifest = lan_sync_manifest(bundle_path) if (bundle_path and os.path.isfile(bundle_path)) else None
    return {
        "protocol": "onix-p2p-lan-sync/2.0",
        "sas_code": sas,
        "local_pubkey_short": str(local_pub_hex or "")[:16],
        "peer_pubkey_short": str(peer_pub_hex or "")[:16],
        "zero_server": True,
        "bundle": manifest,
    }
