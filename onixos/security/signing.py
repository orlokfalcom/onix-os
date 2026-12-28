"""SBOM (Software Bill of Materials) & Verificacao de Integridade Assinada (HMAC-SHA256)."""

import hashlib
import hmac
import json
import os
import time

from onixos import __version__

SBOM_EXTS = {".py", ".c", ".h", ".so", ".mjs", ".js", ".css", ".html", ".sh", ".ps1", ".cs", ".rs", ".toml"}
SBOM_SKIP = {".git", "__pycache__", "dist", "node_modules", ".venv", "venv"}


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def generate_sbom(root_dir: str, signing_key: str = "") -> dict:
    """Gera SBOM deterministico com SHA-256 por componente, raiz Merkle e assinatura opcional."""
    base = os.path.abspath(root_dir)
    components = []
    for cur, dirs, files in os.walk(base):
        dirs[:] = sorted(d for d in dirs if d not in SBOM_SKIP)
        for fname in sorted(files):
            _, ext = os.path.splitext(fname)
            if ext.lower() not in SBOM_EXTS:
                continue
            full = os.path.join(cur, fname)
            rel = os.path.relpath(full, base).replace("\\", "/")
            try:
                components.append({
                    "path": rel,
                    "size": os.path.getsize(full),
                    "sha256": _sha256_file(full),
                })
            except OSError:
                continue

    root_payload = json.dumps(components, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sbom_root = hashlib.sha256(root_payload).hexdigest()
    doc = {
        "schema": "onix-sbom/1.0",
        "system": "Onix OS",
        "version": __version__,
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "dependencies": [],
        "components_count": len(components),
        "sbom_sha256": sbom_root,
        "components": components,
    }
    if signing_key:
        sig = hmac.new(signing_key.encode("utf-8"), sbom_root.encode("ascii"), hashlib.sha256).hexdigest()
        doc["signature_alg"] = "HMAC-SHA256"
        doc["signature"] = sig
    return doc


def verify_sbom(sbom: dict, root_dir: str, signing_key: str = "") -> tuple:
    """Verifica assinatura e integridade de cada arquivo do SBOM. Retorna (ok, resumo)."""
    if not isinstance(sbom, dict) or not isinstance(sbom.get("components"), list):
        return False, "SBOM invalido"
    base = os.path.abspath(root_dir)
    components = sbom["components"]
    calc_root = hashlib.sha256(
        json.dumps(components, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    if calc_root != sbom.get("sbom_sha256"):
        return False, "sbom_sha256 raiz divergente (manifesto adulterado)"
    if signing_key:
        exp_sig = hmac.new(signing_key.encode("utf-8"), calc_root.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(exp_sig, str(sbom.get("signature", ""))):
            return False, "assinatura HMAC-SHA256 invalida"
    modified = []
    missing = []
    for item in components:
        rel_p = str(item.get("path", ""))
        fp = os.path.abspath(os.path.join(base, rel_p))
        if not (fp == base or fp.startswith(base + os.sep)):
            return False, "caminho fora da raiz detectado no SBOM: %s" % rel_p
        if not os.path.isfile(fp):
            missing.append(rel_p)
        elif _sha256_file(fp) != item.get("sha256"):
            modified.append(rel_p)
    if modified or missing:
        return False, "violacoes detectadas (mod=%d, aus=%d)" % (len(modified), len(missing))
    return True, "SBOM integro (%d componentes, raiz=%s)" % (len(components), calc_root[:16])


def sign_sbom_ed25519(sbom: dict, private_seed_hex: str) -> dict:
    """Assina a raiz SHA-256 de um SBOM com chave assimetrica Ed25519 (RFC 8032)."""
    from onixos.security.ed25519 import public_key_from_seed, sign

    seed = bytes.fromhex(private_seed_hex.strip())
    root_bytes = str(sbom.get("sbom_sha256", "")).encode("ascii")
    out = dict(sbom)
    out["ed25519_public_key"] = public_key_from_seed(seed).hex()
    out["ed25519_signature"] = sign(seed, root_bytes).hex()
    return out


def verify_sbom_ed25519(sbom: dict, root_dir: str, trusted_public_key_hex: str = "") -> tuple:
    """Verifica assinatura assimetrica Ed25519 + integridade de todos os arquivos do SBOM."""
    from onixos.security.ed25519 import verify

    ok, msg = verify_sbom(sbom, root_dir)
    if not ok:
        return False, msg
    pub_hex = str(sbom.get("ed25519_public_key", "")).strip().lower()
    sig_hex = str(sbom.get("ed25519_signature", "")).strip().lower()
    if trusted_public_key_hex and pub_hex != trusted_public_key_hex.strip().lower():
        return False, "chave publica Ed25519 do SBOM nao confere com a chave confiavel"
    try:
        valid = verify(bytes.fromhex(pub_hex), str(sbom.get("sbom_sha256", "")).encode("ascii"), bytes.fromhex(sig_hex))
    except ValueError:
        return False, "assinatura Ed25519 malformada"
    if not valid:
        return False, "assinatura assimetrica Ed25519 invalida"
    return True, "SBOM assinado Ed25519 valido (%s, chave=%s)" % (msg, pub_hex[:16])
