"""ForensicBundle - Pacote Forense de Resposta a Incidentes Assinado em Ed25519 (v5.5).

Gera um arquivo .zip autocontido com Cadeia de Custodia criptografica:
  - ips_status.json      : nivel DEFCON, lockdown e incidentes do ActiveDefenseEngine
  - compliance.json      : score NIST SP 800-207 / OWASP / ISO 27001 / CIS v8
  - watchdog.json        : estado dos 6 invariantes do SystemWatchdog
  - hub_snapshot.json    : matriz completa dos 10 subsistemas
  - audit_tail.jsonl     : ultimos eventos da trilha SHA-256
  - timeline_tail.jsonl  : ultimos passos da linha do tempo Time-Travel
  - manifest_signed.json : manifesto com SHA-256 de cada evidencia + assinatura Ed25519

Verificacao anti-adulteracao (`verify_incident_bundle`):
  - Valida limites anti-ZipBomb / anti-ZipSlip antes de ler qualquer entrada;
  - Verifica assinatura Ed25519 do manifesto e o hash SHA-256 de TODOS os arquivos.
"""

import hashlib
import json
import os
import tempfile
import time
import zipfile

from onixos import __version__
from onixos.security.compliance_engine import evaluate_compliance
from onixos.security.ed25519 import generate_keypair, sign_manifest, verify_manifest

MAX_IR_ZIP_ENTRIES = 64
MAX_IR_ZIP_UNCOMPRESSED = 16 * 1024 * 1024


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_tail_lines(path: str, limit: int = 50) -> bytes:
    if not path or not os.path.isfile(path):
        return b""
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
        return "".join(lines[-max(1, int(limit)) :]).encode("utf-8")
    except OSError:
        return b""


def export_incident_bundle(out_path: str, hub=None, config=None, router=None, audit_log=None) -> dict:
    """Exporta pacote forense .zip atomicamente com manifesto SHA-256 assinado em Ed25519."""
    target = os.path.abspath(os.path.expanduser(str(out_path)))
    if not target.lower().endswith(".zip"):
        target += ".zip"
    parent = os.path.dirname(target) or "."
    os.makedirs(parent, exist_ok=True)

    rt = router if router is not None else getattr(hub, "router", None)
    al = audit_log if audit_log is not None else (getattr(rt, "audit_log", None) or getattr(hub, "audit_log", None))
    ips = getattr(rt, "active_defense", None)
    tt = getattr(rt, "time_travel", None) or getattr(hub, "time_travel", None)

    ips_data = ips.status() if ips is not None else {"defcon": 5, "label": "NORMAL", "lockdown": False}
    comp_data = evaluate_compliance(hub=hub, config=config, router=rt, audit_log=al)
    wd_data = hub.run_watchdog(auto_heal=False) if hub is not None else {"ok": True, "checks": []}
    hub_data = hub.health_matrix() if hub is not None else {"version": __version__, "schema": "onix-system-hub/5.0"}

    audit_bytes = _read_tail_lines(getattr(al, "path", ""), limit=80)
    tl_bytes = _read_tail_lines(getattr(tt, "timeline_path", ""), limit=80)

    evidences = {
        "ips_status.json": (json.dumps(ips_data, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "compliance.json": (json.dumps(comp_data, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "watchdog.json": (json.dumps(wd_data, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "hub_snapshot.json": (json.dumps(hub_data, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        "audit_tail.jsonl": audit_bytes,
        "timeline_tail.jsonl": tl_bytes,
    }

    if tt is not None:
        priv_hex, pub_hex = tt._load_or_create_keypair()
    else:
        priv_hex, pub_hex = generate_keypair()

    manifest_payload = {
        "schema": "onix-ir-bundle/1.0",
        "version": __version__,
        "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "defcon": ips_data.get("defcon", 5),
        "lockdown": bool(ips_data.get("lockdown", False)),
        "compliance_score_pct": comp_data.get("overall_score_pct", 0.0),
        "files_sha256": {fname: _sha256_bytes(blob) for fname, blob in sorted(evidences.items())},
    }
    signed_manifest = sign_manifest(manifest_payload, priv_hex)
    manifest_bytes = (json.dumps(signed_manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")

    fd, tmp_zip = tempfile.mkstemp(prefix=".onix_ir_", suffix=".zip", dir=parent)
    os.close(fd)
    try:
        with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for fname, blob in sorted(evidences.items()):
                zf.writestr(fname, blob)
            zf.writestr("manifest_signed.json", manifest_bytes)
        os.replace(tmp_zip, target)
    except Exception:
        try:
            os.unlink(tmp_zip)
        except OSError:
            pass
        raise

    return {
        "ok": True,
        "path": target,
        "size_bytes": os.path.getsize(target),
        "evidences_count": len(evidences),
        "public_key_hex": pub_hex,
        "defcon": manifest_payload["defcon"],
        "compliance_score_pct": manifest_payload["compliance_score_pct"],
    }


def verify_incident_bundle(zip_path: str, expected_public_key_hex: str = "") -> dict:
    """Verifica assinatura Ed25519 e hashes SHA-256 de todas as evidencias de um pacote forense."""
    target = os.path.abspath(os.path.expanduser(str(zip_path)))
    if not os.path.isfile(target):
        return {"ok": False, "error": "pacote forense nao encontrado: %s" % target, "checked": 0, "mismatches": []}

    mismatches = []
    try:
        with zipfile.ZipFile(target, "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_IR_ZIP_ENTRIES:
                return {"ok": False, "error": "pacote rejeitado (excesso de entradas)", "checked": 0, "mismatches": []}
            total_uncomp = 0
            for info in infos:
                norm = info.filename.replace("\\", "/")
                if norm.startswith("/") or ".." in norm.split("/"):
                    return {"ok": False, "error": "ZipSlip detectado no pacote forense: %s" % info.filename, "checked": 0, "mismatches": []}
                total_uncomp += info.file_size
                if total_uncomp > MAX_IR_ZIP_UNCOMPRESSED:
                    return {"ok": False, "error": "ZipBomb detectado no pacote forense", "checked": 0, "mismatches": []}

            names_in_zip = set(zf.namelist())
            if len(names_in_zip) != len(infos):
                return {"ok": False, "error": "entradas duplicadas detectadas no pacote forense", "checked": 0, "mismatches": ["duplicado"]}
            if "manifest_signed.json" not in names_in_zip:
                return {"ok": False, "error": "manifest_signed.json ausente no pacote", "checked": 0, "mismatches": []}

            signed = json.loads(zf.read("manifest_signed.json").decode("utf-8"))
            sig_ok, sig_msg = verify_manifest(
                signed, expected_public_key_hex=(expected_public_key_hex or None)
            )
            if not sig_ok:
                return {
                    "ok": False,
                    "error": "assinatura Ed25519 invalida: %s" % sig_msg,
                    "signature_ok": False,
                    "checked": 0,
                    "mismatches": ["manifest_signed.json"],
                }

            payload = signed.get("payload") or {}
            files_map = payload.get("files_sha256") or {}
            expected_names = set(files_map.keys()) | {"manifest_signed.json"}
            for extra in sorted(names_in_zip - expected_names):
                mismatches.append("extra:%s" % extra)

            checked = 0
            for fname, exp_sha in sorted(files_map.items()):
                if fname not in names_in_zip:
                    mismatches.append("ausente:%s" % fname)
                    continue
                actual_sha = _sha256_bytes(zf.read(fname))
                checked += 1
                if actual_sha != exp_sha:
                    mismatches.append("adulterado:%s" % fname)
    except (zipfile.BadZipFile, json.JSONDecodeError, KeyError, UnicodeDecodeError, OSError) as exc:
        return {
            "ok": False,
            "error": "pacote forense corrompido ou invalido: %s" % exc,
            "signature_ok": False,
            "checked": 0,
            "mismatches": ["corrompido"],
        }

    return {
        "ok": len(mismatches) == 0 and checked > 0,
        "path": target,
        "signature_ok": True,
        "public_key_hex": signed.get("public_key") or signed.get("public_key_hex", ""),
        "schema": payload.get("schema", ""),
        "created_utc": payload.get("created_utc", ""),
        "defcon": payload.get("defcon", 5),
        "checked": checked,
        "mismatches": mismatches,
    }
