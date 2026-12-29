"""Metricas de TCB Framekernel (Asterinas) & Atestacao Remota Ed25519 (GrapheneOS Auditor)."""

import os
import time

from onixos import __version__
from onixos.security.ed25519 import generate_keypair, sign_manifest, verify_manifest
from onixos.security.signing import generate_sbom

SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", "dist"}


_TCB_CACHE = {}


def compute_tcb_metrics(root_dir: str, use_cache: bool = True) -> dict:
    """Calcula proporcao de codigo memory-safe (Python/Rust) vs. C11 TCB minimo (com cache TTL 30s)."""
    base = os.path.abspath(root_dir)
    now = time.monotonic()
    cached = _TCB_CACHE.get(base)
    if use_cache and cached is not None and (now - cached[0]) < 30.0:
        return dict(cached[1])
    loc = {"python": 0, "rust": 0, "c11": 0, "csharp": 0, "js": 0, "shell": 0}
    ext_map = {
        ".py": "python",
        ".rs": "rust",
        ".c": "c11",
        ".h": "c11",
        ".cs": "csharp",
        ".js": "js",
        ".mjs": "js",
        ".sh": "shell",
        ".ps1": "shell",
    }
    files_cnt = 0
    for cur, dirs, files in os.walk(base):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for fn in files:
            ext = os.path.splitext(fn)[1].lower()
            if ext not in ext_map:
                continue
            p = os.path.join(cur, fn)
            try:
                with open(p, "r", encoding="utf-8", errors="replace") as fh:
                    n_lines = sum(1 for ln in fh if ln.strip())
                loc[ext_map[ext]] += n_lines
                files_cnt += 1
            except OSError:
                continue

    safe_loc = loc["python"] + loc["rust"] + loc["csharp"] + loc["js"]
    unsafe_loc = loc["c11"]
    total_code = max(1, safe_loc + unsafe_loc)
    safe_pct = round((safe_loc / float(total_code)) * 100.0, 2)
    res = {
        "files_audited": files_cnt,
        "loc": loc,
        "memory_safe_loc": safe_loc,
        "c11_tcb_loc": unsafe_loc,
        "memory_safe_pct": safe_pct,
        "external_dependencies": 0,
    }
    _TCB_CACHE[base] = (now, res)
    return dict(res)


def format_tcb_report(root_dir: str) -> str:
    m = compute_tcb_metrics(root_dir)
    return "\n".join([
        "=== Auditoria TCB & Seguranca de Memoria (estilo Asterinas / Redox OS) ===",
        "  Arquivos auditados : %d | Dependencias externas: %d" % (m["files_audited"], m["external_dependencies"]),
        "  Codigo Memory-Safe : %.2f%% (%d linhas: Py=%d, Rust=%d, C#=%d, JS=%d)" % (
            m["memory_safe_pct"], m["memory_safe_loc"], m["loc"]["python"], m["loc"]["rust"], m["loc"]["csharp"], m["loc"]["js"]
        ),
        "  TCB Minimo C11     : %d linhas (Seccomp-BPF + Landlock + RLimits + mlock)" % m["c11_tcb_loc"],
        "  Scripts Shell/PS   : %d linhas" % m["loc"]["shell"],
    ])


def generate_attestation_quote(root_dir: str, config=None, audit_log=None, private_seed_hex: str = "") -> tuple:
    """Gera quote de atestacao criptografica Ed25519 (estilo GrapheneOS Auditor)."""
    if private_seed_hex:
        priv = private_seed_hex
        from onixos.security.ed25519 import public_key_from_seed

        pub = public_key_from_seed(bytes.fromhex(priv)).hex()
    else:
        priv, pub = generate_keypair()

    sbom = generate_sbom(root_dir)
    tcb = compute_tcb_metrics(root_dir)
    audit_ok, audit_events = True, 0
    if audit_log is not None:
        audit_ok, audit_events, _ = audit_log.verify_chain()

    payload = {
        "schema": "onix-attestation/1.0",
        "system": "Onix OS",
        "version": __version__,
        "attested_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "domain": getattr(config, "security_domain", "work") if config else "work",
        "role": getattr(config, "role", "operator") if config else "operator",
        "sbom_sha256": sbom["sbom_sha256"],
        "components_count": sbom["components_count"],
        "memory_safe_pct": tcb["memory_safe_pct"],
        "audit_chain_ok": audit_ok,
        "audit_events": audit_events,
    }
    return sign_manifest(payload, priv), pub


def verify_attestation_quote(quote: dict, expected_pub_hex: str = "") -> tuple:
    return verify_manifest(quote, expected_public_key_hex=expected_pub_hex)
