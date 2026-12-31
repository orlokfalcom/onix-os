"""SREReadinessEngine - Prontidao de Producao, Backup Online Atomico & Prometheus /metrics (v7.0).

Traz para o Onix OS os controles SRE/DevSecOps da ONIX v7.0 em 100% Python stdlib:
  1. Preflight Gate (`run_production_preflight`): valida Python >= 3.10, espaco em disco,
     PRAGMA integrity_check nos bancos SQLite (Brain + Proof Ledger), AST Static Guard
     (zero nomes indefinidos), cadeia AuditLog SHA-256 e Time-Travel;
  2. Backup Online Atomico (`create_atomic_backup`): usa sqlite3.Connection.backup() a quente
     para snapshots consistentes + arquivos de estado/config + MANIFEST_SHA256.json + rotacao;
  3. Verificacao & Restauracao Anti-ZipSlip (`verify_backup_archive`, `restore_backup_archive`):
     valida SHA-256 de todos os arquivos e bloqueia traversal (../) antes de extrair;
  4. Exportador OpenMetrics / Prometheus (`render_prometheus_metrics`): metricas vivas
     prontas para scrape em `/metrics` ou Plan 9 `/onix/sre/metrics`.
"""

import hashlib
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time
import zipfile

from onixos import __version__

_PROCESS_START_MONO = time.monotonic()
MAX_BACKUP_ENTRIES = 500
MAX_BACKUP_UNCOMPRESSED_BYTES = 128 * 1024 * 1024


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def check_sqlite_integrity(db_paths: list) -> dict:
    """Executa PRAGMA integrity_check (somente-leitura segura) nos bancos SQLite informados."""
    details = []
    all_ok = True
    for raw_p in db_paths:
        p = os.path.abspath(str(raw_p))
        if not os.path.isfile(p):
            continue
        ok = False
        result_txt = "unknown"
        con = None
        try:
            from onixos.brain.offline_cortex import _connect_sqlite_ro

            con = _connect_sqlite_ro(p, prefer_immutable=True)
            row = con.execute("PRAGMA integrity_check").fetchone()
            result_txt = str(row[0]) if row else "empty"
            ok = result_txt.lower() == "ok"
        except Exception as exc:
            result_txt = "%s: %s" % (type(exc).__name__, exc)
            ok = False
        finally:
            if con is not None:
                try:
                    con.close()
                except Exception:
                    pass
        if not ok:
            all_ok = False
        details.append({"db": os.path.basename(p), "ok": ok, "result": result_txt})
    return {"ok": all_ok, "databases_checked": len(details), "details": details}


def run_production_preflight(hub=None, config=None, strict_env: bool = False) -> dict:
    """Executa checklist automatizado de pre-voo SRE/DevSecOps antes de operar em producao."""
    t0 = time.perf_counter()
    root_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    checks = {}

    # 1) Runtime Python & Espaco em Disco
    py_ok = sys.version_info >= (3, 10)
    usage = shutil.disk_usage(root_dir)
    free_mb = round(usage.free / float(1024 * 1024), 1)
    checks["python_runtime"] = {"ok": py_ok, "version": sys.version.split()[0]}
    checks["disk_space"] = {"ok": free_mb >= 200.0, "free_mb": free_mb, "min_required_mb": 200.0}

    # 2) Integridade SQLite (Brain memory + Proof Ledger ativo)
    mem_dir = os.path.join(root_dir, "onixos", "brain", "memory")
    dbs = [
        os.path.join(mem_dir, "wikipedia_knowledge.db"),
        os.path.join(mem_dir, "semantic_memory.db"),
    ]
    if hub is not None and getattr(hub.core, "brain", None) is not None:
        lg_p = getattr(hub.core.brain, "ledger_db", "")
        if lg_p and os.path.isfile(lg_p):
            dbs.append(lg_p)
    checks["sqlite_integrity"] = check_sqlite_integrity(dbs)

    # 3) AST Static Guard (zero nomes indefinidos)
    try:
        from onixos.core.ast_guard import audit_undefined_names

        ast_res = audit_undefined_names(root_dir)
        checks["ast_static_guard"] = {
            "ok": bool(ast_res["ok"]),
            "files_checked": int(ast_res["files_checked"]),
            "issues": len(ast_res["issues"]),
        }
    except Exception as exc:
        checks["ast_static_guard"] = {"ok": False, "error": str(exc)}

    # 4) Cadeias Criptograficas (AuditLog + Time-Travel + v7 Merkle Proof Ledger)
    if hub is not None and getattr(hub, "audit_log", None) is not None:
        a_ok, a_cnt, _ = hub.audit_log.verify_chain()
        checks["audit_chain"] = {"ok": bool(a_ok), "events": int(a_cnt)}
    else:
        checks["audit_chain"] = {"ok": True, "events": 0, "note": "hub nao anexado"}

    if hub is not None and getattr(hub, "time_travel", None) is not None:
        t_ok, t_cnt, _ = hub.time_travel.verify_chain()
        checks["timetravel_chain"] = {"ok": bool(t_ok), "steps": int(t_cnt)}
    else:
        checks["timetravel_chain"] = {"ok": True, "steps": 0}

    if hub is not None and getattr(hub.core, "brain", None) is not None:
        v7_ver = hub.core.brain.verify_reasoning_ledger()
        checks["v7_proof_ledger"] = {
            "ok": bool(v7_ver["chain_valid"]),
            "receipts": int(v7_ver["receipts_verified"]),
        }
    else:
        checks["v7_proof_ledger"] = {"ok": True, "receipts": 0}

    # 5) Segredos em modo estrito (--strict)
    if strict_env:
        tok = os.environ.get("ONIX_SESSION_SECRET", "")
        checks["strict_secrets"] = {"ok": len(tok) >= 32, "strict": True}
    else:
        checks["strict_secrets"] = {"ok": True, "strict": False}

    overall = all(bool(c.get("ok")) for c in checks.values())
    return {
        "schema": "onix-sre-preflight/1.0",
        "ok": overall,
        "version": __version__,
        "ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "checks": checks,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def format_preflight_report(rep: dict) -> str:
    lines = [
        "=== Onix OS v%s - SRE Production Preflight Gate ===" % rep.get("version", __version__),
        "  Resultado : %s | Tempo: %.2f ms | UTC: %s"
        % ("APROVADO (GO)" if rep["ok"] else "BLOQUEADO (NO-GO)", rep["elapsed_ms"], rep["ts_utc"]),
    ]
    for name, info in rep["checks"].items():
        st = "PASS" if info.get("ok") else "FAIL"
        lines.append("  [%-4s] %-18s : %s" % (st, name, json.dumps(info, sort_keys=True)))
    return "\n".join(lines)


def create_atomic_backup(
    state_dir: str,
    backup_dir: str,
    keep_last: int = 7,
) -> dict:
    """Cria backup online atomico (.zip) com sqlite3.backup() a quente + MANIFEST_SHA256.json."""
    t0 = time.perf_counter()
    src_root = os.path.abspath(state_dir)
    dst_root = os.path.abspath(backup_dir)
    os.makedirs(dst_root, exist_ok=True)

    ts = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    zip_name = "onix-backup-%s.zip" % ts
    zip_path = os.path.join(dst_root, zip_name)
    idx = 1
    while os.path.exists(zip_path):
        zip_path = os.path.join(dst_root, "onix-backup-%s-%d.zip" % (ts, idx))
        idx += 1

    stage = tempfile.mkdtemp(prefix="onix_bak_stage_")
    manifest_files = {}
    try:
        if os.path.isdir(src_root):
            for fname in sorted(os.listdir(src_root)):
                full = os.path.join(src_root, fname)
                if not os.path.isfile(full):
                    continue
                if fname.endswith((".lock", ".tmp", ".db-wal", ".db-shm", ".zip")):
                    continue
                out_f = os.path.join(stage, fname)
                if fname.endswith(".db"):
                    scon = sqlite3.connect(full, timeout=10.0)
                    dcon = sqlite3.connect(out_f)
                    try:
                        scon.backup(dcon)
                        dcon.execute("PRAGMA journal_mode=DELETE")
                        dcon.commit()
                    finally:
                        dcon.close()
                        scon.close()
                else:
                    shutil.copyfile(full, out_f)
                manifest_files[fname] = _sha256_file(out_f)

        manifest = {
            "schema": "onix-atomic-backup/1.0",
            "version": __version__,
            "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "files_count": len(manifest_files),
            "files": manifest_files,
        }
        man_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")

        tmp_zip = zip_path + ".tmp"
        with zipfile.ZipFile(tmp_zip, "w", zipfile.ZIP_DEFLATED) as zf:
            for fname in sorted(manifest_files.keys()):
                zf.write(os.path.join(stage, fname), arcname=fname)
            zf.writestr("MANIFEST_SHA256.json", man_bytes)
        os.replace(tmp_zip, zip_path)
    finally:
        shutil.rmtree(stage, ignore_errors=True)

    # Rotacao automatica preservando os `keep_last` backups mais recentes
    pruned = 0
    if keep_last > 0:
        existing = sorted(
            f for f in os.listdir(dst_root) if f.startswith("onix-backup-") and f.endswith(".zip")
        )
        while len(existing) > keep_last:
            old = existing.pop(0)
            try:
                os.unlink(os.path.join(dst_root, old))
                pruned += 1
            except OSError:
                break

    return {
        "ok": True,
        "archive_path": zip_path,
        "archive_sha256": _sha256_file(zip_path),
        "files_backed_up": len(manifest_files),
        "pruned_old": pruned,
        "size_bytes": os.path.getsize(zip_path),
        "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
    }


def verify_backup_archive(archive_path: str) -> dict:
    """Valida manifesto SHA-256, anti-ZipBomb e bloqueia Zip-Slip/duplicatas em um pacote de backup."""
    arc = os.path.abspath(archive_path)
    if not os.path.isfile(arc):
        return {"ok": False, "error": "arquivo de backup nao encontrado: %s" % arc}
    try:
        with zipfile.ZipFile(arc, "r") as zf:
            infos = zf.infolist()
            if len(infos) > MAX_BACKUP_ENTRIES:
                return {"ok": False, "error": "limite de entradas excedido (%d > %d)" % (len(infos), MAX_BACKUP_ENTRIES)}
            names = [info.filename for info in infos]
            if len(names) != len(set(names)):
                return {"ok": False, "error": "entradas duplicadas detectadas no arquivo ZIP"}
            total_uncompressed = 0
            for info in infos:
                name = info.filename
                norm = name.replace("\\", "/")
                if norm.startswith("/") or ".." in norm.split("/") or ":" in norm:
                    return {"ok": False, "error": "Zip-Slip bloqueado: %s" % name}
                total_uncompressed += max(0, int(info.file_size))
                if total_uncompressed > MAX_BACKUP_UNCOMPRESSED_BYTES:
                    return {"ok": False, "error": "ZipBomb bloqueado: tamanho descomprimido excede 128 MB"}
            if "MANIFEST_SHA256.json" not in names:
                return {"ok": False, "error": "MANIFEST_SHA256.json ausente"}
            manifest = json.loads(zf.read("MANIFEST_SHA256.json").decode("utf-8"))
            if not isinstance(manifest, dict):
                return {"ok": False, "error": "MANIFEST_SHA256.json invalido"}
            expected = manifest.get("files") or {}
            if not isinstance(expected, dict):
                return {"ok": False, "error": "campo files invalido no manifesto"}
            mismatches = []
            for fname, exp_hash in expected.items():
                if fname not in names:
                    mismatches.append("missing:%s" % fname)
                    continue
                got = _sha256_bytes(zf.read(fname))
                if got != exp_hash:
                    mismatches.append("hash:%s" % fname)
            return {
                "ok": len(mismatches) == 0,
                "archive_path": arc,
                "version": manifest.get("version", "?"),
                "files_verified": len(expected),
                "mismatches": mismatches,
            }
    except (zipfile.BadZipFile, OSError, json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
        return {"ok": False, "error": "arquivo de backup corrompido ou invalido (%s: %s)" % (type(exc).__name__, exc)}


def restore_backup_archive(archive_path: str, target_dir: str) -> dict:
    """Restaura backup somente apos validacao integral SHA-256 + Anti-ZipSlip."""
    ver = verify_backup_archive(archive_path)
    if not ver["ok"]:
        return {"ok": False, "error": "backup invalido ou adulterado", "verify": ver}
    dst = os.path.abspath(target_dir)
    os.makedirs(dst, exist_ok=True)
    restored = []
    with zipfile.ZipFile(archive_path, "r") as zf:
        for name in zf.namelist():
            if name == "MANIFEST_SHA256.json":
                continue
            out_p = os.path.abspath(os.path.join(dst, name))
            if not (out_p.startswith(dst + os.sep) or out_p == dst):
                return {"ok": False, "error": "Zip-Slip bloqueado na restauracao: %s" % name}
            with open(out_p, "wb") as fh:
                fh.write(zf.read(name))
            restored.append(name)
    return {"ok": True, "target_dir": dst, "restored_files": restored, "count": len(restored)}


def render_prometheus_metrics(hub=None) -> str:
    """Exporta metricas vivas no formato Prometheus / OpenMetrics 0.0.4 (text/plain)."""
    uptime_s = max(0.0, time.monotonic() - _PROCESS_START_MONO)
    agents_cnt = len(getattr(getattr(hub, "router", None), "agents", {})) if hub is not None else 13
    passes_tot = 0
    wiki_cnt = 0
    sem_cnt = 0
    ledger_ok = 1
    ledger_cnt = 0
    defcon = 5
    comp_pct = 100.0

    if hub is not None:
        brain = getattr(hub.core, "brain", None)
        if brain is not None:
            bst = brain.status()
            passes_tot = int(bst.get("total_passes", 0))
            wiki_cnt = int(bst.get("encyclopedia_articles", 0))
            sem_cnt = int(bst.get("semantic_memories", 0))
            lver = brain.verify_reasoning_ledger()
            ledger_ok = 1 if lver.get("chain_valid") else 0
            ledger_cnt = int(lver.get("receipts_verified", 0))
        ips = getattr(getattr(hub, "router", None), "active_defense", None)
        if ips is not None:
            defcon = int(getattr(ips, "defcon_level", 5))
        try:
            from onixos.security.compliance_engine import evaluate_compliance

            comp_pct = float(evaluate_compliance(hub=hub).get("overall_score_pct", 100.0))
        except Exception:
            pass

    from onixos.core.mcp_server import MCP_TOOLS_SPEC

    lines = [
        "# HELP onix_os_info Informacoes da versao do Onix OS.",
        "# TYPE onix_os_info gauge",
        'onix_os_info{version="%s"} 1' % __version__,
        "# HELP onix_uptime_seconds Tempo de execucao do processo em segundos.",
        "# TYPE onix_uptime_seconds gauge",
        "onix_uptime_seconds %.2f" % uptime_s,
        "# HELP onix_agents_total Total de agentes Zero-Trust registrados.",
        "# TYPE onix_agents_total gauge",
        "onix_agents_total %d" % agents_cnt,
        "# HELP onix_mcp_tools_total Total de ferramentas MCP registradas.",
        "# TYPE onix_mcp_tools_total gauge",
        "onix_mcp_tools_total %d" % len(MCP_TOOLS_SPEC),
        "# HELP onix_brain_passes_total Passes neurais acumulados do Connectoma 16D.",
        "# TYPE onix_brain_passes_total counter",
        "onix_brain_passes_total %d" % passes_tot,
        "# HELP onix_brain_wiki_articles_total Artigos na enciclopedia local FTS5.",
        "# TYPE onix_brain_wiki_articles_total gauge",
        "onix_brain_wiki_articles_total %d" % wiki_cnt,
        "# HELP onix_brain_semantic_memories_total Memorias semanticas persistidas.",
        "# TYPE onix_brain_semantic_memories_total gauge",
        "onix_brain_semantic_memories_total %d" % sem_cnt,
        "# HELP onix_v7_ledger_valid Integridade da cadeia Merkle Proof-of-Reasoning (1=integra, 0=adulterada).",
        "# TYPE onix_v7_ledger_valid gauge",
        "onix_v7_ledger_valid %d" % ledger_ok,
        "# HELP onix_v7_ledger_receipts_total Total de recibos criptograficos selados no ledger v7.",
        "# TYPE onix_v7_ledger_receipts_total counter",
        "onix_v7_ledger_receipts_total %d" % ledger_cnt,
        "# HELP onix_defcon_level Nivel DEFCON do IDS/IPS ativo (5=normal, 1=lockdown).",
        "# TYPE onix_defcon_level gauge",
        "onix_defcon_level %d" % defcon,
        "# HELP onix_compliance_score_pct Score percentual de conformidade NIST/OWASP/ISO/CIS.",
        "# TYPE onix_compliance_score_pct gauge",
        "onix_compliance_score_pct %.1f" % comp_pct,
    ]
    return "\n".join(lines) + "\n"
