"""Onix Runtime Watch / eBPF Collector Bridge (P1 #7, 100% stdlib)."""

import os
import platform
import shutil
import sys
import time

from onixos.core.logging_core import log_recoverable


def runtime_watch_scan(canary_db_path: str = ".onix_canaries.json", audit_log=None) -> dict:
    """Executa varredura em tempo real de anomalias de execucao, canarios e postura eBPF."""
    is_linux = sys.platform.startswith("linux")
    bpf_src = os.path.join(
        os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
        "native", "onix-ebpf", "onix_exec_monitor.bpf.c",
    )
    bpf_obj = os.path.splitext(bpf_src)[0] + ".o"
    findings = []

    # 1. Fileless process detection on Linux
    proc_scanned = 0
    if is_linux and os.path.isdir("/proc"):
        for pid in os.listdir("/proc"):
            if not pid.isdigit():
                continue
            proc_scanned += 1
            if proc_scanned > 300:
                break
            try:
                exe = os.readlink("/proc/%s/exe" % pid)
                if "(deleted)" in exe:
                    findings.append({"severity": "HIGH", "kind": "fileless_exec", "detail": "PID %s -> %s" % (pid, exe[:72])})
            except OSError:
                continue

    # 2. Canary tampering rapid check (suporta formato dict {path: meta} e list[dict])
    if canary_db_path and os.path.isfile(canary_db_path):
        try:
            import hashlib
            import json

            with open(canary_db_path, "r", encoding="utf-8") as fh:
                db = json.load(fh)
            raw_canaries = db.get("canaries") if isinstance(db, dict) else None
            entries = []
            if isinstance(raw_canaries, dict):
                for p, meta in raw_canaries.items():
                    entries.append((p, (meta or {}).get("sha256", "") if isinstance(meta, dict) else ""))
            elif isinstance(raw_canaries, list):
                for item in raw_canaries:
                    if isinstance(item, dict):
                        entries.append((item.get("path", ""), item.get("sha256", "")))
            for p, expected_sha in entries:
                if not p:
                    continue
                if not os.path.isfile(p):
                    findings.append({"severity": "CRITICAL", "kind": "canary_missing", "detail": "Canario removido: %s" % p})
                elif expected_sha:
                    h = hashlib.sha256()
                    with open(p, "rb") as cfh:
                        h.update(cfh.read())
                    if h.hexdigest() != expected_sha:
                        findings.append({"severity": "CRITICAL", "kind": "canary_modified", "detail": "Canario adulterado (SHA-256): %s" % p})
        except Exception as exc:
            log_recoverable("ebpf_watch", "falha em verificacao de runtime", exc)

    # 3. Audit chain check
    if audit_log is not None:
        try:
            ok, _, msg = audit_log.verify_chain()
            if not ok:
                findings.append({"severity": "CRITICAL", "kind": "audit_tamper", "detail": msg})
        except Exception as exc:
            log_recoverable("ebpf_watch", "falha em verificacao de runtime", exc)

    return {
        "platform": platform.system(),
        "ebpf_source_ready": os.path.isfile(bpf_src),
        "ebpf_object_compiled": os.path.isfile(bpf_obj),
        "bpffs_active": bool(is_linux and os.path.isdir("/sys/fs/bpf")),
        "clang_available": bool(shutil.which("clang")),
        "processes_scanned": proc_scanned,
        "findings": findings,
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def format_runtime_watch_report(canary_db_path: str = ".onix_canaries.json", audit_log=None) -> str:
    st = runtime_watch_scan(canary_db_path=canary_db_path, audit_log=audit_log)
    lines = [
        "=== Onix Runtime Watch & Agente eBPF CO-RE ===",
        "  Plataforma       : %s (processos inspecionados: %d)" % (st["platform"], st["processes_scanned"]),
        "  Fonte eBPF CO-RE : %s | Objeto .bpf.o=%s" % (
            "OK" if st["ebpf_source_ready"] else "ausente",
            "COMPILADO" if st["ebpf_object_compiled"] else "pendente (clang)",
        ),
        "  bpffs / clang    : bpffs=%s | clang=%s" % (
            "ATIVO" if st["bpffs_active"] else "indisponivel",
            "OK" if st["clang_available"] else "ausente",
        ),
        "  Alertas TempoReal: %d" % len(st["findings"]),
    ]
    for f in st["findings"]:
        lines.append("    [%s] (%s) %s" % (f["severity"], f["kind"], f["detail"]))
    if not st["findings"]:
        lines.append("    [OK] Nenhuma execucao suspeita, violacao de canario ou falha de trilha.")
    return "\n".join(lines)
