"""Telemetria SOC, Postura eBPF & Exportacao OpenTelemetry (OTel JSON, 100% stdlib)."""

import json
import os
import platform
import shutil
import sys
import time

from onixos.core.logging_core import log_recoverable


def soc_telemetry_posture(audit_log=None) -> dict:
    """Coleta postura de telemetria de kernel (eBPF/auditd/ETW) e anomalias em tempo real."""
    is_linux = sys.platform.startswith("linux")
    ebpf_fs = os.path.isdir("/sys/fs/bpf") if is_linux else False
    tracefs = os.path.isdir("/sys/kernel/tracing") if is_linux else False
    auditd = bool(shutil.which("auditctl") or os.path.exists("/var/log/audit/audit.log")) if is_linux else False
    etw_win = bool(sys.platform.startswith("win") and shutil.which("wevtutil"))

    anomalies = []
    # Em Linux, detecta processos executando a partir de binarios apagados em disco (tecnica fileless)
    if is_linux and os.path.isdir("/proc"):
        checked = 0
        for name in os.listdir("/proc"):
            if not name.isdigit():
                continue
            checked += 1
            if checked > 250:
                break
            exe_link = "/proc/%s/exe" % name
            try:
                target = os.readlink(exe_link)
                if "(deleted)" in target:
                    anomalies.append("PID %s executa binario removido: %s" % (name, target[:80]))
            except OSError:
                continue

    audit_ok = True
    audit_events = 0
    if audit_log is not None:
        try:
            audit_ok, audit_events, _ = audit_log.verify_chain()
            if not audit_ok:
                anomalies.append("Cadeia SHA-256 de auditoria comprometida")
        except Exception as exc:
            log_recoverable("telemetry", "falha ao verificar cadeia AuditLog", exc)

    return {
        "platform": platform.system(),
        "ebpf_bpffs": ebpf_fs,
        "kernel_tracefs": tracefs,
        "auditd_ready": auditd,
        "windows_etw_ready": etw_win,
        "audit_chain_ok": audit_ok,
        "audit_events": audit_events,
        "anomalies": anomalies[:20],
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def format_soc_telemetry_report(audit_log=None) -> str:
    st = soc_telemetry_posture(audit_log=audit_log)
    lines = [
        "=== Telemetria SOC, eBPF & Deteccao de Anomalias ===",
        "  Plataforma       : %s" % st["platform"],
        "  eBPF / tracefs   : bpffs=%s | tracefs=%s" % (
            "ATIVO" if st["ebpf_bpffs"] else "indisponivel",
            "ATIVO" if st["kernel_tracefs"] else "indisponivel",
        ),
        "  Auditd / Win ETW : auditd=%s | ETW=%s" % (
            "OK" if st["auditd_ready"] else "ausente",
            "OK" if st["windows_etw_ready"] else "n/a",
        ),
        "  Trilha SHA-256   : %s (%d evento(s))" % ("INTEGRA" if st["audit_chain_ok"] else "ALERTA", st["audit_events"]),
        "  Anomalias Ativas : %d" % len(st["anomalies"]),
    ]
    for an in st["anomalies"]:
        lines.append("    [ALERTA] %s" % an)
    if not st["anomalies"]:
        lines.append("    [OK] Nenhuma anomalia fileless ou violacao de trilha detectada.")
    return "\n".join(lines)


def export_otel_json(audit_log=None, limit: int = 20) -> str:
    """Exporta eventos recentes de auditoria no formato OpenTelemetry Logs JSON (OTLP-like)."""
    records = []
    if audit_log is not None and os.path.isfile(audit_log.path):
        try:
            with open(audit_log.path, "r", encoding="utf-8", errors="replace") as fh:
                raw_lines = [ln.strip() for ln in fh if ln.strip()]
            for ln in raw_lines[-max(1, min(int(limit or 20), 200)):]:
                try:
                    ev = json.loads(ln)
                except json.JSONDecodeError:
                    continue
                status = str(ev.get("status", "ok"))
                sev = "WARN" if status in ("denied", "error", "cancelled") else "INFO"
                records.append({
                    "timestamp": ev.get("ts", ""),
                    "severityText": sev,
                    "body": "%s.%s -> %s" % (ev.get("agent", "?"), ev.get("verb", "?"), status),
                    "attributes": {
                        "onix.agent": ev.get("agent", ""),
                        "onix.verb": ev.get("verb", ""),
                        "onix.status": status,
                        "onix.hash": str(ev.get("hash", ""))[:24],
                    },
                })
        except OSError:
            pass

    payload = {
        "resourceLogs": [
            {
                "resource": {
                    "attributes": {
                        "service.name": "onix-os-zero-trust",
                        "host.os": platform.system(),
                    }
                },
                "scopeLogs": [
                    {
                        "scope": {"name": "onix.soc.telemetry", "version": "1.0"},
                        "logRecords": records,
                    }
                ],
            }
        ]
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)
