"""SystemWatchdog - Watchdog de Integridade & Auto-Cura Continua do Onix OS v3.2.

Combina 5 invariantes em um unico ciclo rapido (< 30 ms):
  1. Integridade da cadeia criptografica AuditLog SHA-256;
  2. Saude do grafo illumos SMF + MINIX 3 Reincarnation Server (com auto-cura opcional);
  3. Pressao de Memoria RAM e Disco do host (alerta acima de 90%);
  4. Verificacao rapida NetBSD Veriexec sobre modulos criticos de seguranca;
  5. Estado vivo do Cerebro Onix IA 16D (coerencia + vigilancia D8 + alertas EventBus).
"""

import os
import time

from onixos import __version__
from onixos.agents.system_agent import get_disk_stats, get_memory_stats
from onixos.security.veriexec import VeriexecEngine


class SystemWatchdog:
    """Monitor de saude proativo com auto-cura SMF/MINIX e verificacao criptografica."""

    def __init__(self, ram_warn_pct: float = 90.0, disk_warn_pct: float = 90.0):
        self.ram_warn_pct = float(ram_warn_pct)
        self.disk_warn_pct = float(disk_warn_pct)
        self.cycles = 0
        self.healed_total = 0
        self.last_report = None

    def run_cycle(self, hub=None, auto_heal: bool = True) -> dict:
        t0 = time.perf_counter()
        self.cycles += 1
        checks = []
        healed = []

        # 1) Cadeia SHA-256 AuditLog
        if hub is not None and getattr(hub, "audit_log", None) is not None:
            ok_a, tot_a, msg_a = hub.audit_log.verify_chain()
            checks.append(("audit_sha256", "PASS" if ok_a else "FAIL", "%s (%d eventos)" % (msg_a, tot_a)))
        else:
            checks.append(("audit_sha256", "WARN", "AuditLog nao anexado"))

        # 2) Grafo SMF + Auto-Cura MINIX 3
        if hub is not None and getattr(hub, "router", None) is not None:
            smf = hub.router.smf
            degraded_list = [
                fmri for fmri, s in smf._services.items() if s.get("state") in ("degraded", "maintenance")
            ]
            if degraded_list and auto_heal:
                for fmri in degraded_list:
                    smf.clear_maintenance(fmri)
                    healed.append(fmri)
                    self.healed_total += 1
                hub.router.event_bus.publish("watchdog.healed", {"services": healed})
            online = sum(1 for s in smf._services.values() if s.get("state") == "online")
            total = len(smf._services)
            st_smf = "PASS" if online == total else "WARN"
            det = "%d/%d ONLINE%s" % (online, total, (" (auto-curados: %d)" % len(healed)) if healed else "")
            checks.append(("smf_reincarnator", st_smf, det))
        else:
            checks.append(("smf_reincarnator", "WARN", "SMF nao anexado"))

        # 3) Pressao de RAM e Disco
        mem = get_memory_stats()
        dsk = get_disk_stats(getattr(getattr(hub, "config", None), "workdir", ".") or ".")
        ram_p = float(mem.get("pct", 0.0)) if mem.get("ok") else 0.0
        dsk_p = float(dsk.get("pct", 0.0)) if dsk.get("ok") else 0.0
        res_ok = (ram_p < self.ram_warn_pct) and (dsk_p < self.disk_warn_pct)
        checks.append((
            "host_resources",
            "PASS" if res_ok else "WARN",
            "RAM=%.1f%% | Disco=%.1f%% (limiar=%.0f%%)" % (ram_p, dsk_p, self.ram_warn_pct),
        ))

        # 4) Veriexec rapido sobre nucleo de seguranca (onixos/security)
        sec_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "security")
        ve = VeriexecEngine(strict_level=2)
        ve.enroll_directory(sec_dir, max_files=60)
        vres = ve.audit_all()
        checks.append((
            "veriexec_security",
            "PASS" if vres["ok"] and vres["total"] > 0 else "FAIL",
            "%d/%d modulos de seguranca selados SHA-256" % (vres["verified"], vres["total"]),
        ))

        # 5) Cerebro 16D & Alertas EventBus
        brain_obj = getattr(getattr(hub, "core", None), "brain", None) if hub is not None else None
        if brain_obj is not None:
            bst = brain_obj.status()
            alerts_n = len(getattr(hub, "security_alerts", []))
            checks.append((
                "brain_16d",
                "PASS" if bst["coherence"] >= 0.7 else "WARN",
                "coerencia=%.3f | D8=%.2f | passes_sessao=%d | alertas=%d"
                % (bst["coherence"], bst["immune_vigilance"], bst["session_passes"], alerts_n),
            ))
        else:
            checks.append(("brain_16d", "PASS", "modo deterministico"))

        # 6) Integridade SHA-256 da cadeia Time-Travel
        tt_eng = getattr(hub, "time_travel", None) if hub is not None else None
        if tt_eng is not None:
            tt_ok, tt_cnt, tt_msg = tt_eng.verify_chain()
            checks.append(("time_travel_chain", "PASS" if tt_ok else "FAIL", "%s (%d passo(s))" % (tt_msg, tt_cnt)))
        else:
            checks.append(("time_travel_chain", "WARN", "TimeTravelEngine nao anexado"))

        # 7) Integridade Merkle Proof-of-Reasoning Ledger (ONIX v7.0)
        if brain_obj is not None and hasattr(brain_obj, "verify_reasoning_ledger"):
            lver = brain_obj.verify_reasoning_ledger()
            checks.append((
                "v7_proof_ledger",
                "PASS" if lver["chain_valid"] else "FAIL",
                "cadeia=%s | recibos=%d" % ("INTEGRA" if lver["chain_valid"] else "ADULTERADA", lver["receipts_verified"]),
            ))
        else:
            checks.append(("v7_proof_ledger", "PASS", "modo deterministico"))

        failed = sum(1 for _, st, _ in checks if st == "FAIL")
        warns = sum(1 for _, st, _ in checks if st == "WARN")
        report = {
            "cycle": self.cycles,
            "ok": failed == 0,
            "passed": len(checks) - failed - warns,
            "warn": warns,
            "failed": failed,
            "healed": healed,
            "healed_total": self.healed_total,
            "elapsed_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "checks": checks,
            "ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        self.last_report = report
        return report

    def format_report(self, report: dict = None) -> str:
        r = report or self.last_report
        if not r:
            return "[INFO] Watchdog ainda nao executou nenhum ciclo."
        lines = [
            "=== Onix SystemWatchdog v%s (Integridade & Auto-Cura - 7 Invariantes) ===" % __version__,
            "  Ciclo #%d | Status: %s | Auto-curados: %d | Tempo: %.2f ms"
            % (r["cycle"], "SAUDAVEL" if r["ok"] else "ALERTA", r["healed_total"], r["elapsed_ms"]),
        ]
        for name, st, detail in r["checks"]:
            lines.append("  [%-4s] %-18s : %s" % (st, name, detail))
        return "\n".join(lines)
