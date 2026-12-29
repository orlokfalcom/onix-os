"""Trilha de auditoria encadeada por hash SHA-256 (tamper-evident).

Cada evento registrado pelo Router inclui o hash do evento anterior,
permitindo detectar alteracoes ou remocoes posteriores no log.
"""

import hashlib
import json
import os
import threading
import time

from onixos import __version__
from onixos.core.file_lock import InterProcessFileLock
from onixos.core.logging_core import log_recoverable

GENESIS_HASH = "0" * 64


def _compute_hash(entry: dict) -> str:
    payload = json.dumps(
        {
            "seq": entry["seq"],
            "ts": entry["ts"],
            "agent": entry["agent"],
            "verb": entry["verb"],
            "status": entry["status"],
            "detail": entry["detail"],
            "prev_hash": entry["prev_hash"],
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


class AuditLog:
    def __init__(self, path: str = ".onix_audit.jsonl"):
        self.path = os.path.abspath(path)
        self._lock = threading.Lock()

    def _last_state(self):
        if not os.path.isfile(self.path):
            return 0, GENESIS_HASH
        last_line = ""
        with open(self.path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                stripped = line.strip()
                if stripped:
                    last_line = stripped
        if not last_line:
            return 0, GENESIS_HASH
        try:
            data = json.loads(last_line)
        except json.JSONDecodeError:
            # Mantem hash sentinela para nao mascarar corrupcao durante verify_chain
            return 0, "CORRUPTED_" + hashlib.sha256(last_line.encode("utf-8")).hexdigest()[:54]
        return int(data.get("seq", 0)), str(data.get("hash", GENESIS_HASH))

    def record(self, agent: str, verb: str, status: str, detail: str = "") -> dict:
        with self._lock, InterProcessFileLock(self.path):
            seq, prev_hash = self._last_state()
            entry = {
                "seq": seq + 1,
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "agent": str(agent),
                "verb": str(verb),
                "status": str(status),
                "detail": str(detail)[:300],
                "prev_hash": prev_hash,
            }
            entry["hash"] = _compute_hash(entry)
            parent = os.path.dirname(self.path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            is_new = not os.path.exists(self.path)
            with open(self.path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, sort_keys=True) + "\n")
                fh.flush()
                try:
                    os.fsync(fh.fileno())
                except OSError as exc:
                    log_recoverable("audit", "fsync indisponivel", exc)
            if is_new and os.name == "posix":
                try:
                    os.chmod(self.path, 0o600)
                except OSError as exc:
                    log_recoverable("audit", "chmod 0600 falhou", exc)
            return entry

    def summary(self) -> dict:
        """Retorna resumo estruturado da trilha de auditoria (para SIEM/relatorios)."""
        ok, total, msg = self.verify_chain()
        by_status = {}
        by_agent = {}
        last_hash = GENESIS_HASH
        with self._lock:
            if os.path.isfile(self.path):
                with open(self.path, "r", encoding="utf-8", errors="replace") as fh:
                    for raw in fh:
                        line = raw.strip()
                        if not line:
                            continue
                        try:
                            entry = json.loads(line)
                        except json.JSONDecodeError:
                            by_status["CORROMPIDO"] = by_status.get("CORROMPIDO", 0) + 1
                            continue
                        st = str(entry.get("status", "UNKNOWN"))
                        ag = str(entry.get("agent", "?"))
                        by_status[st] = by_status.get(st, 0) + 1
                        by_agent[ag] = by_agent.get(ag, 0) + 1
                        if entry.get("hash"):
                            last_hash = str(entry["hash"])
        return {
            "path": self.path,
            "chain_ok": ok,
            "total_events": total,
            "message": msg,
            "last_hash": last_hash,
            "by_status": by_status,
            "by_agent": by_agent,
        }

    def verify_chain(self):
        """Valida toda a cadeia de hashes. Retorna (integro, total, mensagem)."""
        with self._lock, InterProcessFileLock(self.path):
            if not os.path.isfile(self.path):
                return True, 0, "nenhum evento registrado ainda"
            expected_prev = GENESIS_HASH
            expected_seq = 1
            total = 0
            with open(self.path, "r", encoding="utf-8", errors="replace") as fh:
                for lineno, raw in enumerate(fh, 1):
                    line = raw.strip()
                    if not line:
                        continue
                    total += 1
                    try:
                        entry = json.loads(line)
                    except json.JSONDecodeError:
                        return False, total, "JSON invalido na linha %d" % lineno
                    if entry.get("seq") != expected_seq:
                        return False, total, "sequencia quebrada na linha %d (esperado %d)" % (
                            lineno,
                            expected_seq,
                        )
                    if entry.get("prev_hash") != expected_prev:
                        return False, total, "encadeamento quebrado na linha %d" % lineno
                    calc = _compute_hash(entry)
                    if entry.get("hash") != calc:
                        return False, total, "hash adulterado na linha %d" % lineno
                    expected_prev = calc
                    expected_seq += 1
            return True, total, "cadeia integra (%d evento(s))" % total

    def tail(self, limit: int = 10) -> list:
        with self._lock:
            if not os.path.isfile(self.path):
                return []
            entries = []
            with open(self.path, "r", encoding="utf-8", errors="replace") as fh:
                for raw in fh:
                    line = raw.strip()
                    if not line:
                        continue
                    try:
                        entries.append(json.loads(line))
                    except json.JSONDecodeError:
                        entries.append({"seq": "?", "ts": "?", "status": "CORROMPIDO",
                                        "agent": "?", "verb": "?", "detail": line[:80]})
            return entries[-max(1, int(limit)):]

    def export_siem_cef(self, limit: int = 100, version: str = "") -> str:
        """Exporta eventos da trilha em formato CEF (Common Event Format) para SIEM."""
        eff_ver = str(version or __version__)
        sev_map = {
            "ALLOW": 2,
            "DRY_RUN": 1,
            "CANCEL": 3,
            "DENY": 7,
            "ISOLATED": 8,
            "ERROR": 6,
            "CORROMPIDO": 10,
        }

        def _cef_esc(val: str) -> str:
            return str(val or "").replace("\\", "\\\\").replace("|", "\\|").replace("=", "\\=").replace("\n", " ")

        lines = []
        for ev in self.tail(limit=limit):
            st = str(ev.get("status", "UNKNOWN")).upper()
            sev = sev_map.get(st, 5)
            sig = "%s.%s" % (ev.get("agent", "?"), ev.get("verb", "?"))
            ext = "seq=%s rt=%s outcome=%s msg=%s cs1=%s cs1Label=sha256" % (
                _cef_esc(ev.get("seq", "")),
                _cef_esc(ev.get("ts", "")),
                _cef_esc(st),
                _cef_esc(ev.get("detail", "")),
                _cef_esc(str(ev.get("hash", ""))[:16]),
            )
            lines.append(
                "CEF:0|OnixOS|ZeroTrust|%s|%s|%s|%d|%s"
                % (_cef_esc(eff_ver), _cef_esc(sig), _cef_esc(st), sev, ext)
            )
        return "\n".join(lines)

    def merkle_anchor(self, private_key_hex: str = "") -> dict:
        """Gera Arvore de Merkle SHA-256 + ancora assinada Ed25519 sobre toda a trilha."""
        from onixos.security.crypto_advanced import build_signed_merkle_anchor

        lines = []
        with self._lock, InterProcessFileLock(self.path):
            if os.path.isfile(self.path):
                with open(self.path, "r", encoding="utf-8", errors="replace") as fh:
                    lines = [ln.strip() for ln in fh if ln.strip()]
        return build_signed_merkle_anchor(lines, source_name="audit_log", private_key_hex=private_key_hex)

    def rotate_if_needed(self, max_bytes: int = 5 * 1024 * 1024) -> dict:
        """Rotaciona log quando excede `max_bytes`, preservando ancora SHA-256 no novo arquivo."""
        with self._lock, InterProcessFileLock(self.path):
            if not os.path.isfile(self.path):
                return {"rotated": False, "reason": "arquivo inexistente"}
            sz = os.path.getsize(self.path)
            if sz < int(max_bytes):
                return {"rotated": False, "size_bytes": sz, "max_bytes": int(max_bytes)}
            seq, last_hash = self._last_state()
            ts_tag = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
            archive_path = "%s.%s.archive" % (self.path, ts_tag)
            suffix = 1
            while os.path.exists(archive_path):
                archive_path = "%s.%s.%d.archive" % (self.path, ts_tag, suffix)
                suffix += 1
            os.replace(self.path, archive_path)
            seal_entry = {
                "seq": 1,
                "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "agent": "audit",
                "verb": "log_rotate",
                "status": "ALLOW",
                "detail": "rotated_from=%s prev_seq=%d prev_tip=%s" % (os.path.basename(archive_path), seq, last_hash[:16]),
                "prev_hash": GENESIS_HASH,
            }
            seal_entry["hash"] = _compute_hash(seal_entry)
            with open(self.path, "w", encoding="utf-8") as fh:
                fh.write(json.dumps(seal_entry, sort_keys=True) + "\n")
                fh.flush()
                try:
                    os.fsync(fh.fileno())
                except OSError:
                    pass
            if os.name == "posix":
                try:
                    os.chmod(self.path, 0o600)
                except OSError:
                    pass
            return {"rotated": True, "archive_path": archive_path, "previous_events": seq, "previous_tip_hash": last_hash}
