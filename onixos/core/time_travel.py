"""TimeTravelEngine - Checkpoint Atomico, Rollback & Replay Deterministico (v5.0).

Antes de qualquer acao mutavel de arquivo no Router, captura um snapshot delta
atomico (blob SHA-256 + metadados pre/pos) protegido por InterProcessFileLock.
Permite:
  - timeline(limit): listar linha do tempo auditavel de cada passo da IA/operador;
  - rollback(step_id): desfazer atomicamente o passo restaurando estado anterior
    sob verificacao check_file_jail;
  - replay(step_id, router, domain, role, dry_run): reexecutar deterministicamente
    para auditoria/debugging ("e se a politica fosse untrusted ou viewer?");
  - export_proof(step_id): emitir recibo criptografico Ed25519 do passo.
"""

import difflib
import hashlib
import json
import os
import tempfile
import time

from onixos.core.file_lock import InterProcessFileLock
from onixos.core.intent import Action, Intent
from onixos.core.logging_core import log_recoverable
from onixos.security.ed25519 import generate_keypair, sign_manifest, verify_manifest
from onixos.security.permissions import PermissionPolicy, check_file_jail

GENESIS_TT_HASH = "0" * 64
MAX_BLOB_BYTES = 4 * 1024 * 1024

MUTATING_FILE_VERBS = {
    ("files", "write"): ("path",),
    ("files", "copy"): ("dst",),
    ("files", "move"): ("src", "dst"),
    ("files", "mkdir"): ("path",),
    ("defense", "export_html_report"): ("path",),
}


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class TimeTravelEngine:
    """Motor de linha do tempo, checkpoint delta, rollback atomico e replay deterministico."""

    def __init__(self, store_dir: str):
        self.store_dir = os.path.abspath(store_dir)
        self.blobs_dir = os.path.join(self.store_dir, "blobs")
        self.timeline_path = os.path.join(self.store_dir, "timeline.jsonl")
        self._priv_hex, self._pub_hex = generate_keypair()

    def _ensure_dirs(self) -> None:
        os.makedirs(self.blobs_dir, exist_ok=True)

    def _save_blob(self, data: bytes) -> str:
        self._ensure_dirs()
        digest = _sha256_bytes(data)
        bpath = os.path.join(self.blobs_dir, digest)
        if not os.path.isfile(bpath):
            fd, tmp = tempfile.mkstemp(prefix=".tt_blob_", dir=self.blobs_dir)
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
                os.replace(tmp, bpath)
            except Exception:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass
                raise
        return digest

    def _read_blob(self, digest: str) -> bytes:
        bpath = os.path.join(self.blobs_dir, str(digest))
        with open(bpath, "rb") as fh:
            return fh.read()

    def capture_pre_state(self, action) -> list:
        """Captura snapshot delta dos alvos antes da execucao de uma acao mutavel."""
        arg_keys = MUTATING_FILE_VERBS.get((str(action.agent), str(action.verb)))
        if not arg_keys:
            return []
        snaps = []
        args = action.args or {}
        for key in arg_keys:
            raw_p = args.get(key)
            if not raw_p:
                continue
            target = os.path.abspath(os.path.expanduser(str(raw_p)))
            rec = {"arg_key": key, "path": target, "existed": False, "is_dir": False, "blob": "", "size": 0}
            if os.path.isdir(target):
                rec["existed"] = True
                rec["is_dir"] = True
            elif os.path.isfile(target):
                rec["existed"] = True
                try:
                    sz = os.path.getsize(target)
                    rec["size"] = sz
                    if sz <= MAX_BLOB_BYTES:
                        with open(target, "rb") as fh:
                            data = fh.read()
                        rec["blob"] = self._save_blob(data)
                except OSError as exc:
                    log_recoverable("time_travel", "falha ao capturar blob pre-estado", exc)
            snaps.append(rec)
        return snaps

    def _last_entry_meta(self) -> tuple:
        if not os.path.isfile(self.timeline_path):
            return 0, GENESIS_TT_HASH
        last = ""
        with open(self.timeline_path, "r", encoding="utf-8", errors="replace") as fh:
            for ln in fh:
                s = ln.strip()
                if s:
                    last = s
        if not last:
            return 0, GENESIS_TT_HASH
        try:
            obj = json.loads(last)
            return int(obj.get("step", 0)), str(obj.get("hash", GENESIS_TT_HASH))
        except json.JSONDecodeError:
            return 0, GENESIS_TT_HASH

    def record_step(
        self,
        action,
        status: str,
        domain: str,
        role: str,
        elapsed_ms: float = 0.0,
        pre_snapshots: list = None,
        summary: str = "",
    ) -> dict:
        """Grava um passo encadeado por SHA-256 na timeline sob InterProcessFileLock."""
        self._ensure_dirs()
        safe_args = {}
        for k, v in (action.args or {}).items():
            if k in ("passphrase", "password", "_cap_token"):
                safe_args[k] = "[REDACTED]"
            else:
                safe_args[k] = v if isinstance(v, (int, float, bool)) else str(v)[:180]

        with InterProcessFileLock(self.timeline_path):
            prev_step, prev_hash = self._last_entry_meta()
            step_num = prev_step + 1
            step_id = "step-%04d" % step_num
            entry = {
                "step": step_num,
                "step_id": step_id,
                "ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "agent": str(action.agent),
                "verb": str(action.verb),
                "args": safe_args,
                "description": str(action.description or "")[:140],
                "status": str(status),
                "domain": str(domain),
                "role": str(role),
                "elapsed_ms": round(float(elapsed_ms), 2),
                "undo_ready": bool(pre_snapshots) and status == "ALLOW",
                "pre_snapshots": list(pre_snapshots or []),
                "summary": str(summary or "")[:180],
                "prev_hash": prev_hash,
            }
            canonical = json.dumps(entry, sort_keys=True, separators=(",", ":")).encode("utf-8")
            entry["hash"] = _sha256_bytes(canonical)
            with open(self.timeline_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(entry, sort_keys=True) + "\n")
                fh.flush()
            return entry

    def list_steps(self, limit: int = 15) -> list:
        if not os.path.isfile(self.timeline_path):
            return []
        rows = []
        with InterProcessFileLock(self.timeline_path):
            with open(self.timeline_path, "r", encoding="utf-8", errors="replace") as fh:
                for raw in fh:
                    s = raw.strip()
                    if not s:
                        continue
                    try:
                        rows.append(json.loads(s))
                    except json.JSONDecodeError:
                        continue
        return rows[-max(1, int(limit)) :]

    def get_step(self, step_ref: str):
        needle = str(step_ref or "").strip().lower()
        if needle.isdigit():
            needle = "step-%04d" % int(needle)
        for row in reversed(self.list_steps(limit=500)):
            if str(row.get("step_id", "")).lower() == needle:
                return row
        return None

    def rollback(self, step_ref: str, config=None) -> dict:
        """Desfaz atomicamente um passo gravado restaurando arquivos ao estado pre-acao."""
        step = self.get_step(step_ref)
        if step is None:
            raise KeyError("passo nao encontrado na timeline: %s" % step_ref)
        snaps = step.get("pre_snapshots") or []
        if not snaps:
            raise ValueError("passo '%s' (%s.%s) nao possui snapshot de rollback" % (step["step_id"], step["agent"], step["verb"]))

        restored = []
        for snap in snaps:
            target = snap["path"]
            jerr = check_file_jail(config, target)
            if jerr:
                raise PermissionError(jerr)
            if not snap["existed"]:
                if os.path.isfile(target):
                    os.unlink(target)
                    restored.append("removido:%s" % os.path.basename(target))
                elif os.path.isdir(target):
                    try:
                        os.rmdir(target)
                        restored.append("rmdir:%s" % os.path.basename(target))
                    except OSError:
                        restored.append("dir_nao_vazio:%s" % os.path.basename(target))
            elif snap["blob"]:
                data = self._read_blob(snap["blob"])
                parent = os.path.dirname(target) or "."
                os.makedirs(parent, exist_ok=True)
                fd, tmp = tempfile.mkstemp(prefix=".tt_restore_", dir=parent)
                try:
                    with os.fdopen(fd, "wb") as fh:
                        fh.write(data)
                        fh.flush()
                    os.replace(tmp, target)
                except Exception:
                    try:
                        os.unlink(tmp)
                    except OSError:
                        pass
                    raise
                restored.append("restaurado:%s (%dB)" % (os.path.basename(target), len(data)))

        return {
            "step_id": step["step_id"],
            "original_action": "%s.%s" % (step["agent"], step["verb"]),
            "restored": restored,
            "ok": True,
        }

    def replay(self, step_ref: str, router, domain: str = "", role: str = "", dry_run: bool = True) -> dict:
        """Reexecuta deterministicamente um passo (em dry-run ou sob outra politica) para auditoria."""
        step = self.get_step(step_ref)
        if step is None:
            raise KeyError("passo nao encontrado na timeline: %s" % step_ref)
        eff_dom = str(domain or step.get("domain") or router.policy.domain).strip().lower()
        eff_role = str(role or step.get("role") or router.policy.role).strip().lower()

        from onixos.core.router import Router

        sim_pol = PermissionPolicy(domain=eff_dom, role=eff_role)
        sim_rt = Router(
            router.agents,
            policy=sim_pol,
            dry_run=bool(dry_run),
            audit_log=None,
            time_travel=None,
        )
        act = Action(step["agent"], step["verb"], dict(step.get("args") or {}), description="replay " + step["step_id"])
        out = sim_rt.execute(Intent("replay:" + step["step_id"], "", [act]), confirm_fn=lambda _a: False)
        return {
            "step_id": step["step_id"],
            "original_status": step["status"],
            "original_domain": step["domain"],
            "original_role": step["role"],
            "replay_domain": eff_dom,
            "replay_role": eff_role,
            "dry_run": bool(dry_run),
            "replay_output": out,
        }

    def export_proof(self, step_ref: str) -> tuple:
        """Emite prova criptografica Ed25519 verificavel do passo selecionado."""
        step = self.get_step(step_ref)
        if step is None:
            raise KeyError("passo nao encontrado na timeline: %s" % step_ref)
        payload = {
            "schema": "onix-timetravel-proof/1.0",
            "step_id": step["step_id"],
            "action": "%s.%s" % (step["agent"], step["verb"]),
            "status": step["status"],
            "domain": step["domain"],
            "role": step["role"],
            "step_hash": step["hash"],
            "prev_hash": step["prev_hash"],
            "ts_utc": step["ts_utc"],
        }
        signed = sign_manifest(payload, self._priv_hex)
        ok, msg = verify_manifest(signed, expected_public_key_hex=self._pub_hex)
        return signed, self._pub_hex, ok, msg

    def verify_chain(self) -> tuple:
        """Verifica criptograficamente toda a cadeia SHA-256 de timeline.jsonl."""
        if not os.path.isfile(self.timeline_path):
            return True, 0, "timeline vazia (integra)"
        prev = GENESIS_TT_HASH
        count = 0
        with InterProcessFileLock(self.timeline_path):
            with open(self.timeline_path, "r", encoding="utf-8", errors="replace") as fh:
                for idx, raw in enumerate(fh, 1):
                    s = raw.strip()
                    if not s:
                        continue
                    try:
                        obj = json.loads(s)
                    except json.JSONDecodeError:
                        return False, count, "JSON corrompido na linha %d" % idx
                    if str(obj.get("prev_hash", "")) != prev:
                        return False, count, "quebra de prev_hash no passo %s (linha %d)" % (obj.get("step_id", "?"), idx)
                    recorded = str(obj.get("hash", ""))
                    body = {k: v for k, v in obj.items() if k != "hash"}
                    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
                    expected = _sha256_bytes(canonical)
                    if recorded != expected:
                        return False, count, "adulteracao de hash detectada no passo %s (linha %d)" % (obj.get("step_id", "?"), idx)
                    prev = recorded
                    count += 1
        return True, count, "cadeia integra (%d passo(s))" % count

    def diff_step(self, step_ref: str, config=None, max_lines: int = 120) -> str:
        """Gera unified diff real entre o snapshot pre-acao e o estado atual no disco."""
        step = self.get_step(step_ref)
        if step is None:
            raise KeyError("passo nao encontrado na timeline: %s" % step_ref)
        snaps = step.get("pre_snapshots") or []
        if not snaps:
            return "[INFO] Passo '%s' (%s.%s) nao possui snapshot de arquivo para diff." % (
                step["step_id"], step["agent"], step["verb"]
            )
        out_lines = [
            "=== Time-Travel Diff (%s | %s.%s) ===" % (step["step_id"], step["agent"], step["verb"])
        ]
        for snap in snaps:
            target = snap["path"]
            jerr = check_file_jail(config, target)
            if jerr:
                raise PermissionError(jerr)
            if snap.get("existed") and snap.get("blob"):
                before_txt = self._read_blob(snap["blob"]).decode("utf-8", errors="replace").splitlines()
            else:
                before_txt = []
            if os.path.isfile(target):
                with open(target, "rb") as fh:
                    after_txt = fh.read(MAX_BLOB_BYTES).decode("utf-8", errors="replace").splitlines()
            else:
                after_txt = []
            diff_iter = list(
                difflib.unified_diff(
                    before_txt,
                    after_txt,
                    fromfile="pre:%s" % os.path.basename(target),
                    tofile="atual:%s" % os.path.basename(target),
                    lineterm="",
                )
            )
            if not diff_iter:
                out_lines.append("  [IGUAL] %s (sem diferencas em relacao ao estado pre-acao)" % os.path.basename(target))
            else:
                out_lines.extend(diff_iter[:max_lines])
                if len(diff_iter) > max_lines:
                    out_lines.append("  ... (%d linha(s) adicionais omitidas)" % (len(diff_iter) - max_lines))
        return "\n".join(out_lines)

    def format_timeline(self, limit: int = 12) -> str:
        rows = self.list_steps(limit=limit)
        chain_ok, total_steps, chain_msg = self.verify_chain()
        lines = [
            "=== Onix Time-Travel Engine v5.1 (Checkpoint / Diff / Rollback / Replay) ===",
            "  Integridade SHA-256 : %s (%s | total=%d)" % ("OK" if chain_ok else "ALERTA", chain_msg, total_steps),
            "  %-10s %-10s %-22s %-8s %-6s %-8s %s" % ("STEP", "DOM/ROLE", "AGENT.VERB", "STATUS", "UNDO", "MS", "HASH"),
            "  " + "-" * 78,
        ]
        if not rows:
            lines.append("  [INFO] Nenhum passo registrado na timeline desta sessao ainda.")
            return "\n".join(lines)
        for r in rows:
            lines.append(
                "  %-10s %-10s %-22s %-8s %-6s %6.1fms %s"
                % (
                    r["step_id"],
                    ("%s/%s" % (r["domain"][:4], r["role"][:4])),
                    ("%s.%s" % (r["agent"], r["verb"]))[:22],
                    r["status"],
                    "SIM" if r.get("undo_ready") else "-",
                    float(r.get("elapsed_ms", 0.0)),
                    str(r.get("hash", ""))[:12],
                )
            )
        lines.append("  Dica: use 'diff step-0001', 'proof step-0001', 'rollback step-0001' (s/N) ou 'replay step-0001 [dom]'.")
        return "\n".join(lines)
