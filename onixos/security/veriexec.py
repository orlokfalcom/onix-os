"""Motor Veriexec Criptografico (inspirado em NetBSD/src Veriexec e Darwin SSV).

Mantem uma tabela de fingerprints SHA-256 de modulos e scripts executaveis do SO,
verificando integridade antes da execucao sob 3 niveis de strictness:
  1 = IDS_ONLY (detecta e alerta)
  2 = IPS      (bloqueia arquivos adulterados)
  3 = LOCKDOWN (bloqueia adulterados E arquivos nao registrados)
"""

import hashlib
import os
import time

VERIEXEC_LEVELS = {
    1: "IDS_ONLY",
    2: "IPS",
    3: "LOCKDOWN",
}

SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules", "dist", "target", "bin", "obj"}
TRACKED_EXTS = (".py", ".c", ".h", ".rs", ".sh", ".mjs", ".js")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


class VeriexecEngine:
    """Registro e verificacao criptografica de executaveis/modulos (NetBSD Veriexec)."""

    def __init__(self, strict_level: int = 2):
        self.strict_level = int(strict_level) if int(strict_level) in VERIEXEC_LEVELS else 2
        self.fingerprints = {}
        self.enrolled_utc = ""
        self.root_dir = ""

    def enroll_directory(self, root_dir: str, max_files: int = 400) -> int:
        base = os.path.abspath(root_dir)
        self.root_dir = base
        self.fingerprints.clear()
        for cur, dirs, files in os.walk(base):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for fn in sorted(files):
                if not fn.endswith(TRACKED_EXTS):
                    continue
                full = os.path.join(cur, fn)
                try:
                    digest = sha256_file(full)
                except OSError:
                    continue
                self.fingerprints[os.path.realpath(full)] = {
                    "rel": os.path.relpath(full, base).replace("\\", "/"),
                    "sha256": digest,
                    "size": os.path.getsize(full),
                }
                if len(self.fingerprints) >= max_files:
                    break
            if len(self.fingerprints) >= max_files:
                break
        self.enrolled_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        return len(self.fingerprints)

    def verify_file(self, path: str) -> tuple:
        """Verifica um unico arquivo contra o banco Veriexec."""
        real_p = os.path.realpath(path)
        if not os.path.isfile(real_p):
            return False, "MISSING", "arquivo ausente: %s" % path
        rec = self.fingerprints.get(real_p)
        if rec is None:
            if self.strict_level >= 3:
                return False, "UNREGISTERED", "[BLOQUEADO-LOCKDOWN] arquivo nao registrado no Veriexec: %s" % path
            return True, "UNREGISTERED_WARN", "arquivo nao registrado (nivel %s)" % VERIEXEC_LEVELS[self.strict_level]
        cur_hash = sha256_file(real_p)
        if cur_hash != rec["sha256"]:
            if self.strict_level >= 2:
                return False, "MODIFIED", "[BLOQUEADO-VERIEXEC] hash SHA-256 adulterado em %s" % rec["rel"]
            return True, "MODIFIED_ALERT", "[ALERTA-IDS] hash divergente em %s" % rec["rel"]
        return True, "VERIFIED", "SHA-256 verificado (%s)" % cur_hash[:16]

    def audit_all(self) -> dict:
        verified, modified, missing = 0, [], []
        for real_p, rec in self.fingerprints.items():
            if not os.path.isfile(real_p):
                missing.append(rec["rel"])
                continue
            try:
                cur_hash = sha256_file(real_p)
            except OSError:
                missing.append(rec["rel"])
                continue
            if cur_hash == rec["sha256"]:
                verified += 1
            else:
                modified.append(rec["rel"])
        return {
            "strict_level": self.strict_level,
            "strict_name": VERIEXEC_LEVELS[self.strict_level],
            "total": len(self.fingerprints),
            "verified": verified,
            "modified": modified,
            "missing": missing,
            "ok": (len(modified) == 0 and len(missing) == 0),
        }

    def format_report(self) -> str:
        res = self.audit_all()
        status = "INTEGRO (SSV/Veriexec OK)" if res["ok"] else "ALERTA DE ADULTERACAO"
        lines = [
            "=== NetBSD Veriexec / Darwin SSV (Integridade de Execucao) ===",
            "  Nivel Strictness : %d (%s)" % (res["strict_level"], res["strict_name"]),
            "  Estado Global    : %s" % status,
            "  Arquivos Selados : %d | Verificados: %d | Adulterados: %d | Ausentes: %d"
            % (res["total"], res["verified"], len(res["modified"]), len(res["missing"])),
        ]
        if res["modified"]:
            lines.append("  Adulterados      : %s" % ", ".join(res["modified"][:10]))
        if res["missing"]:
            lines.append("  Ausentes         : %s" % ", ".join(res["missing"][:10]))
        return "\n".join(lines)
