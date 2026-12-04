"""DefenseAgent - ferramentas nativas defensivas e de auditoria local.

Verbos fechados:
    fim_baseline    cria snapshot SHA-256 de integridade de arquivos (FIM)
    fim_verify      compara pasta atual contra o baseline FIM
    secret_scan     detecta credenciais/chaves expostas em codigo/texto local
    entropy_scan    calcula entropia de Shannon para sinalizar anomalias
    audit_verify    verifica integridade da cadeia SHA-256 do log de auditoria
    audit_tail      exibe os ultimos eventos da trilha de auditoria
    hardening_check avalia postura defensiva local do Onix OS
    policy_sim      simula decisao da PermissionPolicy sem executar nada
"""

import hashlib
import json
import math
import os
import re
import struct
import sys
import time
import urllib.parse

from onixos.agents.base_agent import BaseAgent
from onixos.core.intent import Action
from onixos.security.permissions import PermissionPolicy

SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules"}

SECRET_PATTERNS = [
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    (
        "generic_secret",
        re.compile(
            r"(?i)\b(api[_-]?key|secret[_-]?key|access[_-]?token|password|passwd|private[_-]?token)\b"
            r"\s*[:=]\s*['\"]([^'\"\s]{8,})['\"]"
        ),
    ),
]


def _resolve(path) -> str:
    return os.path.abspath(os.path.expanduser(str(path or ".")))


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    length = len(data)
    entropy = 0.0
    for c in counts:
        if c:
            p = c / length
            entropy -= p * math.log2(p)
    return entropy


def _redact(text: str) -> str:
    if len(text) <= 8:
        return "***"
    return text[:4] + "..." + text[-2:]


class DefenseAgent(BaseAgent):
    name = "defense"
    description = "defesa local, integridade (FIM), auditoria e hardening"
    capabilities = {
        "fim_baseline",
        "fim_verify",
        "secret_scan",
        "entropy_scan",
        "audit_verify",
        "audit_tail",
        "hardening_check",
        "policy_sim",
        "password_audit",
        "hexdump",
        "bin_header",
    }

    def __init__(self, config=None, audit_log=None, agents_ref=None, policy=None):
        super().__init__(config)
        self.audit_log = audit_log
        self.agents_ref = agents_ref
        self.policy = policy or PermissionPolicy()

    def _baseline_path(self, baseline=None) -> str:
        if baseline:
            return _resolve(baseline)
        default_name = getattr(self.config, "fim_baseline_path", ".onix_fim_baseline.json")
        return _resolve(default_name)

    def _limits(self):
        max_files = getattr(self.config, "max_scan_files", 500) if self.config else 500
        max_bytes = getattr(self.config, "max_scan_bytes", 1048576) if self.config else 1048576
        return int(max_files), int(max_bytes)

    def _walk_files(self, root: str, exclude_paths=None):
        max_files, _ = self._limits()
        excluded = {os.path.abspath(p) for p in (exclude_paths or []) if p}
        found = []
        truncated = False
        for cur, dirs, files in os.walk(root):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for fname in sorted(files):
                full = os.path.abspath(os.path.join(cur, fname))
                if full in excluded:
                    continue
                found.append(full)
                if len(found) >= max_files:
                    truncated = True
                    return found, truncated
        return found, truncated

    def do_fim_baseline(self, path=".", baseline=None) -> str:
        target = _resolve(path)
        if not os.path.isdir(target):
            return "[ERRO] pasta nao encontrada: %s" % target
        bpath = self._baseline_path(baseline)
        audit_path = self.audit_log.path if self.audit_log else None
        files, truncated = self._walk_files(target, exclude_paths=[bpath, audit_path])

        entries = {}
        for full in files:
            rel = os.path.relpath(full, target).replace("\\", "/")
            try:
                st = os.stat(full)
                entries[rel] = {
                    "sha256": _sha256_file(full),
                    "size": st.st_size,
                    "mtime": int(st.st_mtime),
                }
            except OSError:
                continue

        snapshot = {
            "root": target,
            "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "file_count": len(entries),
            "files": entries,
        }
        with open(bpath, "w", encoding="utf-8") as fh:
            json.dump(snapshot, fh, indent=2, sort_keys=True)

        msg = "FIM baseline criado: %s (%d arquivo(s) em %s)" % (bpath, len(entries), target)
        if truncated:
            msg += " [aviso: limite de arquivos atingido]"
        return msg

    def do_fim_verify(self, path=None, baseline=None) -> str:
        bpath = self._baseline_path(baseline)
        if not os.path.isfile(bpath):
            return "[ERRO] baseline FIM nao encontrado: %s (crie com 'fim baseline')" % bpath
        with open(bpath, "r", encoding="utf-8") as fh:
            snapshot = json.load(fh)

        target = _resolve(path) if path else snapshot.get("root", _resolve("."))
        if not os.path.isdir(target):
            return "[ERRO] pasta nao encontrada: %s" % target

        old_files = snapshot.get("files", {})
        audit_path = self.audit_log.path if self.audit_log else None
        cur_list, _ = self._walk_files(target, exclude_paths=[bpath, audit_path])
        cur_map = {os.path.relpath(p, target).replace("\\", "/"): p for p in cur_list}

        added = sorted(set(cur_map) - set(old_files))
        removed = sorted(set(old_files) - set(cur_map))
        modified = []
        for rel in sorted(set(cur_map) & set(old_files)):
            try:
                digest = _sha256_file(cur_map[rel])
            except OSError:
                modified.append((rel, "erro de leitura"))
                continue
            if digest != old_files[rel].get("sha256"):
                modified.append((rel, "%s -> %s" % (old_files[rel].get("sha256", "?")[:12], digest[:12])))

        if not added and not removed and not modified:
            return "[OK] FIM integro: %d arquivo(s) verificados em %s (0 alteracoes)" % (
                len(old_files),
                target,
            )

        lines = [
            "[ALERTA] FIM detectou alteracoes em %s:" % target,
            "  modificados: %d | adicionados: %d | removidos: %d"
            % (len(modified), len(added), len(removed)),
        ]
        for rel, diff in modified[:20]:
            lines.append("  [MOD] %s (%s)" % (rel, diff))
        for rel in added[:20]:
            lines.append("  [ADD] %s" % rel)
        for rel in removed[:20]:
            lines.append("  [DEL] %s" % rel)
        return "\n".join(lines)

    def do_secret_scan(self, path=".") -> str:
        target = _resolve(path)
        if not os.path.isdir(target):
            return "[ERRO] pasta nao encontrada: %s" % target
        _, max_bytes = self._limits()
        bpath = self._baseline_path()
        audit_path = self.audit_log.path if self.audit_log else None
        files, truncated = self._walk_files(target, exclude_paths=[bpath, audit_path])

        findings = []
        scanned = 0
        for full in files:
            try:
                if os.path.getsize(full) > max_bytes:
                    continue
                with open(full, "rb") as fh:
                    raw = fh.read(max_bytes)
                if b"\x00" in raw:
                    continue
                text = raw.decode("utf-8", errors="replace")
            except OSError:
                continue
            scanned += 1
            rel = os.path.relpath(full, target).replace("\\", "/")
            for lineno, line in enumerate(text.splitlines(), 1):
                for kind, regex in SECRET_PATTERNS:
                    m = regex.search(line)
                    if m:
                        sample = _redact(m.group(0))
                        findings.append((rel, lineno, kind, sample))
                        break

        if not findings:
            note = " [limite atingido]" if truncated else ""
            return "[OK] Nenhum segredo exposto encontrado (%d arquivo(s) analisados em %s)%s" % (
                scanned,
                target,
                note,
            )

        lines = [
            "[ALERTA] %d possivel(is) segredo(s) em %d arquivo(s) analisados:"
            % (len(findings), scanned)
        ]
        for rel, lineno, kind, sample in findings[:30]:
            lines.append("  %s:%d [%s] %s" % (rel, lineno, kind, sample))
        if len(findings) > 30:
            lines.append("  ... (+%d ocorrencias)" % (len(findings) - 30))
        return "\n".join(lines)

    def do_entropy_scan(self, path=".", threshold=7.2) -> str:
        target = _resolve(path)
        if not os.path.isdir(target):
            return "[ERRO] pasta nao encontrada: %s" % target
        limit_ent = float(threshold)
        _, max_bytes = self._limits()
        bpath = self._baseline_path()
        audit_path = self.audit_log.path if self.audit_log else None
        files, truncated = self._walk_files(target, exclude_paths=[bpath, audit_path])

        flagged = []
        scanned = 0
        for full in files:
            try:
                size = os.path.getsize(full)
                if size < 64:
                    continue
                with open(full, "rb") as fh:
                    data = fh.read(min(size, max_bytes))
            except OSError:
                continue
            scanned += 1
            ent = _shannon_entropy(data)
            if ent >= limit_ent:
                rel = os.path.relpath(full, target).replace("\\", "/")
                flagged.append((ent, size, rel))

        flagged.sort(reverse=True)
        if not flagged:
            note = " [limite atingido]" if truncated else ""
            return "[OK] Nenhum arquivo com entropia >= %.2f (%d arquivo(s) analisados)%s" % (
                limit_ent,
                scanned,
                note,
            )

        lines = [
            "[AVISO] %d arquivo(s) com entropia >= %.2f (de %d analisados):"
            % (len(flagged), limit_ent, scanned)
        ]
        for ent, size, rel in flagged[:25]:
            lines.append("  %.2f bits/byte  %10d B  %s" % (ent, size, rel))
        return "\n".join(lines)

    def do_audit_verify(self) -> str:
        if self.audit_log is None:
            return "[AVISO] trilha de auditoria nao configurada"
        ok, total, msg = self.audit_log.verify_chain()
        prefix = "[OK]" if ok else "[ALERTA]"
        return "%s Auditoria (%s): %s" % (prefix, self.audit_log.path, msg)

    def do_audit_tail(self, limit=10) -> str:
        if self.audit_log is None:
            return "[AVISO] trilha de auditoria nao configurada"
        entries = self.audit_log.tail(int(limit))
        if not entries:
            return "Nenhum evento registrado na auditoria."
        lines = ["Ultimos %d evento(s) de auditoria:" % len(entries)]
        for e in entries:
            lines.append(
                "  #%s %s [%-7s] %s.%s %s"
                % (e.get("seq"), e.get("ts"), e.get("status"), e.get("agent"), e.get("verb"), e.get("detail", ""))
            )
        return "\n".join(lines)

    def do_hardening_check(self) -> str:
        checks = []

        # 1. Versao do Python >= 3.10
        py_ok = sys.version_info >= (3, 10)
        checks.append((py_ok, "Python >= 3.10 (%d.%d)" % sys.version_info[:2], "atualize o Python"))

        # 2. Verbos destrutivos na lista negra
        critical = {"delete", "shutdown", "reboot", "format", "kill"}
        missing_denied = critical - self.policy.denied_verbs
        checks.append((
            not missing_denied,
            "Lista negra de verbos destrutivos ativa",
            "restaure verbos proibidos: %s" % ", ".join(sorted(missing_denied)),
        ))

        # 3. Verbos de escrita exigem confirmacao humana
        write_ok = {"write", "mkdir"}.issubset(self.policy.confirm_verbs)
        checks.append((
            write_ok,
            "Confirmacao humana ativa para write/mkdir",
            "adicione write e mkdir em confirm_verbs",
        ))

        # 4. Lista fechada de apps limitada
        known = getattr(self.config, "known_apps", {}) if self.config else {}
        apps_ok = 0 < len(known) <= 15
        checks.append((
            apps_ok,
            "Lista fechada known_apps controlada (%d apps)" % len(known),
            "revise config.known_apps para manter lista minima",
        ))

        # 5. Endpoint Onix restrito a loopback ou HTTPS
        api_url = getattr(self.config, "onix_api_url", "") if self.config else ""
        parsed = urllib.parse.urlparse(api_url)
        host = (parsed.hostname or "").lower()
        url_ok = host in ("127.0.0.1", "localhost", "::1") or parsed.scheme == "https"
        checks.append((
            url_ok,
            "Endpoint Onix seguro (%s)" % (api_url or "nao definido"),
            "use localhost ou HTTPS em onix_api_url",
        ))

        # 6. Cadeia de auditoria integra
        if self.audit_log is not None:
            audit_ok, _, audit_msg = self.audit_log.verify_chain()
        else:
            audit_ok, audit_msg = False, "auditoria desativada"
        checks.append((
            audit_ok,
            "Trilha de auditoria integra (%s)" % audit_msg,
            "investigue adulteracao ou ative AuditLog",
        ))

        passed = sum(1 for ok, _, _ in checks if ok)
        score = int((passed / len(checks)) * 100)
        lines = ["Postura defensiva local: %d/%d (%d%%)" % (passed, len(checks), score)]
        for ok, label, advice in checks:
            if ok:
                lines.append("  [OK]     %s" % label)
            else:
                lines.append("  [RISCO]  %s -> %s" % (label, advice))
        return "\n".join(lines)

    def do_policy_sim(self, agent, verb) -> str:
        agent_name = str(agent or "").strip().lower()
        verb_name = str(verb or "").strip().lower()
        registry = self.agents_ref or {}
        target_agent = registry.get(agent_name)
        if target_agent is None:
            return "[SIMULACAO] agente desconhecido: '%s'" % agent_name
        probe = Action(agent_name, verb_name, {})
        allowed, reason = self.policy.check(target_agent, probe)
        if not allowed:
            return "[SIMULACAO] NEGADO (%s.%s) - %s" % (agent_name, verb_name, reason)
        if probe.requires_confirm:
            return "[SIMULACAO] CONFIRMACAO EXIGIDA (%s.%s) - %s" % (agent_name, verb_name, reason)
        return "[SIMULACAO] PERMITIDO (%s.%s) - %s" % (agent_name, verb_name, reason)

    def do_password_audit(self, password="") -> str:
        """Avaliador defensivo de forca/entropia de senha (nunca exibe a senha)."""
        pw = str(password or "")
        if not pw:
            return "[ERRO] informe uma senha para avaliar (ex.: senha MinhaSenha!2026)"

        length = len(pw)
        has_lower = any("a" <= c <= "z" for c in pw)
        has_upper = any("A" <= c <= "Z" for c in pw)
        has_digit = any("0" <= c <= "9" for c in pw)
        has_symbol = any(not c.isalnum() for c in pw)

        pool = (
            (26 if has_lower else 0)
            + (26 if has_upper else 0)
            + (10 if has_digit else 0)
            + (32 if has_symbol else 0)
        )
        entropy_bits = length * math.log2(pool) if pool > 0 else 0.0

        weak_words = ("123456", "password", "senha", "admin", "qwerty", "onix", "root", "letmein")
        lower_pw = pw.lower()
        has_weak = any(w in lower_pw for w in weak_words)

        score = 0
        if length >= 12:
            score += 2
        elif length >= 8:
            score += 1
        classes = sum((has_lower, has_upper, has_digit, has_symbol))
        if classes >= 3:
            score += 2
        elif classes == 2:
            score += 1
        if entropy_bits >= 60:
            score += 1
        if has_weak:
            score = max(0, score - 2)

        if score >= 5:
            rating = "MUITO FORTE"
        elif score >= 4:
            rating = "FORTE"
        elif score >= 2:
            rating = "MEDIA"
        else:
            rating = "FRACA"

        advice = []
        if length < 12:
            advice.append("use pelo menos 12 caracteres")
        if classes < 3:
            advice.append("combine maiusculas, minusculas, numeros e simbolos")
        if has_weak:
            advice.append("evite palavras comuns ou sequencias previsiveis")

        lines = [
            "Auditoria defensiva de senha: %s (%.1f bits estimados)" % (rating, entropy_bits),
            "  Comprimento : %d | Classes: %d/4 (a-z:%s A-Z:%s 0-9:%s simb:%s)"
            % (
                length,
                classes,
                "sim" if has_lower else "nao",
                "sim" if has_upper else "nao",
                "sim" if has_digit else "nao",
                "sim" if has_symbol else "nao",
            ),
        ]
        if advice:
            lines.append("  Recomendacoes: %s" % "; ".join(advice))
        else:
            lines.append("  [OK] Atende boas praticas de complexidade e entropia.")
        return "\n".join(lines)

    def do_hexdump(self, path, offset=0, length=256) -> str:
        """Visualizador hexadecimal somente leitura (limitado a 1024 bytes)."""
        target = _resolve(path)
        if not os.path.isfile(target):
            return "[ERRO] arquivo nao encontrado: %s" % target
        off = max(0, int(offset))
        nbytes = min(max(16, int(length)), 1024)
        with open(target, "rb") as fh:
            fh.seek(off)
            data = fh.read(nbytes)
        if not data:
            return "[INFO] nenhum byte lido em %s (offset=%d)" % (target, off)

        lines = ["Hexdump de %s (offset=%d, %d bytes):" % (target, off, len(data))]
        for i in range(0, len(data), 16):
            chunk = data[i:i + 16]
            hex_part = " ".join("%02x" % b for b in chunk)
            ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
            lines.append("  %08x  %-47s  |%s|" % (off + i, hex_part, ascii_part))
        return "\n".join(lines)

    def do_bin_header(self, path) -> str:
        """Inspecao forense somente leitura de cabecalho/magic bytes (ELF, PE, etc.)."""
        target = _resolve(path)
        if not os.path.isfile(target):
            return "[ERRO] arquivo nao encontrado: %s" % target
        size = os.path.getsize(target)
        digest = _sha256_file(target)
        with open(target, "rb") as fh:
            head = fh.read(512)

        fmt = "Desconhecido / binario generico"
        details = []

        if head.startswith(b"\x7fELF") and len(head) >= 20:
            ei_class = {1: "ELF32", 2: "ELF64"}.get(head[4], "ELF?")
            ei_data = {1: "little-endian", 2: "big-endian"}.get(head[5], "?")
            fmt = "%s (%s)" % (ei_class, ei_data)
            endian = "<" if head[5] == 1 else ">"
            e_type, e_machine = struct.unpack(endian + "HH", head[16:20])
            machines = {3: "x86", 62: "x86_64", 40: "ARM", 183: "AArch64", 243: "RISC-V"}
            types = {1: "Relocatable", 2: "Executable", 3: "Shared/PIE", 4: "Core"}
            details.append("Tipo ELF   : %s | Arquit.: %s" % (types.get(e_type, str(e_type)), machines.get(e_machine, str(e_machine))))
        elif head.startswith(b"MZ") and len(head) >= 64:
            fmt = "Windows PE/MZ"
            pe_off = struct.unpack("<I", head[60:64])[0]
            if pe_off + 24 <= len(head) and head[pe_off:pe_off + 4] == b"PE\x00\x00":
                machine, sections = struct.unpack("<HH", head[pe_off + 4:pe_off + 8])
                m_map = {0x014C: "x86 (i386)", 0x8664: "x86_64 (AMD64)", 0xAA64: "ARM64"}
                details.append("Arquit. PE : %s | Secoes: %d" % (m_map.get(machine, hex(machine)), sections))
        elif head.startswith(b"PK\x03\x04"):
            fmt = "Arquivo ZIP / PYZ / JAR"
        elif head.startswith(b"%PDF-"):
            fmt = "Documento PDF"
        elif head.startswith(b"\x89PNG\r\n\x1a\n"):
            fmt = "Imagem PNG"
        elif head.startswith(b"\x1f\x8b"):
            fmt = "Arquivo GZIP"
        elif head.startswith(b"SQLite format 3\x00"):
            fmt = "Banco SQLite 3"
        elif b"\x00" not in head:
            fmt = "Texto / Script (sem bytes nulos no cabecalho)"

        lines = [
            "Inspecao forense de cabecalho: %s" % target,
            "  Formato    : %s" % fmt,
            "  Tamanho    : %d bytes" % size,
            "  SHA-256    : %s" % digest,
            "  Magic hex  : %s" % " ".join("%02x" % b for b in head[:16]),
        ]
        for d in details:
            lines.append("  %s" % d)
        return "\n".join(lines)
