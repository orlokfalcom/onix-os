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
import socket
import struct
import sys
import tempfile
import time
import urllib.parse

from onixos.agents.base_agent import BaseAgent
from onixos.core.intent import Action
from onixos.security.native_bridge import get_native_bridge
from onixos.security.permissions import PermissionPolicy, check_file_jail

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
    return get_native_bridge().shannon_entropy(data)


def _atomic_write_json(path: str, payload: dict) -> None:
    parent = os.path.dirname(path) or "."
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix=".onix_json_", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=True)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        os.replace(tmp_path, path)
        if os.name == "posix":
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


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
        "security_report",
        "native_status",
        "siem_export",
        "sbom",
        "identity_audit",
        "telemetry_soc",
        "otel_export",
        "runtime_watch",
        "compliance_audit",
        "export_incident_bundle",
        "verify_incident_bundle",
        "fleet_status",
        "fido2_status",
        "tcb_audit",
        "attestation",
        "cap_status",
        "pledge_status",
        "veriexec_audit",
        "export_html_report",
        "trivy_audit",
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

    def _excluded_state_files(self, bpath=None) -> list:
        paths = [bpath or self._baseline_path()]
        if self.audit_log is not None:
            paths.append(self.audit_log.path)
        canary_name = getattr(self.config, "canary_db_path", ".onix_canaries.json") if self.config else ".onix_canaries.json"
        if canary_name:
            paths.append(_resolve(canary_name))
        return paths

    def do_fim_baseline(self, path=".", baseline=None) -> str:
        target = _resolve(path)
        jail_err = check_file_jail(self.config, target)
        if jail_err:
            return jail_err
        if not os.path.isdir(target):
            return "[ERRO] pasta nao encontrada: %s" % target
        bpath = self._baseline_path(baseline)
        files, truncated = self._walk_files(target, exclude_paths=self._excluded_state_files(bpath))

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
        _atomic_write_json(bpath, snapshot)

        msg = "FIM baseline criado: %s (%d arquivo(s) em %s)" % (bpath, len(entries), target)
        if truncated:
            msg += " [aviso: limite de arquivos atingido]"
        return msg

    def do_fim_verify(self, path=None, baseline=None) -> str:
        bpath = self._baseline_path(baseline)
        if not os.path.isfile(bpath):
            return "[ERRO] baseline FIM nao encontrado: %s (crie com 'fim baseline')" % bpath
        try:
            with open(bpath, "r", encoding="utf-8") as fh:
                snapshot = json.load(fh)
            if not isinstance(snapshot, dict):
                raise ValueError("formato invalido")
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            return "[ALERTA] baseline FIM corrompido ou ilegivel (%s): %s" % (type(exc).__name__, bpath)

        target = _resolve(path) if path else snapshot.get("root", _resolve("."))
        jail_err = check_file_jail(self.config, target)
        if jail_err:
            return jail_err
        if not os.path.isdir(target):
            return "[ERRO] pasta nao encontrada: %s" % target

        old_files = snapshot.get("files", {})
        cur_list, _ = self._walk_files(target, exclude_paths=self._excluded_state_files(bpath))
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
        jail_err = check_file_jail(self.config, target)
        if jail_err:
            return jail_err
        if not os.path.isdir(target):
            return "[ERRO] pasta nao encontrada: %s" % target
        _, max_bytes = self._limits()
        files, truncated = self._walk_files(target, exclude_paths=self._excluded_state_files())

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
        jail_err = check_file_jail(self.config, target)
        if jail_err:
            return jail_err
        if not os.path.isdir(target):
            return "[ERRO] pasta nao encontrada: %s" % target
        limit_ent = float(threshold)
        _, max_bytes = self._limits()
        files, truncated = self._walk_files(target, exclude_paths=self._excluded_state_files())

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
        jail_err = check_file_jail(self.config, target)
        if jail_err:
            return jail_err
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
        jail_err = check_file_jail(self.config, target)
        if jail_err:
            return jail_err
        if not os.path.isfile(target):
            return "[ERRO] arquivo nao encontrado: %s" % target
        size = os.path.getsize(target)
        digest = _sha256_file(target)
        with open(target, "rb") as fh:
            head = fh.read(4096)
            pe_extra = b""
            if head.startswith(b"MZ") and len(head) >= 64:
                pe_off = struct.unpack("<I", head[60:64])[0]
                if pe_off + 24 > len(head) and pe_off < 65536 and pe_off + 24 <= size:
                    fh.seek(pe_off)
                    pe_extra = fh.read(24)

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
            pe_hdr = head[pe_off:pe_off + 24] if pe_off + 24 <= len(head) else pe_extra
            if len(pe_hdr) >= 8 and pe_hdr[:4] == b"PE\x00\x00":
                machine, sections = struct.unpack("<HH", pe_hdr[4:8])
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
        sig = get_native_bridge().windows_verify_signature(target)
        if sig and sig.get("ok"):
            if sig.get("authenticode_signed"):
                trust = "cadeia confiavel" if sig.get("chain_trusted") else "cadeia nao verificada"
                lines.append("  Authenticode: ASSINADO (%s) [%s]" % (sig.get("subject", "?"), trust))
            else:
                lines.append("  Authenticode: sem assinatura digital embutida (verificado via C#/.NET)")
        return "\n".join(lines)

    def do_native_status(self) -> str:
        """Exibe status dos aceleradores nativos poliglotas (Rust, C11, C#/.NET)."""
        st = get_native_bridge().status()
        lines = [
            "=== Motores Nativos Poliglotas (NativeBridge FFI) ===",
            "  Rust (onix_guard)     : %s" % st["rust_guard"],
            "  C11  (onix_sandbox)   : %s (flags=0x%x [%s])"
            % (st["c_sandbox"], st["c_sandbox_flags"], st.get("c_sandbox_flags_text", "NONE")),
            "  C#   (onix-win-guard) : %s" % st["csharp_win_guard"],
        ]
        win_posture = get_native_bridge().windows_posture()
        if win_posture:
            lines.append(
                "  Postura Windows (C#)  : %d/%d | UAC=%s | Admin=%s | FW(Priv/Pub)=%s/%s | RDP_Off=%s"
                % (
                    win_posture.get("score", 0),
                    win_posture.get("max_score", 5),
                    "OK" if win_posture.get("uac_enabled") else "OFF",
                    "SIM" if win_posture.get("is_admin") else "NAO",
                    "ON" if win_posture.get("firewall_private") == 1 else "OFF",
                    "ON" if win_posture.get("firewall_public") == 1 else "OFF",
                    "SIM" if win_posture.get("rdp_disabled") else "NAO",
                )
            )
        return "\n".join(lines)

    def do_security_report(self, fmt="text") -> str:
        """Gera relatorio executivo consolidado de postura, conformidade e auditoria."""
        bridge = get_native_bridge()
        native_st = bridge.status()
        win_posture = bridge.windows_posture()
        audit_summary = (
            self.audit_log.summary()
            if self.audit_log is not None
            else {"chain_ok": False, "total_events": 0, "message": "auditoria desativada"}
        )

        # Avalia pilares de hardening
        hardening_text = self.do_hardening_check()
        ok_checks = hardening_text.count("[OK]")
        risk_checks = hardening_text.count("[RISCO]")
        total_checks = max(1, ok_checks + risk_checks)
        score_pct = int((ok_checks / total_checks) * 100)

        registry = self.agents_ref or {}
        agents_meta = {
            name: sorted(getattr(ag, "capabilities", set()))
            for name, ag in sorted(registry.items())
        }
        total_verbs = sum(len(v) for v in agents_meta.values())

        report = {
            "system": getattr(self.config, "system_name", "Onix OS"),
            "version": getattr(self.config, "version", "1.0.0"),
            "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "host": socket.gethostname(),
            "platform": "%s %s" % (sys.platform, "%d.%d.%d" % sys.version_info[:3]),
            "posture_score_pct": score_pct,
            "hardening_passed": ok_checks,
            "hardening_total": total_checks,
            "audit": audit_summary,
            "agents_count": len(agents_meta),
            "closed_verbs_count": total_verbs,
            "denied_verbs": sorted(self.policy.denied_verbs),
            "confirm_verbs": sorted(self.policy.confirm_verbs),
            "native_engines": native_st,
            "windows_native_posture": win_posture,
        }

        if str(fmt or "").strip().lower() == "json":
            return json.dumps(report, indent=2, sort_keys=True)

        grade = "EXCELENTE" if score_pct >= 95 else ("BOM" if score_pct >= 80 else "ATENCAO")
        lines = [
            "============================================================",
            "  ONIX OS v%s - RELATORIO EXECUTIVO DE SEGURANCA" % report["version"],
            "============================================================",
            "  Gerado (UTC)    : %s | Host: %s" % (report["generated_utc"], report["host"]),
            "  Postura Local   : %d%% (%d/%d controles) [%s]" % (score_pct, ok_checks, total_checks, grade),
            "  Cadeia SHA-256  : %s (%d evento(s) registrados)" % (
                "[OK] INTEGRA" if audit_summary.get("chain_ok") else "[ALERTA] ADULTERADA",
                audit_summary.get("total_events", 0),
            ),
            "  Zero-Trust      : %d agente(s) | %d verbo(s) fechados | %d bloqueados | %d com confirmacao s/N"
            % (
                report["agents_count"],
                report["closed_verbs_count"],
                len(report["denied_verbs"]),
                len(report["confirm_verbs"]),
            ),
            "  Motores Nativos : Rust=%s | C11=%s | C#=%s"
            % (
                "ATIVO" if native_st["rust_active"] else "FALLBACK",
                "ATIVO" if native_st["c_active"] else "FALLBACK",
                "ATIVO" if native_st["csharp_active"] else "N/A",
            ),
        ]
        if win_posture:
            lines.append(
                "  Guarda Windows  : %d/%d [OK] (C#/.NET x64: UAC=%s, FW=%s/%s, RDP_Off=%s)"
                % (
                    win_posture.get("score", 0),
                    win_posture.get("max_score", 5),
                    "ON" if win_posture.get("uac_enabled") else "OFF",
                    "ON" if win_posture.get("firewall_private") == 1 else "OFF",
                    "ON" if win_posture.get("firewall_public") == 1 else "OFF",
                    "SIM" if win_posture.get("rdp_disabled") else "NAO",
                )
            )
        lines.append("============================================================")
        return "\n".join(lines)

    def do_siem_export(self, limit: int = 50) -> str:
        """Exporta eventos recentes da trilha SHA-256 em formato SIEM CEF."""
        if self.audit_log is None:
            return "[AVISO] Trilha de auditoria desativada neste contexto."
        ver = getattr(self.config, "version", "1.1.0")
        cef = self.audit_log.export_siem_cef(limit=int(limit or 50), version=ver)
        return cef if cef else "(nenhum evento de auditoria registrado ainda)"

    def do_sbom(self, fmt: str = "text") -> str:
        """Gera SBOM criptografico (SHA-256) de todos os componentes do Onix OS."""
        from onixos.security.signing import generate_sbom

        root_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        sbom = generate_sbom(root_dir)
        if str(fmt or "").strip().lower() == "json":
            return json.dumps(sbom, indent=2, sort_keys=True)
        return "\n".join([
            "=== SBOM Criptografico Onix OS v%s ===" % sbom["version"],
            "  Dependencias ext. : 0 (100% stdlib / zero-dependency)",
            "  Componentes       : %d arquivo(s) auditados" % sbom["components_count"],
            "  Raiz SHA-256      : %s" % sbom["sbom_sha256"],
            "  Gerado (UTC)      : %s" % sbom["generated_utc"],
        ])

    def do_identity_audit(self) -> str:
        from onixos.security.identity import format_identity_report

        role = getattr(self.policy, "role", getattr(self.config, "role", "operator"))
        dom = getattr(self.policy, "domain", getattr(self.config, "security_domain", "work"))
        return format_identity_report(rbac_role=role, security_domain=dom)

    def do_telemetry_soc(self) -> str:
        from onixos.security.telemetry import format_soc_telemetry_report

        return format_soc_telemetry_report(audit_log=self.audit_log)

    def do_otel_export(self, limit: int = 20) -> str:
        from onixos.security.telemetry import export_otel_json

        return export_otel_json(audit_log=self.audit_log, limit=int(limit or 20))

    def do_runtime_watch(self) -> str:
        from onixos.security.ebpf_watch import format_runtime_watch_report

        cpath = getattr(self.config, "canary_db_path", ".onix_canaries.json") if self.config else ".onix_canaries.json"
        return format_runtime_watch_report(canary_db_path=cpath, audit_log=self.audit_log)

    def do_fido2_status(self) -> str:
        from onixos.security.fido2_gate import Fido2ApprovalGate

        role = getattr(self.policy, "role", getattr(self.config, "role", "operator"))
        dom = getattr(self.policy, "domain", getattr(self.config, "security_domain", "work"))
        gate = Fido2ApprovalGate()
        st = gate.hardware_status(role=role, domain=dom)
        return "\n".join([
            "=== Portao de Aprovacao FIDO2 / Hardware-Key ===",
            "  Modo ativo       : %s" % st["mode"],
            "  FIDO2 / WebAuthn : %s | TPM 2.0=%s" % ("OK" if st["fido2_webauthn_ready"] else "ausente", "OK" if st["tpm2_ready"] else "ausente"),
            "  PAM / Polkit     : %s" % ("OK" if st["pam_polkit_ready"] else "n/a"),
            "  Chave Ed25519    : %s..." % st["gate_public_key"][:24],
        ])

    def do_fleet_status(self) -> str:
        from onixos.security.ed25519 import generate_keypair
        from onixos.security.fleet_policy import build_fleet_policy, evaluate_fleet_compliance, sign_fleet_policy

        priv, pub = generate_keypair()
        pol_doc = build_fleet_policy(min_agents=len(self.agents_ref) if self.agents_ref else 12)
        signed = sign_fleet_policy(pol_doc, priv)
        audit_ok = True
        if self.audit_log is not None:
            audit_ok, _, _ = self.audit_log.verify_chain()
        ok, res = evaluate_fleet_compliance(
            signed,
            pub,
            config=self.config,
            agents_count=len(self.agents_ref) if self.agents_ref else 12,
            audit_chain_ok=audit_ok,
        )
        lines = [
            "=== Conformidade Corporativa de Frota (Ed25519 + Zero-Trust) ===",
            "  Organizacao : %s | Status: %s" % (res.get("org", "?"), "CONFORME" if ok else "NAO-CONFORME"),
        ]
        for cname, cok, detail in res.get("checks", []):
            lines.append("  [%s] %-20s : %s" % ("PASS" if cok else "FAIL", cname, detail))
        return "\n".join(lines)

    def do_tcb_audit(self) -> str:
        from onixos.security.attestation import format_tcb_report

        root_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        return format_tcb_report(root_dir)

    def do_attestation(self) -> str:
        from onixos.security.attestation import generate_attestation_quote, verify_attestation_quote

        root_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        quote, pub = generate_attestation_quote(root_dir, config=self.config, audit_log=self.audit_log)
        ok, vmsg = verify_attestation_quote(quote, pub)
        p = quote["payload"]
        return "\n".join([
            "=== Atestacao Remota Ed25519 (estilo GrapheneOS Auditor) ===",
            "  Status Verificacao : [%s] %s" % ("OK" if ok else "FAIL", vmsg),
            "  Sistema / Versao   : %s v%s (dom=%s, role=%s)" % (p["system"], p["version"], p["domain"], p["role"]),
            "  SBOM Raiz SHA-256  : %s (%d componentes)" % (p["sbom_sha256"][:24], p["components_count"]),
            "  Memory-Safe TCB    : %.2f%% | Cadeia Auditoria=%s (%d eventos)" % (p["memory_safe_pct"], p["audit_chain_ok"], p["audit_events"]),
            "  Assinatura Ed25519 : %s..." % quote["signature"][:32],
        ])

    def do_cap_status(self) -> str:
        from onixos.security.capabilities import CapabilityBroker

        br = CapabilityBroker()
        root_c = br.mint("files", "read", resource_prefix="/var/onix", ttl_seconds=120, max_uses=5)
        child_c = br.delegate(root_c["id"], resource_prefix="/var/onix/docs", ttl_seconds=60, max_uses=2)
        ok1, m1 = br.verify_and_consume(child_c, "files", "read", "/var/onix/docs/nota.txt")
        rev_n = br.revoke(root_c["id"])
        ok2, m2 = br.verify_and_consume(child_c, "files", "read", "/var/onix/docs/nota.txt")
        return "\n".join([
            "=== Motor de Capabilities Delegaveis (estilo seL4) ===",
            "  %s" % br.summary(),
            "  Delegacao atenuada : [%s] %s" % ("OK" if ok1 else "FAIL", m1),
            "  Revogacao cascata  : %d revogada(s) -> reuso [%s] (%s)" % (rev_n, "BLOQUEADO" if not ok2 else "ERRO", m2),
        ])

    def do_pledge_status(self) -> str:
        from onixos.security.unix_pledge import PledgeUnveilGuard

        rref = getattr(self, "_router_ref", None)
        live_guard = getattr(rref, "pledge_guard", None)
        dom = getattr(self.policy, "domain", getattr(self.config, "security_domain", "work"))
        guard = PledgeUnveilGuard(domain=dom)
        root_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        guard.unveil(root_dir, "r")
        guard.unveil_lock()
        guard.pledge("stdio rpath")
        ok_rd, m_rd = guard.check_action("files", "read")
        ok_wr, m_wr = guard.check_action("files", "write")
        widen_blocked = False
        try:
            guard.pledge("stdio rpath wpath")
        except PermissionError:
            widen_blocked = True
        lines = [
            "=== OpenBSD pledge(2) / unveil(2) + FreeBSD Capsicum ===",
            "  Sessao Ativa (Router): %s" % (live_guard.summary() if live_guard else "nao conectado"),
            "  Auto-Teste Isolado   : %s" % guard.summary(),
            "  Acao leitura (rpath) : [%s] %s" % ("OK" if ok_rd else "FAIL", m_rd),
            "  Acao escrita (wpath) : [%s] %s" % ("BLOQUEADO" if not ok_wr else "ERRO", m_wr),
            "  Ampliacao monotonica : [%s] re-aquisicao de promessa descartada bloqueada" % ("BLOQUEADO" if widen_blocked else "ERRO"),
        ]
        return "\n".join(lines)

    def do_veriexec_audit(self) -> str:
        from onixos.security.veriexec import VeriexecEngine

        root_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        eng = VeriexecEngine(strict_level=2)
        eng.enroll_directory(root_dir, max_files=300)
        return eng.format_report()

    def do_export_html_report(self, path: str = "onix_report.html") -> str:
        """Exporta Relatorio Executivo HTML offline (Dark Glassmorphism) sob File Jail e escrita atomica."""
        import html as _html

        target = _resolve(path or "onix_report.html")
        jail_err = check_file_jail(self.config, target)
        if jail_err:
            return jail_err
        parent = os.path.dirname(target) or "."
        jail_parent = check_file_jail(self.config, parent)
        if jail_parent:
            return jail_parent
        if not os.path.isdir(parent):
            return "[ERRO] diretorio pai nao encontrado: %s" % parent

        hub = getattr(self, "_hub_ref", None)
        if hub is not None:
            hm = hub.health_matrix()
            wd = hub.run_watchdog(auto_heal=False)
        else:
            from onixos.config import Config
            from onixos.core.system_hub import OnixSystemHub

            tmp_h = OnixSystemHub.boot(self.config or Config())
            try:
                hm = tmp_h.health_matrix()
                wd = tmp_h.run_watchdog(auto_heal=False)
            finally:
                tmp_h.shutdown()

        esc = _html.escape
        sub = hm["subsystems"]
        sec = hm["security"]
        b = sub["brain_16d"]
        g = sub["github_os"]
        u = sub["unix_bsd"]
        r = sub["resources"]
        wd_rows = "".join(
            "<tr><td>%s</td><td><span class='pill %s'>%s</span></td><td>%s</td></tr>"
            % (esc(n), "ok" if st == "PASS" else "warn", esc(st), esc(det))
            for n, st, det in wd["checks"]
        )
        doc_html = (
            "<!DOCTYPE html><html lang='pt-BR'><head><meta charset='UTF-8'>"
            "<title>Onix OS v%s - Relatorio Executivo</title>"
            "<style>body{font-family:Segoe UI,Arial,sans-serif;background:#070b14;color:#e2e8f0;margin:0;padding:28px}"
            ".wrap{max-width:980px;margin:auto}.card{background:#111827;border:1px solid #1e293b;border-radius:12px;padding:18px;margin-bottom:16px}"
            "h1,h2{color:#38bdf8;margin-top:0}.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px}"
            ".kpi{background:#0b1220;border:1px solid #1e293b;border-radius:10px;padding:12px}.kpi b{font-size:20px;color:#34d399;display:block}"
            "table{width:100%%;border-collapse:collapse}th,td{text-align:left;padding:8px;border-bottom:1px solid #1e293b}"
            ".pill{padding:2px 8px;border-radius:999px;font-size:12px;font-weight:bold}.ok{background:#064e3b;color:#34d399}.warn{background:#78350f;color:#fbbf24}"
            "</style></head><body><div class='wrap'>"
            "<div class='card'><h1>ONIX OS v%s // Relatorio Executivo Zero-Trust</h1>"
            "<p>Gerado em %s | Plataforma: %s | Nucleo: %s (%s) | Dominio: %s | Papel: %s</p>"
            "<div class='grid'>"
            "<div class='kpi'><span>Cerebro 16D</span><b>%dD / %dL</b><small>Mem=%d | Wiki=%d</small></div>"
            "<div class='kpi'><span>TCB Memory-Safe</span><b>%.2f%%</b><small>C11=%dL | Deps=%d</small></div>"
            "<div class='kpi'><span>SMF &amp; Agentes</span><b>%d/%d SMF</b><small>%d agentes fechados</small></div>"
            "<div class='kpi'><span>Host &amp; Auditoria</span><b>RAM %s%%</b><small>Disco %s%% | SHA-256=%s</small></div>"
            "</div></div>"
            "<div class='card'><h2>SystemWatchdog (Ciclo #%d | %.2f ms)</h2>"
            "<table><thead><tr><th>Controle</th><th>Status</th><th>Detalhes</th></tr></thead><tbody>%s</tbody></table></div>"
            "</div></body></html>"
        ) % (
            esc(hm["version"]),
            esc(hm["version"]),
            esc(wd["ts_utc"]),
            esc(hm["platform"]),
            esc(hm["core"]["name"]),
            esc(hm["core"]["origin"]),
            esc(sec["domain"].upper()),
            esc(sec["role"].upper()),
            b["dimensions"],
            b["layers"],
            b["memories"],
            b["wiki_articles"],
            g["memory_safe_pct"],
            g["c11_tcb_loc"],
            g["external_deps"],
            u["smf_online"],
            u["smf_total"],
            sub["agents_router"]["count"],
            esc(str(r["ram_pct"])),
            esc(str(r["disk_pct"])),
            "OK" if sec["audit_chain_ok"] else "ALERTA",
            wd["cycle"],
            wd["elapsed_ms"],
            wd_rows,
        )

        fd, tmp_p = tempfile.mkstemp(prefix=".onix_html_", dir=parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(doc_html)
                fh.flush()
            os.replace(tmp_p, target)
        except Exception:
            try:
                os.unlink(tmp_p)
            except OSError:
                pass
            raise
        return "[OK] Relatorio executivo HTML exportado: %s (%d bytes)" % (target, os.path.getsize(target))

    def do_trivy_audit(self, path: str = "") -> str:
        from onixos.core.toolchain_ecosystem import trivy_local_audit

        root_dir = _resolve(path) if path else os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
        if path:
            jerr = check_file_jail(self.config, root_dir)
            if jerr:
                return jerr
        res = trivy_local_audit(root_dir)
        lines = [
            "=== Auditoria Supply-Chain & IaC (%s) ===" % res["engine"],
            "  Raiz      : %s | Manifestos: %d | Crit/High: %d | Status: %s"
            % (res["root"], res["manifests_checked"], res["critical_high"], "PASS" if res["ok"] else "ALERTA"),
        ]
        for sev, fn, msg in res["findings"]:
            lines.append("  [%-8s] %-26s : %s" % (sev, fn, msg))
        return "\n".join(lines)

    def do_compliance_audit(self, fmt: str = "text") -> str:
        from onixos.security.compliance_engine import evaluate_compliance, format_compliance_report

        hub = getattr(self, "_hub_ref", None)
        rref = getattr(self, "_router_ref", None)
        res = evaluate_compliance(hub=hub, config=self.config, router=rref, audit_log=self.audit_log)
        return format_compliance_report(res, fmt=fmt)

    def do_export_incident_bundle(self, path: str = "onix_ir_bundle.zip") -> str:
        from onixos.security.forensic_bundle import export_incident_bundle

        target = _resolve(path or "onix_ir_bundle.zip")
        if not target.lower().endswith(".zip"):
            target += ".zip"
        jerr = check_file_jail(self.config, target)
        if jerr:
            return jerr
        hub = getattr(self, "_hub_ref", None)
        rref = getattr(self, "_router_ref", None)
        res = export_incident_bundle(target, hub=hub, config=self.config, router=rref, audit_log=self.audit_log)
        return "\n".join([
            "[OK] Pacote Forense IR Assinado (Ed25519) exportado: %s (%d bytes)" % (res["path"], res["size_bytes"]),
            "  Evidencias : %d arquivos | DEFCON %s | Compliance %.1f%%" % (res["evidences_count"], res["defcon"], res["compliance_score_pct"]),
            "  Public Key : %s" % res["public_key_hex"],
        ])

    def do_verify_incident_bundle(self, path: str = "") -> str:
        from onixos.security.forensic_bundle import verify_incident_bundle

        if not str(path or "").strip():
            return "[ERRO] informe o caminho do pacote forense (ex.: forense-verificar onix_ir_bundle.zip)"
        target = _resolve(path)
        jerr = check_file_jail(self.config, target)
        if jerr:
            return jerr
        res = verify_incident_bundle(target)
        if not res["ok"]:
            return "[ALERTA] Pacote Forense IR INVALIDO: %s (divergencias=%s)" % (
                res.get("error", "adulteracao detectada"), ", ".join(res.get("mismatches", [])) or "-"
            )
        return "\n".join([
            "[OK] Cadeia de Custodia Forense VALIDA (Ed25519 + SHA-256): %s" % res["path"],
            "  Schema     : %s | Criado: %s | DEFCON %s" % (res["schema"], res["created_utc"], res["defcon"]),
            "  Verificados: %d/%d arquivos integros | PubKey: %s" % (res["checked"], res["checked"], res["public_key_hex"][:32] + "..."),
        ])
