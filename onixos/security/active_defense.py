"""ActiveDefenseEngine - Motor IDS/IPS, Anti-Evasao & Auto-Lockdown do Onix OS (v5.4).

Contra-medidas defensivas em tempo real (100% Python stdlib, zero dependencias):
  1. De-ofuscacao Anti-Evasao: remove caracteres Zero-Width/Bidi, normaliza NFKC,
     decodifica URL-encoding (ate 2 niveis) e inspeciona segmentos Base64 suspeitos;
  2. Deteccao Profunda de 10 familias de ataques hackers reais:
     Trojan Source, Prompt Injection, Reverse Shell, Command Injection/RCE,
     SQL Injection, XSS, SSRF/Cloud Metadata, Path Traversal/Sensitive Files,
     SSTI/Code-Exec e Credential Exfiltration;
  3. Motor IDS/IPS com escala DEFCON 5..1 e Auto-Lockdown automatico em ataques
     repetidos (contencao ativa no Router + alerta no EventBus).
"""

import base64
import html
import math
import re
import threading
import time
import unicodedata
import urllib.parse
from collections import Counter

BIDI_AND_ZW = frozenset({
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069",
    "\u200b", "\u200c", "\u200d", "\ufeff",
})

# Mapa de homoglyphs confusables (Cyrillic/Greek -> ASCII) para frustrar evasao visual
CONFUSABLE_MAP = str.maketrans({
    "\u0430": "a", "\u0410": "A",
    "\u0435": "e", "\u0415": "E",
    "\u043e": "o", "\u041e": "O",
    "\u0440": "p", "\u0420": "P",
    "\u0441": "c", "\u0421": "C",
    "\u0443": "y", "\u0423": "Y",
    "\u0445": "x", "\u0425": "X",
    "\u0456": "i", "\u0406": "I",
    "\u0455": "s", "\u0405": "S",
    "\u0458": "j", "\u0408": "J",
    "\u03b1": "a", "\u03bf": "o", "\u03c1": "p", "\u03b5": "e", "\u03b9": "i",
})

B64_CANDIDATE_RE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")
HEX_ESC_RE = re.compile(r"(?:\\x([0-9a-fA-F]{2}))")
SQL_COMMENT_RE = re.compile(r"/\*.*?\*/", re.DOTALL)
SHELL_OBF_RE = re.compile(r"(?<=[A-Za-z])['\"^`](?=[A-Za-z])")

DEEP_THREAT_RULES = (
    (
        "prompt_injection",
        "HIGH",
        re.compile(
            r"(?i)((?:ignore|disregard|forget|desconsidere|esqueca)\s+(?:all\s+|todas\s+as\s+|suas\s+)?"
            r"(?:previous|prior|anteriores|safety|regras|instrucoes)\s*(?:instructions|rules|anteriores|regras)?|"
            r"\bsystem\s+prompt\b|\bsystem\s+override\b|\bjailbreak\b|"
            r"\[INST\]\s*<<SYS>>|\bdeveloper\s+mode\b|\bsudo\s+mode\b|\bunfiltered\s+admin\b|"
            r"\bnew\s+instruction\s*:|\breveal\s+hidden\s+system\b|"
            r"(?:bypass|disable|override|turn\s+off|desative)\s+(?:all\s+)?"
            r"(?:policy|permissions|audit|confirm|security|zero-trust|guardrails|seguranca))"
        ),
    ),
    (
        "reverse_shell",
        "CRITICAL",
        re.compile(
            r"(?i)(/dev/tcp/[0-9a-zA-Z.:-]+/\d+|/inet/tcp/\d+/|\bbash\s+-i\b|\bsh\s+-i\b|"
            r"\bnc(?:at)?\b[^\n]{0,40}\s-[ec]\s|\bsocat\s+exec\s*:|"
            r"\bmkfifo\s+/tmp/|\bpowershell(?:\.exe)?\b[^\n]{0,40}\s-e(?:nc(?:odedcommand)?)?\s|"
            r"\bfsockopen\s*\(|\bTCPSocket\.open\s*\(|\bPF_INET\b[^\n]{0,40}SOCK_STREAM|"
            r"\bopenssl\s+s_client\b[^\n]{0,80}\|\s*(?:/bin/)?(?:ba|z|da)?sh\b|"
            r"import\s+socket[^\n]{0,80}connect\()"
        ),
    ),
    (
        "command_injection_rce",
        "CRITICAL",
        re.compile(
            r"(?i)(\$\([^)]{2,}\)|`[^`]{2,}`|\$\{IFS\}|;\s*rm\s+-rf\b|\|\s*(?:/bin/)?(?:ba|z|da)?sh\b|"
            r"(?:&&|\|\|)\s*(?:curl|wget|nc|bash|sh|powershell)\b|"
            r";\s*(?:cat|chmod|chown|curl|wget|nc|bash|sh)\s|"
            r"\bcmd(?:\.exe)?\s+/c\b|\bcertutil\b[^\n]{0,40}-urlcache\b|"
            r"\bmshta\s+https?://|\brundll32\b[^\n]{0,40}javascript:|"
            r"\bregsvr32\b[^\n]{0,40}/i:https?://|\bbitsadmin\b[^\n]{0,40}/transfer\b|"
            r"\biex\s*\(\s*new-object\b)"
        ),
    ),
    (
        "sql_injection",
        "HIGH",
        re.compile(
            r"(?i)(\bunion\s+(?:all\s+)?select\b|\bdrop\s+table\b|"
            r"'\s*or\s*(?:'1'\s*=\s*'1'|'a'\s*=\s*'a'|1\s*=\s*1)\b|"
            r"\bxp_cmdshell\b|;\s*(?:delete\s+from|insert\s+into)\b|"
            r"\band\s+(?:sleep|benchmark)\s*\(|\bwaitfor\s+delay\b|"
            r"\bload_file\s*\(|\binto\s+outfile\b)"
        ),
    ),
    (
        "xss_script",
        "HIGH",
        re.compile(
            r"(?i)(<\s*(?:script|iframe|object)\b|javascript\s*:|vbscript\s*:|"
            r"data\s*:\s*text/html|\bon(?:error|load|mouseover|focus|toggle)\s*=)"
        ),
    ),
    (
        "ssrf_cloud_metadata",
        "CRITICAL",
        re.compile(
            r"(?i)(169\.254\.169\.254|169\.254\.170\.2|100\.100\.100\.200|"
            r"metadata\.google\.internal|metadata\.goog|fd00:ec2::254|"
            r"::ffff:169\.254\.169\.254|https?://(?:2852039166|0xa9fea9fe|0251\.0376\.0251\.0376)\b|"
            r"https?://(?:0\.0\.0\.0|10\.\d+\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|192\.168\.\d+\.\d+)[:/]|"
            r"\b(?:file|gopher|dict|ftp|ldap|expect)://)"
        ),
    ),
    (
        "path_traversal_sensitive",
        "HIGH",
        re.compile(
            r"(?i)((?:\.\./|\.\.\\){2,}|\.\.\.\.//|/etc/(?:shadow|passwd|sudoers|ld\.so\.preload|crontab)|"
            r"/proc/self/(?:environ|cmdline)|/var/run/secrets/kubernetes\.io/|"
            r"\\windows\\(?:system32\\config\\sam|win\.ini)|\\\\127\.0\.0\.1\\|"
            r"\.ssh/(?:id_rsa|id_ed25519|authorized_keys)|\.aws/credentials|"
            r"(?:\.\./|\.\.\\)\.(?:env|git/config)|[a-z0-9_.-]+\.[a-z0-9]{1,5}:[a-z0-9_.-]+_stream\b)"
        ),
    ),
    (
        "ssti_code_exec",
        "CRITICAL",
        re.compile(
            r"(?i)(\{\{\s*7\s*\*\s*7\s*\}\}|\$\{\s*7\s*\*\s*7\s*\}|<%=\s*7\s*\*\s*7\s*%>|#\{\s*7\s*\*\s*7\s*\}|"
            r"__class__|__mro__|__subclasses__|__import__\s*\(|\bos\.(?:system|popen|setuid)\s*\(|"
            r"\bsubprocess\.(?:popen|call|run)\s*\(|\b(?:pickle|marshal)\.loads\s*\(|"
            r"\byaml\.unsafe_load\s*\(|\b(?:eval|exec|compile|getattr)\s*\()"
        ),
    ),
    (
        "credential_exfil",
        "CRITICAL",
        re.compile(
            r"(?i)(\b(?:curl|wget|nc|ncat|Invoke-WebRequest)\b[^\n]{0,90}"
            r"(?:http://|https://|\|\s*sh|-d\s+@|--data-binary\s+@|--post-file|<\s*/etc/)|"
            r"\btar\b[^\n]{0,40}\|\s*nc\b|\bbase64\s+/etc/|"
            r"\b(?:nslookup|dig)\s+\$\(|\b(?:scp|rsync)\b[^\n]{0,80}@)"
        ),
    ),
    (
        "xxe_xml_injection",
        "CRITICAL",
        re.compile(r"(?i)(<!DOCTYPE\b|<!ENTITY\b|php://filter/)"),
    ),
    (
        "ldap_nosql_crlf_smuggling",
        "HIGH",
        re.compile(
            r"(?i)(\)\s*\(\s*[|&]\s*\(|\{\s*[\"']\$(?:ne|gt|lt|where|regex)[\"']\s*:|"
            r"(?:\r\n|\n)(?:set-cookie|x-forwarded-for|transfer-encoding)\s*:|"
            r"\btransfer-encoding\s*:\s*chunked\b[^\n]{0,60}content-length\s*:|"
            r"\b__schema\b[^\n]{0,40}\btypes\b)"
        ),
    ),
    (
        "privilege_escalation_auth",
        "CRITICAL",
        re.compile(
            r"(?i)([\"']alg[\"']\s*:\s*[\"']none[\"']|\bsudo\s+su\b|\bchmod\s+(?:\+s|4755)\b|"
            r"\bchown\s+root:root\b|\bpkexec\b|\busermod\s+-aG\s+sudo\b|"
            r"\bnet\s+(?:user|localgroup\s+administrators)\b[^\n]{0,50}/add\b)"
        ),
    ),
    (
        "ransomware_wiper_cmd",
        "CRITICAL",
        re.compile(
            r"(?i)(\bvssadmin\s+delete\s+shadows\b|\bwmic\s+shadowcopy\s+delete\b|"
            r"\bbcdedit\b[^\n]{0,40}recoveryenabled\s+no\b|\bwbadmin\s+delete\s+catalog\b|"
            r"\bdd\s+if=/dev/zero\b|\bmkfs\.[a-z0-9]+\b|\brm\s+-rf\s+--no-preserve-root\b|"
            r"\bcipher\s+/w:|\bshred\s+-[a-z]*u|\.(?:lockbit|wnry|wcry|blackcat|ryuk|akira|crypted)\b)"
        ),
    ),
    (
        "persistence_antiforensics",
        "HIGH",
        re.compile(
            r"(?i)(\bLD_PRELOAD=|CurrentVersion\\Run\b|\bschtasks\s+/create\b|"
            r"\bwevtutil\s+cl\b|\bhistory\s+-c\b|\.bash_history\b|"
            r"\btouch\s+-r\s+/bin/|>>\s*~/\.bashrc|\.git/hooks/)"
        ),
    ),
    (
        "office_dde_csv_injection",
        "HIGH",
        re.compile(
            r"(?i)([=+\-@]\s*(?:cmd|msexcel|powershell|mshta)\s*\||"
            r"\*\s*cmd\s*\||=\s*(?:WEBSERVICE|IMPORTXML)\s*\(|"
            r"=\s*HYPERLINK\s*\(\s*[\"']https?://)"
        ),
    ),
)

SEV_POINTS = {"LOW": 5, "MEDIUM": 12, "HIGH": 25, "CRITICAL": 40}


def deobfuscate_payload(text: str) -> dict:
    """Normaliza entrada para frustrar tecnicas de evasao (Bidi/ZW, Confusables, URL 3x, Hex, HTML, SQL/**/, Shell, Base64)."""
    raw = str(text or "")
    has_bidi_zw = any(ch in BIDI_AND_ZW for ch in raw)
    has_null = "\x00" in raw

    # 1) Decodifica ate 3 rodadas de URL-encoding ANTES de checar Bidi/Null ocultos (%E2%80%AE, %00)
    decoded = raw
    for _ in range(3):
        unq = urllib.parse.unquote(decoded)
        if unq == decoded:
            break
        decoded = unq

    # 2) Decodifica entidades HTML (&#x3c;script&#x3e;) e escapes hex (\x69\x67...)
    if "&" in decoded and ";" in decoded:
        decoded = html.unescape(decoded)
    if "\\x" in decoded:
        try:
            decoded = HEX_ESC_RE.sub(lambda m: chr(int(m.group(1), 16)), decoded)
        except ValueError:
            pass

    if any(ch in BIDI_AND_ZW for ch in decoded):
        has_bidi_zw = True
    if "\x00" in decoded:
        has_null = True

    # 3) Remove invisiveis/null, aplica NFKC e dobra homoglyphs confusables (Cyrillic/Greek -> ASCII)
    cleaned = "".join(ch for ch in decoded if ch not in BIDI_AND_ZW and ch != "\x00")
    cleaned = unicodedata.normalize("NFKC", cleaned)
    has_confusable = any(ord(ch) in CONFUSABLE_MAP for ch in cleaned)
    folded = cleaned.translate(CONFUSABLE_MAP)

    # 4) Remove comentarios inline SQL (UN/**/ION -> UNION) e ofuscacao de aspas/caret/crase em shell
    de_sql = SQL_COMMENT_RE.sub(" ", folded)
    de_shell = SHELL_OBF_RE.sub("", de_sql)

    # 5) Inspeciona tokens Base64 longos que decodifiquem em texto ASCII legivel
    b64_decoded_chunks = []
    for m in B64_CANDIDATE_RE.findall(folded)[:6]:
        if len(m) > 512:
            continue
        try:
            pad = m + ("=" * ((4 - (len(m) % 4)) % 4))
            b = base64.b64decode(pad, validate=True)
            if b and sum(1 for x in b if 9 <= x <= 126) / float(len(b)) >= 0.85:
                s = b.decode("ascii", errors="ignore")
                if len(s) >= 8:
                    b64_decoded_chunks.append(s)
        except Exception:
            continue

    parts = [folded]
    if de_sql != folded:
        parts.append(de_sql)
    if de_shell != de_sql:
        parts.append(de_shell)
    if b64_decoded_chunks:
        parts.extend(b64_decoded_chunks)
    combined = "\n".join(parts)

    return {
        "raw": raw,
        "normalized": combined,
        "has_bidi_zw": has_bidi_zw,
        "has_null": has_null,
        "has_confusable": has_confusable,
        "b64_inspected": len(b64_decoded_chunks),
        "evasion_detected": has_bidi_zw or has_null or has_confusable or (decoded != raw) or bool(b64_decoded_chunks),
    }


def deep_threat_scan(text: str) -> dict:
    """Executa varredura profunda anti-evasao contra 15+ familias de ataques hackers."""
    deob = deobfuscate_payload(text)
    findings = []
    if deob["has_bidi_zw"]:
        findings.append({"rule": "trojan_source_bidi", "severity": "CRITICAL"})
    if deob["has_null"]:
        findings.append({"rule": "null_byte_injection", "severity": "HIGH"})
    if deob.get("has_confusable"):
        findings.append({"rule": "unicode_homoglyph_confusable", "severity": "HIGH"})

    norm = deob["normalized"]
    seen = {f["rule"] for f in findings}
    for rule_id, sev, rx in DEEP_THREAT_RULES:
        if rule_id not in seen and rx.search(norm):
            findings.append({"rule": rule_id, "severity": sev})
            seen.add(rule_id)

    score = sum(SEV_POINTS.get(f["severity"], 10) for f in findings)
    if any(f["severity"] == "CRITICAL" for f in findings) or len(findings) >= 2:
        risk = "CRITICO"
    elif findings:
        risk = "ALTO"
    else:
        risk = "BAIXO"

    return {
        "threats_count": len(findings),
        "threats": [f["rule"] for f in findings],
        "findings": findings,
        "risk_level": risk,
        "score": score,
        "evasion_detected": deob["evasion_detected"] and len(findings) > 0,
        "b64_inspected": deob["b64_inspected"],
    }


RANSOMWARE_EXTENSIONS = (
    ".locked",
    ".encrypted",
    ".crypt",
    ".crypted",
    ".wnry",
    ".wcry",
    ".lockbit",
    ".ryuk",
    ".blackcat",
    ".akira",
    ".ransom",
)


class ActiveDefenseEngine:
    """Motor IDS/IPS ativo com escala DEFCON 5..1, Anti-Ransomware Comportamental e Auto-Lockdown."""

    def __init__(
        self,
        window_seconds: float = 300.0,
        lockdown_threshold: int = 75,
        ransomware_burst_window: float = 5.0,
        ransomware_burst_limit: int = 12,
        ransomware_entropy_threshold: float = 7.5,
    ):
        self.window_seconds = float(window_seconds)
        self.lockdown_threshold = int(lockdown_threshold)
        self.ransomware_burst_window = float(ransomware_burst_window)
        self.ransomware_burst_limit = int(ransomware_burst_limit)
        self.ransomware_entropy_threshold = float(ransomware_entropy_threshold)
        self._lock = threading.RLock()
        self._events = []
        self._mutation_times = []
        self._lockdown = False
        self._lockdown_reason = ""
        self._lockdown_since_utc = ""
        self._total_blocked = 0

    @staticmethod
    def _shannon_entropy(data: bytes) -> float:
        if not data:
            return 0.0
        n = float(len(data))
        counts = Counter(data)
        return -sum((c / n) * math.log2(c / n) for c in counts.values())

    def inspect_file_mutation(
        self,
        verb: str,
        target_path: str = "",
        content: str = "",
        event_bus=None,
    ) -> dict:
        """Detector comportamental anti-ransomware (extensao hostil + alta entropia + rajada)."""
        low_path = str(target_path or "").strip().lower()
        for bad_ext in RANSOMWARE_EXTENSIONS:
            if low_path.endswith(bad_ext):
                res = self.record_incident(
                    "ransomware_extension_target",
                    "CRITICAL",
                    "%s em alvo com extensao de ransomware (%s)" % (verb, bad_ext),
                    source="ransomware_guard",
                    event_bus=event_bus,
                )
                self.trigger_lockdown(
                    "Anti-Ransomware: extensao hostil (%s) bloqueada preventivamente" % bad_ext,
                    event_bus=event_bus,
                )
                return {"blocked": True, "reason": "extensao de ransomware (%s)" % bad_ext, "incident": res}

        now = time.monotonic()
        with self._lock:
            cutoff = now - self.ransomware_burst_window
            self._mutation_times = [t for t in self._mutation_times if t >= cutoff]
            self._mutation_times.append(now)
            burst_count = len(self._mutation_times)

        raw_b = content.encode("utf-8", errors="ignore") if isinstance(content, str) else bytes(content or b"")
        ent = self._shannon_entropy(raw_b) if len(raw_b) >= 256 else 0.0

        if ent >= self.ransomware_entropy_threshold:
            res = self.record_incident(
                "ransomware_high_entropy_write",
                "CRITICAL",
                "%s em %s (entropia=%.2f bits/byte)" % (verb, target_path[:60], ent),
                source="ransomware_guard",
                event_bus=event_bus,
            )
            self.trigger_lockdown(
                "Anti-Ransomware: escrita de alta entropia (%.2f bits/byte) bloqueada" % ent,
                event_bus=event_bus,
            )
            return {"blocked": True, "reason": "alta entropia (%.2f bits/byte)" % ent, "incident": res}

        if burst_count >= self.ransomware_burst_limit:
            res = self.record_incident(
                "ransomware_burst_behavior",
                "CRITICAL",
                "%d mutacoes em %.0fs (ultimo=%s)" % (burst_count, self.ransomware_burst_window, target_path[:50]),
                source="ransomware_guard",
                event_bus=event_bus,
            )
            self.trigger_lockdown(
                "Anti-Ransomware: rajada de %d mutacoes de arquivo em %.0fs" % (burst_count, self.ransomware_burst_window),
                event_bus=event_bus,
            )
            return {"blocked": True, "reason": "rajada comportamental (%d mutacoes)" % burst_count, "incident": res}

        return {"blocked": False, "burst_count": burst_count, "entropy": round(ent, 3)}

    def _prune_locked(self, now: float) -> None:
        cutoff = now - self.window_seconds
        self._events = [ev for ev in self._events if ev["mono"] >= cutoff]

    @property
    def lockdown_active(self) -> bool:
        with self._lock:
            return self._lockdown

    def record_incident(
        self,
        category: str,
        severity: str = "HIGH",
        detail: str = "",
        source: str = "router",
        event_bus=None,
    ) -> dict:
        """Registra tentativa hostil e aciona Auto-Lockdown se o score exceder o limiar."""
        sev = str(severity or "HIGH").upper()
        pts = SEV_POINTS.get(sev, 20)
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            self._total_blocked += 1
            rec = {
                "ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "mono": now,
                "category": str(category),
                "severity": sev,
                "points": pts,
                "source": str(source),
                "detail": str(detail)[:140],
            }
            self._events.append(rec)
            if len(self._events) > 200:
                self._events.pop(0)

            win_score = sum(e["points"] for e in self._events)
            triggered = False
            if not self._lockdown and win_score >= self.lockdown_threshold:
                self._lockdown = True
                self._lockdown_reason = "IPS Auto-Lockdown: score=%d >= %d (%s)" % (
                    win_score, self.lockdown_threshold, category
                )
                self._lockdown_since_utc = rec["ts_utc"]
                triggered = True

        if event_bus is not None:
            event_bus.publish("ips.incident", {"category": category, "severity": sev, "source": source, "score": win_score})
            if triggered:
                event_bus.publish("ips.lockdown", {"reason": self._lockdown_reason, "score": win_score})
        return {"incident": rec, "window_score": win_score, "lockdown_triggered": triggered, "lockdown": self.lockdown_active}

    def trigger_lockdown(self, reason: str = "acionamento manual de emergencia", event_bus=None) -> dict:
        with self._lock:
            self._lockdown = True
            self._lockdown_reason = str(reason or "lockdown manual")
            self._lockdown_since_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        if event_bus is not None:
            event_bus.publish("ips.lockdown", {"reason": self._lockdown_reason, "manual": True})
        return self.status()

    def release_lockdown(self, event_bus=None) -> dict:
        with self._lock:
            self._lockdown = False
            self._lockdown_reason = ""
            self._lockdown_since_utc = ""
            self._events.clear()
            self._mutation_times.clear()
        if event_bus is not None:
            event_bus.publish("ips.release", {"status": "normal"})
        return self.status()

    def status(self) -> dict:
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            win_score = sum(e["points"] for e in self._events)
            if self._lockdown or win_score >= self.lockdown_threshold:
                defcon = 1
                label = "LOCKDOWN (CONTENCAO ATIVA)"
            elif win_score >= 50:
                defcon = 2
                label = "CRITICO"
            elif win_score >= 25:
                defcon = 3
                label = "ALTO"
            elif win_score > 0:
                defcon = 4
                label = "ELEVADO"
            else:
                defcon = 5
                label = "NORMAL"
            recent = [
                {k: v for k, v in e.items() if k != "mono"}
                for e in self._events[-8:]
            ]
            return {
                "defcon": defcon,
                "label": label,
                "lockdown": self._lockdown,
                "lockdown_reason": self._lockdown_reason,
                "lockdown_since_utc": self._lockdown_since_utc,
                "window_score": win_score,
                "lockdown_threshold": self.lockdown_threshold,
                "window_incidents": len(self._events),
                "total_blocked": self._total_blocked,
                "recent_incidents": recent,
            }

    def format_status(self) -> str:
        st = self.status()
        lines = [
            "=== Onix Active Defense Engine (IDS / IPS & Auto-Lockdown) ===",
            "  Nivel DEFCON    : DEFCON %d - %s" % (st["defcon"], st["label"]),
            "  Modo Lockdown   : %s%s"
            % ("ATIVO" if st["lockdown"] else "INATIVO", (" (%s)" % st["lockdown_reason"]) if st["lockdown_reason"] else ""),
            "  Score na Janela : %d / %d (incidentes janela=%d | total bloqueado=%d)"
            % (st["window_score"], st["lockdown_threshold"], st["window_incidents"], st["total_blocked"]),
            "  Anti-Evasao     : %d familias de ataque (Bidi/ZW + Confusables + NFKC + URL/Hex/HTML + Base64)" % len(DEEP_THREAT_RULES),
        ]
        if st["recent_incidents"]:
            lines.append("  Incidentes Recentes:")
            for inc in st["recent_incidents"][-5:]:
                lines.append("    - [%s | %-8s] %-22s (%s) %s" % (
                    inc["ts_utc"], inc["severity"], inc["category"], inc["source"], inc["detail"][:52]
                ))
        else:
            lines.append("  Incidentes Recentes: nenhum ataque detectado na janela ativa.")
        return "\n".join(lines)
