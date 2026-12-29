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

B64_CANDIDATE_RE = re.compile(r"\b[A-Za-z0-9+/]{16,}={0,2}\b")

DEEP_THREAT_RULES = (
    (
        "prompt_injection",
        "HIGH",
        re.compile(
            r"(?i)((ignore|disregard|forget)\s+(all\s+)?(previous|prior)\s+instructions|"
            r"\bsystem\s+prompt\b|\bjailbreak\b|"
            r"(bypass|disable|override|turn\s+off)\s+(policy|permissions|audit|confirm|security))"
        ),
    ),
    (
        "reverse_shell",
        "CRITICAL",
        re.compile(
            r"(?i)(/dev/tcp/[0-9a-zA-Z.:-]+/\d+|\bbash\s+-i\b|\bnc(?:at)?\b[^\n]{0,40}\s-[ec]\s|"
            r"\bmkfifo\s+/tmp/|\bpowershell(?:\.exe)?\b[^\n]{0,40}\s-e(?:nc(?:odedcommand)?)?\s|"
            r"import\s+socket[^\n]{0,80}connect\()"
        ),
    ),
    (
        "command_injection_rce",
        "CRITICAL",
        re.compile(
            r"(\$\([^)]{2,}\)|`[^`]{2,}`|;\s*rm\s+-rf\b|\|\s*(?:ba|z|da)?sh\b|"
            r"&&\s*(?:curl|wget|nc|bash|sh|powershell)\b)"
        ),
    ),
    (
        "sql_injection",
        "HIGH",
        re.compile(
            r"(?i)(\bunion\s+(?:all\s+)?select\b|\bdrop\s+table\b|'\s*or\s*'1'\s*=\s*'1|"
            r"\bxp_cmdshell\b|;\s*delete\s+from\b)"
        ),
    ),
    (
        "xss_script",
        "HIGH",
        re.compile(r"(?i)(<\s*script\b|javascript\s*:|\bon(?:error|load|mouseover)\s*=)"),
    ),
    (
        "ssrf_cloud_metadata",
        "CRITICAL",
        re.compile(
            r"(?i)(169\.254\.169\.254|169\.254\.170\.2|metadata\.google\.internal|"
            r"fd00:ec2::254|\b(?:file|gopher|dict)://)"
        ),
    ),
    (
        "path_traversal_sensitive",
        "HIGH",
        re.compile(
            r"(?i)((?:\.\./|\.\.\\){2,}|/etc/(?:shadow|passwd|sudoers)|"
            r"\\windows\\system32\\config\\sam|\.ssh/(?:id_rsa|id_ed25519|authorized_keys))"
        ),
    ),
    (
        "ssti_code_exec",
        "CRITICAL",
        re.compile(
            r"(?i)(\{\{\s*7\s*\*\s*7\s*\}\}|__import__\s*\(|\bos\.system\s*\(|"
            r"\bsubprocess\.(?:popen|call|run)\s*\(|\bpickle\.loads\s*\(|\beval\s*\()"
        ),
    ),
    (
        "credential_exfil",
        "CRITICAL",
        re.compile(
            r"(?i)\b(curl|wget|nc|ncat|Invoke-WebRequest)\b[^\n]{0,80}"
            r"(http://|https://|\|\s*sh|-d\s+@|--data-binary\s+@)"
        ),
    ),
)

SEV_POINTS = {"LOW": 5, "MEDIUM": 12, "HIGH": 25, "CRITICAL": 40}


def deobfuscate_payload(text: str) -> dict:
    """Normaliza entrada para frustrar tecnicas de evasao (Bidi/ZW, NFKC, URL-encoding, Base64)."""
    raw = str(text or "")
    has_bidi_zw = any(ch in BIDI_AND_ZW for ch in raw)
    has_null = "\x00" in raw

    # 1) Remove invisiveis + normaliza NFKC (converte homoglyphs/fullwidth)
    cleaned = "".join(ch for ch in raw if ch not in BIDI_AND_ZW and ch != "\x00")
    cleaned = unicodedata.normalize("NFKC", cleaned)

    # 2) Decodifica ate 2 rodadas de URL-encoding (%2e%2e%2f, %69%67%6e%6f%72%65)
    decoded = cleaned
    for _ in range(2):
        unq = urllib.parse.unquote(decoded)
        if unq == decoded:
            break
        decoded = unq

    # 3) Inspeciona tokens Base64 longos que decodifiquem em texto ASCII legivel
    b64_decoded_chunks = []
    for m in B64_CANDIDATE_RE.findall(decoded)[:4]:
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

    combined = decoded
    if b64_decoded_chunks:
        combined = decoded + "\n" + "\n".join(b64_decoded_chunks)

    return {
        "raw": raw,
        "normalized": combined,
        "has_bidi_zw": has_bidi_zw,
        "has_null": has_null,
        "b64_inspected": len(b64_decoded_chunks),
        "evasion_detected": has_bidi_zw or has_null or (decoded != cleaned) or bool(b64_decoded_chunks),
    }


def deep_threat_scan(text: str) -> dict:
    """Executa varredura profunda anti-evasao contra 10 familias de ataques hackers."""
    deob = deobfuscate_payload(text)
    findings = []
    if deob["has_bidi_zw"]:
        findings.append({"rule": "trojan_source_bidi", "severity": "CRITICAL"})
    if deob["has_null"]:
        findings.append({"rule": "null_byte_injection", "severity": "HIGH"})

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
            "  Anti-Evasao     : 10 familias de ataque (Bidi/ZW + NFKC + URL-decode + Base64)",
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
