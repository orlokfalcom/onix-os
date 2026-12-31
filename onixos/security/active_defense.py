"""ActiveDefenseEngine - Motor IDS/IPS, Anti-Evasao & Auto-Lockdown do Onix OS (v6.0).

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
import hashlib
import html
import json
import math
import os
import re
import tempfile
import threading
import time
import unicodedata
import urllib.parse
from collections import Counter

# Mapa de Correlacao MITRE ATT&CK v15 para todas as familias e eventos IPS do Onix OS
MITRE_ATTACK_MAP = {
    "prompt_injection": ("T1059", "Execution", "Prompt/Agentic Instruction Hijack"),
    "trojan_source_bidi": ("T1027", "Defense Evasion", "Obfuscated/Trojan Source Unicode"),
    "unicode_homoglyph_confusable": ("T1036", "Defense Evasion", "Masquerading Homoglyphs"),
    "null_byte_injection": ("T1027", "Defense Evasion", "Null-Byte Truncation Evasion"),
    "reverse_shell": ("T1059.004", "Execution", "Unix/PowerShell Reverse Shell"),
    "command_injection_rce": ("T1059", "Execution", "Command and Scripting Interpreter"),
    "sql_injection": ("T1190", "Initial Access", "Exploit Public-Facing App (SQLi)"),
    "xss_script": ("T1059.007", "Execution", "Cross-Site Scripting / JS Execution"),
    "ssrf_cloud_metadata": ("T1552.005", "Credential Access", "Cloud Instance Metadata API (SSRF)"),
    "path_traversal_sensitive": ("T1005", "Collection", "Data from Local System / Traversal"),
    "ssti_code_exec": ("T1190", "Initial Access", "Template Injection / Code Execution"),
    "credential_exfil": ("T1041", "Exfiltration", "Exfiltration Over C2 / Network"),
    "xxe_xml_injection": ("T1005", "Collection", "XML External Entity (XXE)"),
    "ldap_nosql_crlf_smuggling": ("T1190", "Initial Access", "Injection & Request Smuggling"),
    "privilege_escalation_auth": ("T1548", "Privilege Escalation", "Abuse Elevation Control Mechanism"),
    "ransomware_wiper_cmd": ("T1486", "Impact", "Data Encrypted for Impact / Wiper"),
    "persistence_antiforensics": ("T1547", "Persistence", "Boot/Logon Autostart & Indicator Removal"),
    "office_dde_csv_injection": ("T1559.002", "Execution", "Dynamic Data Exchange (DDE/CSV)"),
    "ransomware_extension_target": ("T1486", "Impact", "Ransomware File Extension Behavior"),
    "ransomware_high_entropy_write": ("T1486", "Impact", "High-Entropy Encrypted Write"),
    "ransomware_burst_behavior": ("T1486", "Impact", "Rapid File Encryption Burst"),
    "denied_destructive_verb": ("T1485", "Impact", "Data Destruction / System Shutdown"),
    "pledge_violation": ("T1611", "Privilege Escalation", "Sandbox / Pledge Escape Attempt"),
    "unveil_violation": ("T1083", "Discovery", "Filesystem Unveil Boundary Probe"),
    "sel4_cap_violation": ("T1078", "Defense Evasion", "Forged or Revoked Capability Token"),
    "mcp_d8_attack": ("T1059", "Execution", "Malicious MCP Tool Payload"),
}


def generate_honeycreds(target_dir: str) -> list:
    """Implanta credenciais-isca sinteticas (AWS/JWT/.env) para decepcao ativa local."""
    base = os.path.abspath(os.path.expanduser(str(target_dir)))
    os.makedirs(base, exist_ok=True)
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    decoys = {
        ".onix_honey_aws.env": (
            "# ONIX HONEYCRED - CREDENCIAL SINTETICA DE DECEPCAO ATIVA\n"
            "AWS_ACCESS_KEY_ID=AKIAONIXDECOY0000001\n"
            "AWS_SECRET_ACCESS_KEY=onix-honeytoken-do-not-use-%s\n" % ts
        ),
        ".onix_honey_jwt.txt": (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiJvbml4X2hvbmV5dG9rZW4iLCJyb2xlIjoiZGVjb3kifQ."
            "ONIXDECOYSIGNATURE00000000000000000000000000\n"
        ),
    }
    created = []
    for fname, body in decoys.items():
        full = os.path.join(base, fname)
        fd, tmp = tempfile.mkstemp(prefix=".onix_hc_", dir=base)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(body)
                fh.flush()
            os.replace(tmp, full)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise
        created.append({"path": full, "sha256": hashlib.sha256(body.encode("utf-8")).hexdigest()})
    return created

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
            r"(?i)(<\s*(?:script|iframe|object)\b|\bjavascript\s*:|\bvbscript\s*:|"
            r"\bdata\s*:\s*text/html|\bon(?:error|load|mouseover|focus|toggle)\s*=)"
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
            r"(?:\.\./|\.\.\\)\.(?:env|git/config)|\b[a-z0-9_.-]{1,64}\.[a-z0-9]{1,5}:[a-z0-9_.-]{1,64}_stream\b)"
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
    raw_full = str(text or "")
    # Limita janela anti-CPU-DoS em buffers gigantes (>24KB): preserva 12KB iniciais + 12KB finais
    if len(raw_full) > 24576:
        raw = raw_full[:12288] + "\n" + raw_full[-12288:]
    else:
        raw = raw_full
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

    if len(folded) > 8192:
        parts = [de_shell]
    else:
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
        self._quarantine = {}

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
        mitre_tid, mitre_tactic, mitre_name = MITRE_ATTACK_MAP.get(
            str(category), ("T1190", "Initial Access", str(category))
        )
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
                "mitre_id": mitre_tid,
                "mitre_tactic": mitre_tactic,
                "mitre_name": mitre_name,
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

    # =========================================================================
    # Active Defense v6: Quarentena Cirurgica + Correlacao / Heatmap MITRE ATT&CK
    # =========================================================================

    @staticmethod
    def _norm_quarantine_target(kind: str, target: str) -> str:
        t = str(target or "").strip()
        if not t:
            return ""
        if str(kind or "").strip().lower() == "path":
            resolved = os.path.realpath(os.path.expanduser(t)).replace("\\", "/")
            return resolved.lower() if os.name == "nt" else resolved
        return t.lower()

    def quarantine_entity(self, kind: str, target: str, reason: str = "atividade anomala", event_bus=None) -> dict:
        """Isola cirurgicamente um agente, caminho ou cliente MCP sem travar todo o sistema."""
        k = str(kind or "agent").strip().lower()
        t = str(target or "").strip()
        if not t:
            raise ValueError("alvo de quarentena obrigatorio")
        norm_t = self._norm_quarantine_target(k, t)
        key = "%s:%s" % (k, norm_t)
        rec = {
            "kind": k,
            "target": norm_t if k == "path" else t,
            "reason": str(reason or "quarentena ativa")[:140],
            "since_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        with self._lock:
            self._quarantine[key] = rec
        if event_bus is not None:
            event_bus.publish("ips.quarantine", rec)
        return rec

    def release_quarantine(self, kind: str, target: str, event_bus=None) -> bool:
        k = str(kind or "agent").strip().lower()
        norm_t = self._norm_quarantine_target(k, target)
        key = "%s:%s" % (k, norm_t)
        with self._lock:
            removed = self._quarantine.pop(key, None) is not None
        if removed and event_bus is not None:
            event_bus.publish("ips.quarantine_release", {"kind": k, "target": target})
        return removed

    def is_quarantined(self, kind: str, target: str) -> tuple:
        k = str(kind or "agent").strip().lower()
        norm_t = self._norm_quarantine_target(k, target)
        with self._lock:
            rec = self._quarantine.get("%s:%s" % (k, norm_t))
            if rec is not None:
                return True, rec["reason"]
            if k == "path":
                for qkey, qrec in self._quarantine.items():
                    if qkey.startswith("path:"):
                        qpref = qkey[len("path:") :]
                        if norm_t == qpref or norm_t.startswith(qpref.rstrip("/") + "/"):
                            return True, qrec["reason"]
        return False, ""

    def list_quarantines(self) -> list:
        with self._lock:
            return list(self._quarantine.values())

    def mitre_heatmap(self) -> dict:
        """Retorna matriz de cobertura e hits correlacionados ao framework MITRE ATT&CK."""
        with self._lock:
            events_copy = list(self._events)
        tactics = {}
        techniques = {}
        for cat, (tid, tactic, name) in MITRE_ATTACK_MAP.items():
            tactics.setdefault(tactic, {"tactic": tactic, "techniques": set(), "hits": 0})
            tactics[tactic]["techniques"].add(tid)
            techniques.setdefault(tid, {"id": tid, "tactic": tactic, "name": name, "hits": 0, "rules": []})
            techniques[tid]["rules"].append(cat)
        for ev in events_copy:
            tid = ev.get("mitre_id")
            if tid in techniques:
                techniques[tid]["hits"] += 1
                tactics[techniques[tid]["tactic"]]["hits"] += 1
        tactic_rows = [
            {"tactic": t["tactic"], "techniques_covered": len(t["techniques"]), "hits": t["hits"]}
            for t in sorted(tactics.values(), key=lambda x: (-x["hits"], x["tactic"]))
        ]
        tech_rows = sorted(techniques.values(), key=lambda x: (-x["hits"], x["id"]))
        return {
            "schema": "onix-mitre-heatmap/1.0",
            "tactics_count": len(tactic_rows),
            "techniques_covered": len(tech_rows),
            "total_hits": sum(x["hits"] for x in tech_rows),
            "tactics": tactic_rows,
            "techniques": tech_rows,
        }

    def format_mitre_heatmap(self, fmt: str = "text") -> str:
        hm = self.mitre_heatmap()
        f = str(fmt or "text").strip().lower()
        if f == "json":
            return json.dumps(hm, indent=2, ensure_ascii=False)
        if f == "svg":
            cols = 4
            cw, ch = 170, 56
            techs = hm["techniques"]
            rows_n = max(1, (len(techs) + cols - 1) // cols)
            w = cols * cw + 24
            h = rows_n * ch + 58
            parts = [
                "<svg xmlns='http://www.w3.org/2000/svg' width='%d' height='%d' viewBox='0 0 %d %d'>" % (w, h, w, h),
                "<rect width='100%%' height='100%%' fill='#070b14' rx='10'/>",
                "<text x='14' y='26' fill='#38bdf8' font-family='Segoe UI,sans-serif' font-size='14' font-weight='bold'>Onix OS - MITRE ATT&amp;CK Heatmap (%d tecnicas | %d hits)</text>"
                % (hm["techniques_covered"], hm["total_hits"]),
            ]
            for idx, tech in enumerate(techs):
                r, c = divmod(idx, cols)
                x, y = 12 + c * cw, 40 + r * ch
                fill = "#7f1d1d" if tech["hits"] >= 3 else ("#78350f" if tech["hits"] >= 1 else "#0f172a")
                stroke = "#f87171" if tech["hits"] >= 3 else ("#fbbf24" if tech["hits"] >= 1 else "#1e293b")
                parts.append("<rect x='%d' y='%d' width='%d' height='%d' rx='6' fill='%s' stroke='%s'/>" % (x, y, cw - 8, ch - 8, fill, stroke))
                parts.append("<text x='%d' y='%d' fill='#e2e8f0' font-family='Consolas,monospace' font-size='11' font-weight='bold'>%s (%d)</text>" % (x + 8, y + 19, html.escape(tech["id"]), tech["hits"]))
                parts.append("<text x='%d' y='%d' fill='#94a3b8' font-family='Segoe UI,sans-serif' font-size='9'>%s</text>" % (x + 8, y + 35, html.escape(tech["tactic"][:24])))
            parts.append("</svg>")
            return "\n".join(parts)
        lines = [
            "=== Onix OS - Correlacao & Heatmap MITRE ATT&CK ===",
            "  Cobertura : %d taticas | %d tecnicas | %d hit(s) na janela ativa"
            % (hm["tactics_count"], hm["techniques_covered"], hm["total_hits"]),
        ]
        for t in hm["techniques"]:
            bar = "#" * min(10, t["hits"]) if t["hits"] else "."
            lines.append("  %-10s | %-20s | hits=%-3d [%-10s] %s" % (t["id"], t["tactic"][:20], t["hits"], bar, t["name"][:38]))
        return "\n".join(lines)


# =============================================================================
# Motor SigmaHQ Detection Rules (YAML-subset 100% Python stdlib)
# =============================================================================

BUILTIN_SIGMA_RULES = (
    {
        "id": "onix-sigma-001",
        "title": "Destructive Verb Attempt Denied by Zero-Trust Policy",
        "level": "critical",
        "tags": ["attack.impact", "attack.t1485"],
        "selection": {"status": "DENY", "verb|contains": ["delete", "shutdown", "reboot", "format", "kill"]},
    },
    {
        "id": "onix-sigma-002",
        "title": "Ransomware Behavioral Burst or Hostile Extension Blocked",
        "level": "critical",
        "tags": ["attack.impact", "attack.t1486"],
        "selection": {"detail|contains": ["ransomware_guard", "lockbit", "wnry", "alta entropia"]},
    },
    {
        "id": "onix-sigma-003",
        "title": "Pledge/Unveil or seL4 Capability Boundary Violation",
        "level": "high",
        "tags": ["attack.privilege_escalation", "attack.t1611"],
        "selection": {"status": "DENY", "detail|contains": ["pledge(2)", "unveil(2)", "capability"]},
    },
    {
        "id": "onix-sigma-004",
        "title": "Vault Secret Unseal or Sync Access",
        "level": "medium",
        "tags": ["attack.credential_access", "attack.t1552"],
        "selection": {"agent": "vault", "verb|contains": ["unseal", "sync_export"]},
    },
)


def parse_sigma_yaml_lite(yaml_text: str) -> dict:
    """Parser leve (zero-deps) para regras SigmaHQ YAML (title, id, level, tags, detection.selection)."""
    rule = {"id": "custom-sigma", "title": "Custom Sigma Rule", "level": "medium", "tags": [], "selection": {}}
    section = ""
    cur_list_key = ""
    for raw in str(yaml_text or "").splitlines():
        line = raw.rstrip()
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        indent = len(line) - len(line.lstrip(" "))
        if indent == 0 and ":" in stripped:
            k, v = stripped.split(":", 1)
            k, v = k.strip().lower(), v.strip().strip("'\"")
            section = k
            cur_list_key = ""
            if k in ("id", "title", "level") and v:
                rule[k] = v
        elif section == "tags" and stripped.startswith("- "):
            rule["tags"].append(stripped[2:].strip().strip("'\""))
        elif section == "detection":
            if stripped.startswith("selection:"):
                cur_list_key = ""
            elif stripped.startswith("- ") and cur_list_key:
                rule["selection"].setdefault(cur_list_key, []).append(stripped[2:].strip().strip("'\""))
            elif ":" in stripped and not stripped.startswith("condition:"):
                sk, sv = stripped.split(":", 1)
                sk, sv = sk.strip(), sv.strip().strip("'\"")
                if sv:
                    rule["selection"][sk] = sv
                    cur_list_key = ""
                else:
                    rule["selection"][sk] = []
                    cur_list_key = sk
    return rule


class SigmaRuleEngine:
    """Avaliador de regras SigmaHQ sobre eventos do AuditLog e EventBus."""

    def __init__(self, rules: list = None):
        self.rules = [dict(r) for r in (rules if rules is not None else BUILTIN_SIGMA_RULES)]

    def add_yaml_rule(self, yaml_text: str) -> dict:
        parsed = parse_sigma_yaml_lite(yaml_text)
        self.rules.append(parsed)
        return parsed

    @staticmethod
    def _match_rule(rule: dict, event: dict) -> bool:
        sel = rule.get("selection") or {}
        if not sel:
            return False
        for key, expected in sel.items():
            if "|" in key:
                field, mod = key.split("|", 1)
            else:
                field, mod = key, "eq"
            ev_val = str(event.get(field, "")).lower()
            patterns = expected if isinstance(expected, list) else [expected]
            if mod == "contains":
                if not any(str(p).lower() in ev_val for p in patterns):
                    return False
            elif mod == "startswith":
                if not any(ev_val.startswith(str(p).lower()) for p in patterns):
                    return False
            else:
                if not any(ev_val == str(p).lower() for p in patterns):
                    return False
        return True

    def scan_events(self, events: list) -> list:
        hits = []
        for ev in (events or []):
            for rule in self.rules:
                if self._match_rule(rule, ev):
                    hits.append({
                        "rule_id": rule.get("id", "?"),
                        "title": rule.get("title", "?"),
                        "level": rule.get("level", "medium"),
                        "tags": list(rule.get("tags") or []),
                        "event_seq": ev.get("seq", "?"),
                        "agent": ev.get("agent", "?"),
                        "verb": ev.get("verb", "?"),
                    })
        return hits

    def format_scan(self, events: list) -> str:
        hits = self.scan_events(events)
        lines = [
            "=== Onix SigmaHQ Detection Engine (%d regra(s) | %d evento(s) analisados) ==="
            % (len(self.rules), len(events or []))
        ]
        if not hits:
            lines.append("  [OK] Nenhum alerta Sigma acionado nos eventos analisados.")
            return "\n".join(lines)
        for h in hits[:20]:
            lines.append(
                "  [%-8s] %-16s | #%s %s.%s | %s (%s)"
                % (h["level"].upper(), h["rule_id"], h["event_seq"], h["agent"], h["verb"], h["title"][:44], ",".join(h["tags"][:2]))
            )
        return "\n".join(lines)
