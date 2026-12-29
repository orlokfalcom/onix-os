"""Kali Linux Compatibility & Defensive SecOps / DFIR Suite (100% Python stdlib).

Fornece caracteristicas defensivas, forenses e de auditoria autorizada inspiradas
no Kali Linux (Menu de Categorias, hashid, triagem DFIR estilo file/strings/binwalk,
auditoria TLS/SSL, auditoria de cabecalhos HTTP, scanner estritamente loopback e
deteccao nativa de Kali Linux / Win-KeX / metapackages) sob politica Zero-Trust.
"""

import hashlib
import ipaddress
import math
import os
import platform
import re
import shutil
import socket
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

from onixos.security.native_bridge import get_native_bridge

KALI_TOOL_CATEGORIES = {
    "01-Information-Gathering": ("nmap", "dig", "whois", "host", "nslookup", "traceroute"),
    "02-Vulnerability-Audit": ("lynis", "chkrootkit", "rkhunter", "nikto", "trivy"),
    "03-Web-Security": ("curl", "openssl", "sslyze", "whatweb", "gobuster"),
    "04-Password-Audit": ("john", "hashcat", "hydra", "cracklib-check"),
    "05-Wireless-RF": ("iw", "nmcli", "aircrack-ng", "bluetoothctl"),
    "06-Forensics-DFIR": ("binwalk", "yara", "exiftool", "foremost", "strings", "volatility3"),
    "07-Packet-Analysis": ("tcpdump", "tshark", "wireshark", "ss", "netstat"),
    "08-Reverse-Engineering": ("gdb", "radare2", "r2", "objdump", "readelf", "ghidra"),
}

MAGIC_SIGNATURES = [
    (b"\x7fELF", "ELF Binary (Linux/UNIX executable/shared object)"),
    (b"MZ", "PE/COFF Binary (Windows EXE/DLL)"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit Binary (macOS)"),
    (b"%PDF-", "PDF Document"),
    (b"PK\x03\x04", "ZIP / OOXML (.docx/.xlsx/.pptx/.jar/.apk)"),
    (b"\x89PNG\r\n\x1a\n", "PNG Image"),
    (b"\xff\xd8\xff", "JPEG Image"),
    (b"\x1f\x8b", "GZIP Compressed Archive"),
    (b"SQLite format 3\x00", "SQLite 3 Database"),
    (b"#!", "Executable Script (Shebang)"),
]

URL_RE = re.compile(rb"https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{4,120}")
IPV4_RE = re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}\b")
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}

SEC_HTTP_HEADERS = (
    ("strict-transport-security", "HSTS"),
    ("content-security-policy", "CSP"),
    ("x-frame-options", "X-Frame-Options"),
    ("x-content-type-options", "X-Content-Type-Options"),
    ("referrer-policy", "Referrer-Policy"),
    ("permissions-policy", "Permissions-Policy"),
)


def _detect_kali_os() -> dict:
    is_kali = False
    pretty = platform.system() + " " + platform.release()
    if sys.platform.startswith("linux") and os.path.isfile("/etc/os-release"):
        try:
            with open("/etc/os-release", "r", encoding="utf-8", errors="replace") as fh:
                txt = fh.read()
            for ln in txt.splitlines():
                if ln.startswith("PRETTY_NAME="):
                    pretty = ln.split("=", 1)[1].strip().strip('"')
                if ln.lower().startswith("id=kali") or "kali" in ln.lower():
                    is_kali = True
        except OSError:
            pass
    return {
        "is_kali_host": is_kali,
        "os_pretty": pretty,
        "win_kex": bool(shutil.which("kex")),
        "kali_undercover_bin": bool(shutil.which("kali-undercover")),
        "kali_tweaks": bool(shutil.which("kali-tweaks")),
    }


_KALI_INV_CACHE = {"ts": 0.0, "data": None}


def kali_tools_inventory(use_cache: bool = True) -> dict:
    """Mapeia ferramentas disponiveis agrupadas pelas 8 categorias oficiais do Kali Linux (com cache TTL 30s)."""
    now = time.monotonic()
    if use_cache and _KALI_INV_CACHE["data"] is not None and (now - _KALI_INV_CACHE["ts"]) < 30.0:
        return _KALI_INV_CACHE["data"]
    os_info = _detect_kali_os()
    cats = {}
    found_total = 0
    checked_total = 0
    for cat, tools in KALI_TOOL_CATEGORIES.items():
        present = []
        missing = []
        for t in tools:
            checked_total += 1
            p = shutil.which(t)
            if p:
                present.append(t)
                found_total += 1
            else:
                missing.append(t)
        cats[cat] = {"present": present, "missing": missing}
    res = {
        **os_info,
        "categories": cats,
        "found_count": found_total,
        "checked_count": checked_total,
    }
    _KALI_INV_CACHE["ts"] = now
    _KALI_INV_CACHE["data"] = res
    return res


def format_kali_status() -> str:
    inv = kali_tools_inventory()
    lines = [
        "=== Onix OS <-> Kali Linux SecOps & DFIR Suite ===",
        "  Sistema Host     : %s" % inv["os_pretty"],
        "  Kali Nativo      : %s (Win-KeX=%s | Undercover=%s)" % (
            "SIM (kali-rolling)" if inv["is_kali_host"] else "MODO COMPATIVEL (embutido no Onix OS)",
            "OK" if inv["win_kex"] else "WSLg/nativo",
            "binario" if inv["kali_undercover_bin"] else "Onix-Desktop-Toggle",
        ),
        "  Ferramentas CLI  : %d/%d detectadas no PATH (+ motores stdlib nativos sempre ativos)" % (
            inv["found_count"], inv["checked_count"]
        ),
        "  Categorias Kali  :",
    ]
    for cat, data in inv["categories"].items():
        pres = ", ".join(data["present"]) if data["present"] else "(apenas motor stdlib)"
        lines.append("    %-25s : %s" % (cat, pres))
    return "\n".join(lines)


def hash_identify(sample: str) -> dict:
    """Identifica tipo de hash/token (estilo hashid do Kali Linux) com entropia."""
    s = str(sample or "").strip()
    if not s:
        return {"sample_len": 0, "matches": ["vazio"], "entropy": 0.0}
    matches = []
    if re.fullmatch(r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}", s):
        matches.append("bcrypt")
    if s.startswith("$argon2id$") or s.startswith("$argon2i$") or s.startswith("$argon2d$"):
        matches.append("Argon2")
    if s.startswith("$6$"):
        matches.append("SHA-512 crypt (Linux /etc/shadow)")
    if s.startswith("$y$"):
        matches.append("yescrypt (Debian/Kali /etc/shadow)")
    if s.startswith("pbkdf2:") or "pbkdf2_sha256" in s.lower():
        matches.append("PBKDF2-HMAC")
    if re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+", s):
        matches.append("JWT (JSON Web Token)")
    if re.fullmatch(r"[0-9a-fA-F]+", s):
        n = len(s)
        hex_map = {
            32: ["MD5", "NTLM", "MD4"],
            40: ["SHA-1", "RIPEMD-160"],
            56: ["SHA-224"],
            64: ["SHA-256", "BLAKE2s", "SHA3-256"],
            96: ["SHA-384"],
            128: ["SHA-512", "Whirlpool", "BLAKE2b"],
        }
        matches.extend(hex_map.get(n, ["Hexadecimal (%d bits)" % (n * 4)]))
    if not matches and len(s) >= 16 and len(s) % 4 == 0 and re.fullmatch(r"[A-Za-z0-9+/=]+", s):
        matches.append("Base64")
    if not matches:
        matches.append("Formato desconhecido / texto livre")
    ent = get_native_bridge().shannon_entropy(s.encode("utf-8", errors="replace"))
    return {"sample_len": len(s), "matches": matches, "entropy": round(ent, 3)}


def forensic_file_triage(path: str, max_bytes: int = 2 * 1024 * 1024) -> dict:
    """Triagem forense DFIR de arquivo (magic bytes, hashes, entropia, IOCs e Trojan Source)."""
    target = os.path.abspath(os.path.expanduser(str(path or "")))
    if not os.path.isfile(target):
        raise FileNotFoundError("arquivo nao encontrado: %s" % target)
    size = os.path.getsize(target)
    with open(target, "rb") as fh:
        data = fh.read(max_bytes)

    magic = "Desconhecido / Texto ou Binario Generico"
    for sig, label in MAGIC_SIGNATURES:
        if data.startswith(sig):
            magic = label
            break

    h_md5 = hashlib.md5(data).hexdigest()
    h_sha1 = hashlib.sha1(data).hexdigest()
    h_sha256 = hashlib.sha256(data).hexdigest()
    ent = get_native_bridge().shannon_entropy(data)
    trojan = get_native_bridge().scan_trojan_flags(data[:65536].decode("utf-8", errors="ignore")) if not data.startswith((b"\x7fELF", b"MZ", b"PK\x03\x04", b"\x89PNG", b"\xff\xd8\xff")) else 0

    urls = sorted({m.decode("ascii", errors="ignore") for m in URL_RE.findall(data)})[:10]
    ips = sorted({m.decode("ascii", errors="ignore") for m in IPV4_RE.findall(data)})[:10]

    risk_notes = []
    if ent >= 7.2:
        risk_notes.append("entropia elevada (%.2f/8.0) - possivel compactacao/criptografia/packing" % ent)
    if trojan:
        risk_notes.append("padroes Trojan Source / caracteres invisiveis detectados (flags=0x%x)" % trojan)
    if data.startswith((b"\x7fELF", b"MZ")) and urls:
        risk_notes.append("binario executavel contendo %d URL(s) embutida(s)" % len(urls))

    return {
        "path": target,
        "size": size,
        "truncated": size > max_bytes,
        "magic": magic,
        "md5": h_md5,
        "sha1": h_sha1,
        "sha256": h_sha256,
        "entropy": round(ent, 3),
        "urls": urls,
        "ips": ips,
        "risk_notes": risk_notes,
    }


def local_port_audit(host: str = "127.0.0.1", ports: list = None, timeout: float = 0.25) -> dict:
    """Auditoria de portas abertas ESTRITAMENTE em loopback (Zero-Trust: proibe alvos externos)."""
    h = str(host or "127.0.0.1").strip().lower()
    if h not in LOOPBACK_HOSTS:
        raise PermissionError("auditoria de portas restrita exclusivamente a loopback (127.0.0.1/localhost/::1)")
    port_list = list(ports or [21, 22, 23, 25, 53, 80, 443, 445, 3306, 3389, 5432, 6379, 8000, 8080, 8443, 8710, 8787])
    open_ports = []
    for p in port_list[:40]:
        s = socket.socket(socket.AF_INET6 if ":" in h else socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(float(timeout))
        try:
            if s.connect_ex((h, int(p))) == 0:
                open_ports.append(int(p))
        except OSError:
            pass
        finally:
            s.close()
    return {"host": h, "scanned": len(port_list[:40]), "open_ports": open_ports}


CLOUD_METADATA_HOSTS = frozenset({
    "169.254.169.254",
    "169.254.170.2",
    "100.100.100.200",
    "metadata.google.internal",
    "metadata.goog",
    "fd00:ec2::254",
})


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _parse_obfuscated_ip(host: str):
    """Detecta IPs ofuscados (decimal 2852039166, hex 0xa9fea9fe, octal 0251.0376.0251.0376, IPv6-mapped)."""
    h = host.strip("[]").lower()
    try:
        ip_obj = ipaddress.ip_address(h)
        return getattr(ip_obj, "ipv4_mapped", None) or ip_obj
    except ValueError:
        pass
    # Inteiro decimal/hex (ex: 2852039166 ou 0xa9fea9fe)
    if re.fullmatch(r"(?:0x[0-9a-f]+|\d+)", h):
        try:
            n = int(h, 0)
            if 0 <= n <= 0xFFFFFFFF:
                return ipaddress.IPv4Address(n)
        except ValueError:
            pass
    # Octal / hex pontuado (ex: 0251.0376.0251.0376 ou 0xa9.0xfe.0xa9.0xfe)
    parts = h.split(".")
    if len(parts) == 4 and all(re.fullmatch(r"(?:0x[0-9a-f]+|0[0-7]+|\d+)", p) for p in parts):
        try:
            octets = []
            for p in parts:
                if p.startswith("0x"):
                    v = int(p, 16)
                elif len(p) > 1 and p.startswith("0"):
                    v = int(p, 8)
                else:
                    v = int(p, 10)
                if not (0 <= v <= 255):
                    return None
                octets.append(str(v))
            return ipaddress.IPv4Address(".".join(octets))
        except ValueError:
            pass
    return None


def validate_safe_audit_url(url: str) -> str:
    """Protecao anti-SSRF avancada: bloqueia esquemas nao-HTTP, CRLF, user@host, Cloud Metadata, IPs ofuscados e privados."""
    raw = str(url or "").strip()
    if any(ch in raw for ch in ("\r", "\n", "\x00")):
        raise PermissionError("URL bloqueada por protecao anti-CRLF/Null-Byte")
    if "://" in raw:
        scheme = raw.split("://", 1)[0].lower()
        if scheme not in ("http", "https"):
            raise PermissionError("esquema URL bloqueado por protecao anti-SSRF: %s://" % scheme)
        u = raw
    else:
        u = "https://" + raw

    parsed = urllib.parse.urlparse(u)
    if parsed.username or parsed.password or "@" in (parsed.netloc or ""):
        raise PermissionError("credenciais embutidas na URL bloqueadas (anti-SSRF user@host)")
    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise ValueError("host invalido na URL: %s" % raw)
    if host in CLOUD_METADATA_HOSTS:
        raise PermissionError("alvo bloqueado por protecao anti-SSRF (Cloud Metadata): %s" % host)

    ip_obj = _parse_obfuscated_ip(host)
    if ip_obj is not None:
        if str(ip_obj) in CLOUD_METADATA_HOSTS:
            raise PermissionError("IP de Cloud Metadata (ofuscado) bloqueado por anti-SSRF: %s" % host)
        if host not in LOOPBACK_HOSTS and (
            ip_obj.is_private
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
            or ip_obj.is_loopback
        ):
            raise PermissionError("IP interno/privado/ofuscado bloqueado por protecao anti-SSRF: %s" % host)
    return u


def _check_resolved_ips_safe(host: str) -> None:
    """Protecao anti-DNS-rebinding: bloqueia hostnames que resolvem para IPs internos/metadata."""
    h = str(host or "").strip("[]").lower()
    if not h or h in LOOPBACK_HOSTS:
        return
    if _parse_obfuscated_ip(h) is not None:
        return
    try:
        infos = socket.getaddrinfo(h, None, type=socket.SOCK_STREAM)
    except OSError:
        return
    for info in infos:
        addr = info[4][0]
        ip_obj = _parse_obfuscated_ip(addr)
        if ip_obj is None:
            continue
        if str(ip_obj) in CLOUD_METADATA_HOSTS or (
            ip_obj.is_private
            or ip_obj.is_link_local
            or ip_obj.is_multicast
            or ip_obj.is_reserved
            or ip_obj.is_unspecified
            or ip_obj.is_loopback
        ):
            raise PermissionError(
                "DNS anti-SSRF bloqueou '%s' (resolve para IP interno/restrito %s)" % (host, ip_obj)
            )


def http_headers_audit(url: str, timeout: float = 5.0) -> dict:
    """Audita cabecalhos HTTP defensivos (HSTS, CSP, X-Frame-Options, etc.) sob guarda anti-SSRF."""
    u = validate_safe_audit_url(url)
    parsed = urllib.parse.urlparse(u)
    _check_resolved_ips_safe(parsed.hostname or "")
    req = urllib.request.Request(u, method="HEAD", headers={"User-Agent": "OnixOS-SecOps-Audit/5.4"})
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        resp = opener.open(req, timeout=timeout)
    except urllib.error.HTTPError as he:
        resp = he
    try:
        status = getattr(resp, "status", getattr(resp, "code", 0))
        hdrs = {k.lower(): v for k, v in resp.headers.items()}
    finally:
        try:
            resp.close()
        except OSError:
            pass

    present = []
    missing = []
    for key, label in SEC_HTTP_HEADERS:
        if key in hdrs:
            present.append((label, hdrs[key][:64]))
        else:
            missing.append(label)
    score = int(round((len(present) / float(len(SEC_HTTP_HEADERS))) * 100.0))
    leaks = [k for k in ("server", "x-powered-by", "x-aspnet-version") if k in hdrs]
    return {
        "url": u,
        "status": status,
        "score_pct": score,
        "present": present,
        "missing": missing,
        "banner_leaks": {k: hdrs[k][:48] for k in leaks},
    }


def tls_cert_audit(host: str, port: int = 443, timeout: float = 5.0) -> dict:
    """Audita versao TLS, cifra negociada e certificado X.509 de um endpoint sob guarda anti-SSRF."""
    raw_h = str(host or "").strip()
    parsed = urllib.parse.urlparse(raw_h if "://" in raw_h else ("https://" + raw_h))
    h = (parsed.hostname or "").strip()
    eff_port = int(parsed.port or port or 443)
    host_fmt = ("[%s]" % h) if ":" in h else h
    validate_safe_audit_url("https://%s:%d/" % (host_fmt, eff_port))
    _check_resolved_ips_safe(h)
    ctx = ssl.create_default_context()
    with socket.create_connection((h, eff_port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=h) as ssock:
            cert = ssock.getpeercert() or {}
            ver = ssock.version() or "?"
            cipher = ssock.cipher() or ("?", "?", 0)
            subj = dict(x[0] for x in cert.get("subject", ())) if cert.get("subject") else {}
            iss = dict(x[0] for x in cert.get("issuer", ())) if cert.get("issuer") else {}
            return {
                "host": h,
                "port": eff_port,
                "tls_version": ver,
                "cipher": cipher[0],
                "bits": cipher[2],
                "common_name": subj.get("commonName", "?"),
                "issuer": iss.get("organizationName", iss.get("commonName", "?")),
                "not_after": cert.get("notAfter", "?"),
                "modern_tls": ver in ("TLSv1.3", "TLSv1.2"),
            }
