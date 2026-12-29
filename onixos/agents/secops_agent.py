"""SecOpsAgent - 13o agente fechado Zero-Trust (Suite Kali Linux Defensiva & DFIR)."""

import os

from onixos.agents.base_agent import BaseAgent
from onixos.security.kali_suite import (
    forensic_file_triage,
    format_kali_status,
    hash_identify,
    http_headers_audit,
    local_port_audit,
    tls_cert_audit,
)
from onixos.security.permissions import check_file_jail


class SecOpsAgent(BaseAgent):
    name = "secops"
    description = "compatibilidade Kali Linux, triagem DFIR, auditoria TLS/HTTP, hashid e portas locais"
    capabilities = {
        "kali_status",
        "file_triage",
        "hash_id",
        "local_ports",
        "http_audit",
        "tls_audit",
        "yara_scan",
    }

    def do_kali_status(self) -> str:
        return format_kali_status()

    def do_hash_id(self, sample: str = "") -> str:
        res = hash_identify(sample)
        return (
            "=== Identificador de Hash (estilo Kali hashid) ===\n"
            "  Comprimento : %d caractere(s)\n"
            "  Entropia    : %.3f bits/byte\n"
            "  Possiveis   : %s"
            % (res["sample_len"], res["entropy"], ", ".join(res["matches"]))
        )

    def do_file_triage(self, path: str = "") -> str:
        target = os.path.abspath(os.path.expanduser(str(path or "")))
        jerr = check_file_jail(self.config, target)
        if jerr:
            return jerr
        try:
            r = forensic_file_triage(target)
        except Exception as exc:
            return "[ERRO] %s" % exc
        lines = [
            "=== Triagem Forense DFIR (Onix / Kali Suite) ===",
            "  Arquivo  : %s (%d bytes%s)" % (r["path"], r["size"], ", truncado" if r["truncated"] else ""),
            "  Tipo/Mag : %s" % r["magic"],
            "  MD5      : %s" % r["md5"],
            "  SHA-1    : %s" % r["sha1"],
            "  SHA-256  : %s" % r["sha256"],
            "  Entropia : %.3f / 8.000" % r["entropy"],
            "  IOCs     : %d URL(s) | %d IP(s)" % (len(r["urls"]), len(r["ips"])),
        ]
        for u in r["urls"][:5]:
            lines.append("    [URL] %s" % u)
        for ip in r["ips"][:5]:
            lines.append("    [IP]  %s" % ip)
        if r["risk_notes"]:
            for note in r["risk_notes"]:
                lines.append("  [ALERTA] %s" % note)
        else:
            lines.append("  [OK] Nenhum indicador de packing ou Trojan Source detectado.")
        return "\n".join(lines)

    def do_local_ports(self, host: str = "127.0.0.1") -> str:
        try:
            r = local_port_audit(host=host)
        except PermissionError as exc:
            return "[NEGADO] %s" % exc
        ports_str = ", ".join(str(p) for p in r["open_ports"]) if r["open_ports"] else "nenhuma porta comum aberta"
        return (
            "=== Auditoria Local de Portas Loopback (Zero-Trust) ===\n"
            "  Alvo (loopback) : %s (%d portas verificadas)\n"
            "  Abertas         : %s"
            % (r["host"], r["scanned"], ports_str)
        )

    def do_http_audit(self, url: str = "") -> str:
        if not str(url or "").strip():
            return "[ERRO] informe uma URL (ex.: kali http http://127.0.0.1:8787)"
        try:
            r = http_headers_audit(url)
        except Exception as exc:
            return "[ERRO] falha ao auditar HTTP (%s: %s)" % (type(exc).__name__, exc)
        lines = [
            "=== Auditoria de Cabecalhos HTTP de Seguranca ===",
            "  URL / Status : %s (HTTP %s) | Score: %d%%" % (r["url"], r["status"], r["score_pct"]),
            "  Presentes    : %s" % (", ".join(k for k, _ in r["present"]) if r["present"] else "nenhum"),
            "  Ausentes     : %s" % (", ".join(r["missing"]) if r["missing"] else "nenhum (excelente)"),
        ]
        if r["banner_leaks"]:
            lines.append("  [AVISO] Vazamento de banner: %s" % ", ".join("%s=%s" % (k, v) for k, v in r["banner_leaks"].items()))
        return "\n".join(lines)

    def do_tls_audit(self, host: str = "", port: int = 443) -> str:
        if not str(host or "").strip():
            return "[ERRO] informe um host TLS (ex.: kali tls example.com)"
        try:
            r = tls_cert_audit(host, port=int(port or 443))
        except Exception as exc:
            return "[ERRO] falha ao auditar TLS (%s: %s)" % (type(exc).__name__, exc)
        return (
            "=== Auditoria TLS/SSL & Certificado X.509 ===\n"
            "  Host / Porta : %s:%d\n"
            "  Protocolo    : %s (%s)\n"
            "  Cifra        : %s (%s bits)\n"
            "  CN / Emissor : %s | %s\n"
            "  Valido ate   : %s"
            % (
                r["host"],
                r["port"],
                r["tls_version"],
                "MODERNO" if r["modern_tls"] else "LEGADO/RISCO",
                r["cipher"],
                r["bits"],
                r["common_name"],
                r["issuer"],
                r["not_after"],
            )
        )

    def do_yara_scan(self, path: str = "") -> str:
        """Escaneia arquivo contra assinaturas defensivas estilo YARA-X sob File Jail."""
        from onixos.core.toolchain_ecosystem import yara_scan_file

        target = os.path.abspath(os.path.expanduser(str(path or "")))
        jerr = check_file_jail(self.config, target)
        if jerr:
            return jerr
        res = yara_scan_file(target)
        if not res["ok"]:
            return "[ERRO] %s" % res.get("error", "falha YARA")
        status = "[OK] LIMPO (0 regras acionadas)" if res["clean"] else "[ALERTA] %d regra(s): %s" % (len(res["matches"]), ", ".join(res["matches"]))
        return (
            "=== Varredura Defensiva YARA-X (%s) ===\n"
            "  Arquivo : %s (%d bytes)\n"
            "  Status  : %s"
            % (res["engine"], res["file"], res["size"], status)
        )
