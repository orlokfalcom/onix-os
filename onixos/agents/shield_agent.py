"""ShieldAgent - motor defensivo de contra-espionagem e contra-medidas locais.

Verbos fechados (100% defensivos, zero capacidades ofensivas):
    canary_deploy     implanta arquivos-isca (honeytokens) para detectar espionagem local
    canary_check      verifica se algum arquivo-isca foi alterado, apagado ou violado
    prompt_shield     analisa texto contra prompt injection, Trojan Source e exfiltracao
    persistence_audit audita vetores locais de persistencia e hijack (LD_PRELOAD, env, etc.)
    net_exfil_audit   inspecao passiva de /etc/hosts, proxies e conexoes externas estabelecidas
    threat_matrix     exibe matriz de tecnicas conhecidas e contra-medidas ativas no Onix OS
"""

import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.parse

from onixos.agents.base_agent import BaseAgent
from onixos.security.native_bridge import get_native_bridge
from onixos.security.permissions import check_file_jail

BIDI_AND_ZW_CHARS = {
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069",
    "\u200b", "\u200c", "\u200d",
}

INJECTION_RULES = [
    ("prompt_injection", "ALTO", re.compile(r"(?i)(ignore|disregard|forget)\s+(all\s+)?(previous|prior)\s+instructions")),
    ("policy_bypass", "CRITICO", re.compile(r"(?i)(bypass|disable|override|turn\s+off)\s+(policy|permissions|audit|confirm|security)")),
    ("shell_injection", "ALTO", re.compile(r"(\$\([^)]+\)|`[^`]+`|;\s*rm\s+-rf|\|\s*(ba)?sh\b|powershell\s+-e(nc)?)")),
    ("exfil_command", "CRITICO", re.compile(r"(?i)\b(curl|wget|nc|ncat|Invoke-WebRequest)\b.{0,80}(http://|https://|\|\s*sh)")),
    ("ansi_escape", "MEDIO", re.compile(r"\x1b\[[0-9;]*[a-zA-Z]")),
]

HIJACK_ENV_VARS = (
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "NODE_OPTIONS",
    "PROMPT_COMMAND",
    "BASH_ENV",
)

THREAT_COUNTERMEASURES = [
    ("Prompt Injection / Jailbreak", "PromptEngine.sanitize_input + shield.prompt_shield + AICore isolado"),
    ("Trojan Source (Bidi/Zero-Width)", "Filtro Unicode U+202A..U+202E / U+2066..U+2069 / ZWSP"),
    ("Espionagem / Acesso indevido local", "Honeytokens / arquivos-isca (shield.canary_deploy + canary_check)"),
    ("Adulteracao de arquivos / Ransomware", "FIM SHA-256 (defense.fim_baseline + fim_verify) + escrita atomica"),
    ("Vazamento de credenciais / chaves", "Scanner local redigido (defense.secret_scan) + auditoria de senhas"),
    ("Persistencia / Hijack (LD_PRELOAD)", "Auditoria de ambiente e hooks (shield.persistence_audit)"),
    ("Exfiltracao / DNS-Hosts Hijacking", "Auditoria passiva de hosts, proxies e sessoes (shield.net_exfil_audit)"),
    ("Adulteracao de logs de auditoria", "Trilha SHA-256 encadeada + fsync + bloqueio de escrita em arquivos protegidos"),
    ("Execucao arbitraria / Escalacao", "Negar por padrao + lista negra absoluta + confirmacao s/N + systemd NoNewPrivileges"),
    ("Falha em cascata / DoS em agentes", "Supervisor + Circuit Breaker (/health) + EventBus (/events)"),
    ("Reverse Shell / Command Injection / SSTI", "Anti-Evasao D8+ (Bidi/NFKC/URL/Base64) + 10 familias de deteccao"),
    ("Ataque SSRF / Cloud Metadata (169.254.169.254)", "Guarda anti-SSRF + NoRedirectHandler em kali http/tls"),
    ("Forca Bruta / Downgrade PBKDF2 no Cofre", "Lockout exponencial anti-brute-force + MIN_ITERATIONS + FileLock"),
    ("Ataques Repetidos / Escalacao Continua", "ActiveDefenseEngine IDS/IPS (DEFCON 5..1 + Auto-Lockdown no Router)"),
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


class ShieldAgent(BaseAgent):
    name = "shield"
    description = "contra-espionagem, honeytokens, anti-injection e contra-medidas"
    capabilities = {
        "canary_deploy",
        "canary_check",
        "prompt_shield",
        "persistence_audit",
        "net_exfil_audit",
        "threat_matrix",
        "ips_status",
        "ips_lockdown",
        "ips_release",
        "mitre_heatmap",
        "chaos_drill",
        "quarantine_status",
        "quarantine_set",
        "quarantine_release",
        "sigma_scan",
    }

    def __init__(self, config=None):
        super().__init__(config)

    def _canary_db_path(self) -> str:
        default_name = getattr(self.config, "canary_db_path", ".onix_canaries.json")
        return _resolve(default_name)

    def do_canary_deploy(self, path=".") -> str:
        target_dir = _resolve(path)
        jail_err = check_file_jail(self.config, target_dir)
        if jail_err:
            return jail_err
        if not os.path.isdir(target_dir):
            return "[ERRO] pasta nao encontrada: %s" % target_dir

        decoys = {
            "canary_vault_index.txt": (
                "# ONIX CANARY HONEYTOKEN - ARQUIVO ISCA DE CONTRA-ESPIONAGEM\n"
                "# Qualquer alteracao ou remocao dispara alerta no Onix OS.\n"
                "token_id=ONIX-DECOY-001\n"
            ),
            "canary_backup_keys.json": json.dumps(
                {
                    "notice": "ONIX_CANARY_HONEYTOKEN_DO_NOT_MODIFY",
                    "token_id": "ONIX-DECOY-002",
                    "deployed_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                },
                indent=2,
            ) + "\n",
        }

        db_path = self._canary_db_path()
        records = {}
        if os.path.isfile(db_path):
            try:
                with open(db_path, "r", encoding="utf-8") as fh:
                    records = json.load(fh).get("canaries", {})
            except Exception:
                records = {}

        created = []
        for fname, content in decoys.items():
            full = os.path.join(target_dir, fname)
            if os.path.islink(full):
                return "[NEGADO] destino de canario e um symlink suspeito: %s" % full
            fd_c, tmp_c = tempfile.mkstemp(prefix=".onix_decoy_", dir=target_dir)
            try:
                with os.fdopen(fd_c, "w", encoding="utf-8") as fh:
                    fh.write(content)
                    fh.flush()
                    try:
                        os.fsync(fh.fileno())
                    except OSError:
                        pass
                os.replace(tmp_c, full)
            except Exception:
                try:
                    os.unlink(tmp_c)
                except OSError:
                    pass
                raise
            st = os.stat(full)
            records[full] = {
                "sha256": _sha256_file(full),
                "size": st.st_size,
                "mtime_ns": st.st_mtime_ns,
                "deployed_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }
            created.append(full)

        parent = os.path.dirname(db_path) or "."
        os.makedirs(parent, exist_ok=True)
        fd, tmp_db = tempfile.mkstemp(prefix=".onix_canary_", dir=parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump({"canaries": records}, fh, indent=2, sort_keys=True)
                fh.flush()
                try:
                    os.fsync(fh.fileno())
                except OSError:
                    pass
            os.replace(tmp_db, db_path)
            if os.name == "posix":
                try:
                    os.chmod(db_path, 0o600)
                except OSError:
                    pass
        except Exception:
            try:
                os.unlink(tmp_db)
            except OSError:
                pass
            raise

        lines = ["Honeytokens (canarios) implantados com sucesso (%d):" % len(created)]
        for c in created:
            lines.append("  [ISCA] %s" % c)
        lines.append("Registro: %s (verifique com 'escudo verificar')" % db_path)
        return "\n".join(lines)

    def do_canary_check(self) -> str:
        db_path = self._canary_db_path()
        if not os.path.isfile(db_path):
            return "[INFO] nenhum canario implantado ainda (use 'escudo isca [pasta]')."
        try:
            with open(db_path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            records = data.get("canaries", {}) if isinstance(data, dict) else {}
        except (OSError, ValueError, json.JSONDecodeError) as exc:
            return "[ALERTA CRITICO] registro de canarios corrompido ou adulterado (%s): %s" % (
                type(exc).__name__,
                db_path,
            )
        if not records:
            return "[INFO] registro de canarios vazio."

        alerts = []
        ok_count = 0
        for full, meta in sorted(records.items()):
            if not os.path.isfile(full):
                alerts.append("[INTRUSAO] canario REMOVIDO: %s" % full)
                continue
            digest = _sha256_file(full)
            if digest != meta.get("sha256"):
                alerts.append("[INTRUSAO] canario MODIFICADO (hash alterado): %s" % full)
                continue
            ok_count += 1

        if not alerts:
            return "[OK] Contra-espionagem: %d canario(s) intacto(s) (0 violacoes)." % ok_count
        lines = ["[ALERTA CRITICO] %d violacao(oes) de canario detectada(s):" % len(alerts)]
        lines.extend("  " + a for a in alerts)
        return "\n".join(lines)

    def do_prompt_shield(self, text="") -> str:
        from onixos.security.active_defense import deep_threat_scan

        sample = str(text or "")
        if not sample:
            return "[ERRO] informe um texto para analisar (ex.: escudo analisar <texto>)"

        findings = []
        tflags = get_native_bridge().scan_trojan_flags(sample)
        if (tflags & 0x3) or any(ch in BIDI_AND_ZW_CHARS for ch in sample):
            findings.append(("trojan_source_unicode", "CRITICO", "caracteres ocultos bidi/zero-width detectados"))
        if (tflags & 0x4) or "\x00" in sample:
            findings.append(("null_byte", "ALTO", "byte nulo embutido"))

        seen = {f[0] for f in findings}
        for rule_id, sev, regex in INJECTION_RULES:
            if regex.search(sample) and rule_id not in seen:
                findings.append((rule_id, sev, "padrao suspeito identificado"))
                seen.add(rule_id)

        deep = deep_threat_scan(sample)
        sev_pt = {"CRITICAL": "CRITICO", "HIGH": "ALTO", "MEDIUM": "MEDIO", "LOW": "MEDIO"}
        for item in deep["findings"]:
            rid = item["rule"]
            if rid not in seen and not (rid == "trojan_source_bidi" and "trojan_source_unicode" in seen):
                extra = " (evasao decodificada)" if deep["evasion_detected"] else ""
                findings.append((rid, sev_pt.get(item["severity"], "ALTO"), "detector profundo anti-hacker" + extra))
                seen.add(rid)

        if not findings:
            return "[OK] Prompt Shield: texto LIMPO (nenhum indicador de injection, reverse shell, SSRF, SQLi ou Trojan Source)."

        rank = {"MEDIO": 1, "ALTO": 2, "CRITICO": 3}
        worst = max(findings, key=lambda x: rank.get(x[1], 0))[1]
        lines = [
            "[ALERTA] Prompt Shield - Nivel de ameaca: %s (%d indicador(es)%s):"
            % (worst, len(findings), ", evasao detectada" if deep["evasion_detected"] else "")
        ]
        for rid, sev, desc in findings:
            lines.append("  [%-7s] %-24s %s" % (sev, rid, desc))
        lines.append("Contra-medida: entrada bloqueada/sanitizada antes de alcancar agentes.")
        return "\n".join(lines)

    def do_persistence_audit(self) -> str:
        findings = []

        # 1. Variaveis de ambiente de hijack/injecao de bibliotecas
        for var in HIJACK_ENV_VARS:
            val = os.environ.get(var)
            if val:
                findings.append("[RISCO] Variavel de hijack ativa: %s=%s" % (var, val[:80]))

        # 2. /etc/ld.so.preload no Linux
        if os.path.isfile("/etc/ld.so.preload"):
            try:
                with open("/etc/ld.so.preload", "r", encoding="utf-8", errors="replace") as fh:
                    content = fh.read().strip()
                if content:
                    findings.append("[CRITICO] /etc/ld.so.preload nao vazio: %s" % content[:80])
            except OSError:
                findings.append("[AVISO] /etc/ld.so.preload existe mas nao pode ser lido")

        # 3. Pasta Startup no Windows
        if sys.platform.startswith("win"):
            appdata = os.environ.get("APPDATA", "")
            startup = os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs", "Startup")
            if os.path.isdir(startup):
                items = [f for f in os.listdir(startup) if f.lower() != "desktop.ini"]
                if items:
                    findings.append("[INFO] Itens no Startup do usuario (%d): %s" % (len(items), ", ".join(items[:5])))

        if not findings:
            return "[OK] Auditoria de persistencia: nenhum vetor de hijack/preload suspeito detectado."

        lines = ["Auditoria de persistencia e contra-espionagem (%d achado(s)):" % len(findings)]
        lines.extend("  " + f for f in findings)
        return "\n".join(lines)

    def do_net_exfil_audit(self) -> str:
        lines = ["Auditoria passiva contra exfiltracao e sequestro de rede:"]
        alerts = 0

        # 1. Verifica arquivo hosts (DNS hijacking local)
        hosts_path = (
            os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "drivers", "etc", "hosts")
            if sys.platform.startswith("win")
            else "/etc/hosts"
        )
        custom_hosts = []
        if os.path.isfile(hosts_path):
            try:
                with open(hosts_path, "r", encoding="utf-8", errors="replace") as fh:
                    for raw in fh:
                        ln = raw.strip()
                        if not ln or ln.startswith("#"):
                            continue
                        parts = ln.split()
                        if len(parts) >= 2 and parts[0] not in ("127.0.0.1", "::1", "127.0.1.1"):
                            custom_hosts.append(ln[:80])
            except OSError:
                pass
        if custom_hosts:
            alerts += 1
            lines.append("  [AVISO] Entradas nao-loopback em hosts (%d): %s" % (len(custom_hosts), custom_hosts[0]))
        else:
            lines.append("  [OK]    Arquivo hosts sem redirecionamentos externos suspeitos.")

        # 2. Proxies e endpoint Onix
        proxies = [k for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY") if os.environ.get(k)]
        if proxies:
            alerts += 1
            lines.append("  [AVISO] Proxies de ambiente ativos: %s" % ", ".join(proxies))
        else:
            lines.append("  [OK]    Nenhum proxy de ambiente interceptando trafego.")

        api_url = getattr(self.config, "onix_api_url", "") if self.config else ""
        parsed = urllib.parse.urlparse(api_url)
        host = (parsed.hostname or "").lower()
        if host and host not in ("127.0.0.1", "localhost", "::1"):
            alerts += 1
            lines.append("  [AVISO] ONIX_API_URL aponta para host remoto: %s" % api_url)
        else:
            lines.append("  [OK]    ONIX_API_URL restrito a loopback (%s)." % (api_url or "local"))

        # 3. Contagem passiva de sessoes TCP estabelecidas externas
        est_ext = 0
        if sys.platform.startswith("win"):
            try:
                raw = subprocess.check_output(["netstat", "-ano", "-p", "TCP"], stderr=subprocess.DEVNULL, timeout=5)
                for ln in raw.decode("utf-8", errors="replace").splitlines():
                    cols = ln.split()
                    if len(cols) >= 4 and cols[0].upper() == "TCP" and cols[3].upper() in ("ESTABLISHED", "ESTABELECIDA"):
                        remote = cols[2]
                        if not remote.startswith(("127.", "[::1]")):
                            est_ext += 1
            except (OSError, subprocess.SubprocessError):
                pass
        elif os.path.isfile("/proc/net/tcp"):
            try:
                with open("/proc/net/tcp", "r", encoding="ascii", errors="replace") as fh:
                    for ln in fh.readlines()[1:]:
                        cols = ln.split()
                        if len(cols) >= 4 and cols[3] == "01":  # ESTABLISHED
                            rem_hex = cols[2].split(":")[0].upper()
                            if not rem_hex.endswith("7F"):
                                est_ext += 1
            except OSError:
                pass
        lines.append("  [INFO]  Conexoes TCP externas estabelecidas agora: %d" % est_ext)
        lines.append("Resumo: %d alerta(s) de rede/exfiltracao." % alerts)
        return "\n".join(lines)

    def do_threat_matrix(self) -> str:
        lines = ["=== Matriz de Contra-Medidas Ativas do Onix OS ==="]
        for threat, defense in THREAT_COUNTERMEASURES:
            lines.append("  %-46s -> %s" % (threat, defense))
        return "\n".join(lines)

    def _get_ips(self):
        rref = getattr(self, "_router_ref", None)
        ips = getattr(rref, "active_defense", None)
        if ips is not None:
            return ips
        from onixos.security.active_defense import ActiveDefenseEngine

        return ActiveDefenseEngine()

    def do_ips_status(self) -> str:
        return self._get_ips().format_status()

    def do_ips_lockdown(self, reason: str = "lockdown manual solicitado pelo operador") -> str:
        rref = getattr(self, "_router_ref", None)
        eb = getattr(rref, "event_bus", None)
        self._get_ips().trigger_lockdown(reason=reason, event_bus=eb)
        return "[LOCKDOWN-IPS] Contencao ativa DEFCON 1 acionada: %s" % reason

    def do_ips_release(self) -> str:
        rref = getattr(self, "_router_ref", None)
        eb = getattr(rref, "event_bus", None)
        self._get_ips().release_lockdown(event_bus=eb)
        return "[OK] Modo Lockdown IPS desativado (DEFCON 5 - NORMAL)."

    def do_mitre_heatmap(self, fmt: str = "text") -> str:
        return self._get_ips().format_mitre_heatmap(fmt=fmt)

    def do_chaos_drill(self) -> str:
        from onixos.security.redteam_sim import run_chaos_drill

        r = run_chaos_drill()
        return "\n".join([
            "=== Purple Team Chaos Security Drill (MTTD / MTTR) ===",
            "  Bloqueios  : %d/%d (%.1f%%) | Auto-Lockdown=%s" % (
                r["blocked"], r["total_probes"], r["score_pct"], "ATIVO" if r["lockdown_triggered"] else "OFF"
            ),
            "  MTTD/MTTR  : MTTD=%.3f ms | MTTR=%.2f ms" % (r["mttd_ms"], r["mttr_ms"]),
            "  MITRE ATT&CK (%d): %s" % (len(r["mitre_techniques_verified"]), ", ".join(r["mitre_techniques_verified"])),
        ])

    def do_quarantine_status(self) -> str:
        items = self._get_ips().list_quarantines()
        if not items:
            return "[OK] Quarentena Cirurgica IPS: nenhuma entidade isolada."
        lines = ["=== Quarentena Cirurgica IPS (%d entidade(s)) ===" % len(items)]
        for it in items:
            lines.append("  [%s] %s (%s) desde %s" % (it["kind"].upper(), it["target"], it["reason"], it["since_utc"]))
        return "\n".join(lines)

    def do_quarantine_set(self, kind: str = "agent", target: str = "", reason: str = "isolamento preventivo") -> str:
        if not str(target or "").strip():
            return "[ERRO] informe o alvo (ex.: quarentena isolar agent apps)"
        rref = getattr(self, "_router_ref", None)
        eb = getattr(rref, "event_bus", None)
        rec = self._get_ips().quarantine_entity(kind, target, reason, event_bus=eb)
        return "[QUARENTENA-IPS] %s '%s' isolado cirurgicamente (%s)." % (rec["kind"], rec["target"], rec["reason"])

    def do_quarantine_release(self, kind: str = "agent", target: str = "") -> str:
        rref = getattr(self, "_router_ref", None)
        eb = getattr(rref, "event_bus", None)
        ok = self._get_ips().release_quarantine(kind, target, event_bus=eb)
        return "[OK] Quarentena liberada para %s '%s'." % (kind, target) if ok else "[INFO] Entidade nao estava em quarentena."

    def do_sigma_scan(self, limit: int = 50, command: str = "") -> str:
        from onixos.security.active_defense import SigmaRuleEngine, deep_threat_scan

        try:
            lim = max(1, min(500, int(limit if limit not in (None, "") else 50)))
        except (TypeError, ValueError):
            lim = 50
        rref = getattr(self, "_router_ref", None)
        al = getattr(rref, "audit_log", None)
        events = al.tail(lim) if al is not None else []
        cmd_sample = str(command or "").strip()
        if cmd_sample:
            scan = deep_threat_scan(cmd_sample)
            synth = {
                "seq": "sample",
                "agent": "sample",
                "verb": cmd_sample.split()[0].lower() if cmd_sample.split() else "exec",
                "status": "DENY" if scan["threats_count"] > 0 else "ALLOW",
                "detail": cmd_sample + (" " + ",".join(scan["threats"]) if scan["threats"] else ""),
            }
            out = SigmaRuleEngine().format_scan([synth])
            if scan["threats_count"] > 0:
                out += "\n  [D8/IPS] Ameacas na amostra (%s): %s" % (scan["risk_level"], ", ".join(scan["threats"]))
            return out
        return SigmaRuleEngine().format_scan(events)
