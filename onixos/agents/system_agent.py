"""SystemAgent - informacoes do sistema e snapshot declarativo (estilo NixOS)."""

import hashlib
import json
import os
import platform
import socket
import sys

from onixos.agents.base_agent import BaseAgent
from onixos.security.native_bridge import get_native_bridge
from onixos.security.permissions import RBAC_ROLES, SECURITY_DOMAINS
from onixos.security.vault import SecretVault


def _gb(n_bytes) -> str:
    return "%.2f GB" % (n_bytes / (1024 ** 3))


def _memory_info() -> str:
    try:
        if sys.platform.startswith("win"):
            import ctypes

            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("ullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            if not ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                raise OSError("GlobalMemoryStatusEx falhou")
            return "%s livres de %s (%d%% em uso)" % (
                _gb(stat.ullAvailPhys), _gb(stat.ullTotalPhys), stat.dwMemoryLoad
            )
        if os.path.exists("/proc/meminfo"):
            info = {}
            with open("/proc/meminfo", "r", encoding="ascii", errors="replace") as fh:
                for line in fh:
                    key, _, value = line.partition(":")
                    info[key.strip()] = int(value.strip().split()[0]) * 1024
            total = info["MemTotal"]
            avail = info.get("MemAvailable", info.get("MemFree", 0))
            return "%s livres de %s" % (_gb(avail), _gb(total))
        if sys.platform == "darwin":
            total = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
            return "total %s" % _gb(total)
        return "indisponivel (plataforma nao suportada)"
    except Exception as exc:
        return "indisponivel (%s)" % type(exc).__name__


class SystemAgent(BaseAgent):
    name = "system"
    description = "informacoes do sistema, diagnostico doctor e snapshot declarativo"
    capabilities = {
        "info",
        "state_snapshot",
        "doctor",
        "immutability_audit",
        "generations",
        "generation_create",
        "generation_diff",
        "generation_rollback",
    }

    def __init__(self, config=None, agents_ref=None, policy=None, audit_log=None):
        super().__init__(config)
        self.agents_ref = agents_ref if agents_ref is not None else {}
        self.policy = policy
        self.audit_log = audit_log

    def do_info(self) -> str:
        sys_name = getattr(self.config, "system_name", "Onix OS")
        version = getattr(self.config, "version", "?")
        dom = getattr(self.policy, "domain", getattr(self.config, "security_domain", "work"))
        role = getattr(self.policy, "role", getattr(self.config, "role", "operator"))
        dom_meta = SECURITY_DOMAINS.get(dom, SECURITY_DOMAINS["work"])
        role_meta = RBAC_ROLES.get(role, RBAC_ROLES["operator"])
        lines = [
            "Sistema : %s %s" % (sys_name, version),
            "Dominio : %s (%s)" % (dom_meta["label"], dom_meta["desc"]),
            "Papel   : %s (%s)" % (role_meta["label"], role_meta["desc"]),
            "Host    : %s" % socket.gethostname(),
            "SO      : %s %s (%s)" % (platform.system(), platform.release(), platform.version()),
            "Arquit. : %s" % platform.machine(),
            "Python  : %s" % platform.python_version(),
            "CPUs    : %s" % (os.cpu_count() or "?"),
            "Memoria : %s" % _memory_info(),
        ]
        return "\n".join(lines)

    def do_doctor(self) -> str:
        """Diagnostico profissional completo de prontidao e seguranca (onix doctor)."""
        checks = []
        py_ok = sys.version_info >= (3, 10)
        checks.append(("PASS" if py_ok else "FAIL", "Python Runtime", "Python %s (>=3.10 exigido)" % platform.python_version()))

        ag_cnt = len(self.agents_ref)
        checks.append(("PASS" if ag_cnt >= 10 else "WARN", "Agentes Zero-Trust", "%d agente(s) registrados" % ag_cnt))

        dom = getattr(self.policy, "domain", getattr(self.config, "security_domain", "work"))
        role = getattr(self.policy, "role", getattr(self.config, "role", "operator"))
        checks.append(("PASS", "RBAC & Dominio", "role=%s | domain=%s" % (role, dom)))

        if self.audit_log is not None:
            ok_a, tot_a, msg_a = self.audit_log.verify_chain()
            checks.append(("PASS" if ok_a else "FAIL", "Auditoria SHA-256", "%s (%d eventos)" % (msg_a, tot_a)))
        else:
            checks.append(("WARN", "Auditoria SHA-256", "desativada neste contexto"))

        st_nat = get_native_bridge().status()
        nat_parts = []
        if st_nat.get("c_active"):
            nat_parts.append("C11=ATIVO")
        if st_nat.get("rust_active"):
            nat_parts.append("Rust=ATIVO")
        if st_nat.get("csharp_active"):
            nat_parts.append("C#=ATIVO")
        checks.append(("PASS" if nat_parts else "WARN", "Motores Nativos FFI", ", ".join(nat_parts) if nat_parts else "modo fallback Python stdlib"))

        jail_roots = getattr(self.config, "file_jail_roots", []) if self.config else []
        checks.append(("PASS" if jail_roots else "WARN", "File Jail (--jail)", ", ".join(jail_roots) if jail_roots else "nao confinado (opcional via --jail)"))

        v_path = getattr(self.config, "vault_path", ".onix_vault.json") if self.config else ".onix_vault.json"
        v_ok, _, v_msg = SecretVault(v_path).verify_structure()
        checks.append(("PASS" if v_ok else "FAIL", "Cofre Criptografico", v_msg))

        try:
            from onixos.office.engine import FormulaEngine
            ok_off = FormulaEngine({}).evaluate_formula("=ARRED(MEDIA(10,20,30),0)") == 20
            checks.append(("PASS" if ok_off else "FAIL", "Onix Office Engine", "Writer/Calc/Slides operacional"))
        except Exception as exc:
            checks.append(("FAIL", "Onix Office Engine", str(exc)))

        passed = sum(1 for st, _, _ in checks if st == "PASS")
        failed = sum(1 for st, _, _ in checks if st == "FAIL")
        lines = [
            "============================================================",
            "  ONIX OS v%s - SYSTEM DOCTOR (DIAGNOSTICO PROFISSIONAL)" % getattr(self.config, "version", "?"),
            "============================================================",
        ]
        for st, name, detail in checks:
            lines.append("  [%-4s] %-22s : %s" % (st, name, detail))
        lines.append("------------------------------------------------------------")
        lines.append("  Resumo: %d PASS | %d WARN | %d FAIL (total=%d)" % (passed, len(checks) - passed - failed, failed, len(checks)))
        lines.append("============================================================")
        return "\n".join(lines)

    def do_state_snapshot(self) -> str:
        """Gera manifesto declarativo deterministico com hash SHA-256 (inspirado no NixOS)."""
        dom = getattr(self.policy, "domain", getattr(self.config, "security_domain", "work"))
        role = getattr(self.policy, "role", getattr(self.config, "role", "operator"))
        dom_meta = SECURITY_DOMAINS.get(dom, SECURITY_DOMAINS["work"])
        st_nat = get_native_bridge().status()
        agents_map = {}
        for name in sorted(self.agents_ref):
            agents_map[name] = sorted(getattr(self.agents_ref[name], "capabilities", set()))
        core_state = {
            "schema": "onix-state/1.1",
            "system": getattr(self.config, "system_name", "Onix OS"),
            "version": getattr(self.config, "version", "?"),
            "security_domain": dom,
            "role": role,
            "domain_readonly": bool(dom_meta["readonly"]),
            "file_jail_enabled": bool(getattr(self.config, "file_jail_roots", [])),
            "file_jail_roots": sorted(getattr(self.config, "file_jail_roots", [])),
            "policy": {
                "denied_verbs": sorted(getattr(self.policy, "denied_verbs", set())),
                "domain_denied_verbs": sorted(getattr(self.policy, "domain_denied_verbs", set())),
                "role_denied_verbs": sorted(getattr(self.policy, "role_denied_verbs", set())),
                "confirm_verbs": sorted(getattr(self.policy, "confirm_verbs", set())),
            },
            "agents": agents_map,
            "native_engines": {
                "rust_active": bool(st_nat.get("rust_active")),
                "c_sandbox_active": bool(st_nat.get("c_active")),
                "csharp_active": bool(st_nat.get("csharp_active")),
            },
        }
        canonical = json.dumps(core_state, sort_keys=True, separators=(",", ":")).encode("utf-8")
        core_state["state_sha256"] = hashlib.sha256(canonical).hexdigest()
        return json.dumps(core_state, indent=2, ensure_ascii=False)

    def _gen_dir(self) -> str:
        return getattr(self.config, "generations_dir", ".onix_generations") if self.config else ".onix_generations"

    def do_immutability_audit(self) -> str:
        from onixos.security.immutability import format_immutability_report

        return format_immutability_report(self._gen_dir())

    def do_generations(self) -> str:
        from onixos.security.immutability import GenerationStore

        st = GenerationStore(self._gen_dir())
        hist = st.list_generations()
        act = st.active_generation()
        lines = ["=== Geracoes Imutaveis Onix A/B (NixOS / Silverblue) ==="]
        if not hist:
            lines.append("  (nenhuma geracao criada ainda; use 'geracoes criar [rotulo]')")
            return "\n".join(lines)
        for item in hist[-20:]:
            mark = " [ATIVA]" if item["id"] == act else ""
            lines.append("  - %s | %s | sha256=%s | %s%s" % (
                item["id"], item["created_utc"], item["sha256"][:12], item["label"], mark
            ))
        return "\n".join(lines)

    def do_generation_create(self, label: str = "manual") -> str:
        from onixos.security.immutability import GenerationStore

        snap = json.loads(self.do_state_snapshot())
        st = GenerationStore(self._gen_dir())
        gen = st.create_generation(snap, label=label)
        return "[OK] Geracao imutavel criada: %s (sha256=%s, rotulo=%s)" % (
            gen["id"], gen["sha256"][:16], gen["label"]
        )

    def do_generation_diff(self, gen_a: str = "", gen_b: str = "") -> str:
        from onixos.security.immutability import GenerationStore

        st = GenerationStore(self._gen_dir())
        if not gen_a or not gen_b:
            hist = st.list_generations()
            if len(hist) < 2:
                return "[INFO] Sao necessarias pelo menos 2 geracoes para comparar."
            gen_a = hist[-2]["id"]
            gen_b = hist[-1]["id"]
        try:
            diff = st.diff_generations(gen_a, gen_b)
        except Exception as exc:
            return "[ERRO] %s" % exc
        lines = ["Diff entre %s -> %s (%d chave(s) alteradas):" % (diff["from"], diff["to"], diff["changed_keys"])]
        for ch in diff["changes"][:20]:
            lines.append("  * %s: %s -> %s" % (ch["key"], str(ch["from"])[:40], str(ch["to"])[:40]))
        return "\n".join(lines)

    def do_generation_rollback(self, gen_id: str = "") -> str:
        from onixos.security.immutability import GenerationStore

        st = GenerationStore(self._gen_dir())
        if not gen_id:
            return "[ERRO] informe o id da geracao (ex.: gen-0001)"
        try:
            res = st.rollback_to(gen_id)
        except Exception as exc:
            return "[ERRO] %s" % exc
        return "[OK] Rollback verificado concluido: %s -> %s (sha256=%s)" % (
            res["previous"] or "nenhuma", res["active"], res["sha256"][:16]
        )
