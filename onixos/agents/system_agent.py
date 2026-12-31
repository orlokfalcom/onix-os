"""SystemAgent - informacoes do sistema e snapshot declarativo (estilo NixOS)."""

import hashlib
import json
import os
import platform
import shutil
import socket
import sys

from onixos.agents.base_agent import BaseAgent
from onixos.security.native_bridge import get_native_bridge
from onixos.security.permissions import RBAC_ROLES, SECURITY_DOMAINS
from onixos.security.vault import SecretVault


def _gb(n_bytes) -> str:
    return "%.2f GB" % (float(n_bytes) / (1024.0 ** 3))


def _ascii_bar(pct: int, width: int = 20) -> str:
    p = max(0, min(100, int(pct)))
    filled = int(round((p / 100.0) * width))
    return "[" + ("#" * filled) + ("-" * (width - filled)) + "]"


def get_memory_stats() -> dict:
    """Coleta estatisticas reais de Memoria RAM e Swap no Windows, Linux/WSL2 e macOS."""
    res = {
        "ok": False,
        "total_bytes": 0,
        "avail_bytes": 0,
        "used_bytes": 0,
        "pct": 0,
        "swap_total_bytes": 0,
        "swap_used_bytes": 0,
        "swap_pct": 0,
    }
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
            total = int(stat.ullTotalPhys)
            avail = int(stat.ullAvailPhys)
            used = max(0, total - avail)
            pct = int(stat.dwMemoryLoad) if total else 0
            pf_tot = max(0, int(stat.ullTotalPageFile) - total)
            pf_avail = max(0, int(stat.ullAvailPageFile) - avail)
            pf_used = max(0, pf_tot - pf_avail) if pf_tot else 0
            res.update({
                "ok": True,
                "total_bytes": total,
                "avail_bytes": avail,
                "used_bytes": used,
                "pct": pct,
                "swap_total_bytes": pf_tot,
                "swap_used_bytes": pf_used,
                "swap_pct": int(round((pf_used / float(pf_tot)) * 100.0)) if pf_tot else 0,
            })
            return res

        if os.path.exists("/proc/meminfo"):
            info = {}
            with open("/proc/meminfo", "r", encoding="ascii", errors="replace") as fh:
                for line in fh:
                    key, _, value = line.partition(":")
                    parts = value.strip().split()
                    if parts and parts[0].isdigit():
                        info[key.strip()] = int(parts[0]) * 1024
            total = int(info.get("MemTotal", 0))
            if "MemAvailable" in info:
                avail = int(info["MemAvailable"])
            else:
                avail = int(info.get("MemFree", 0)) + int(info.get("Buffers", 0)) + int(info.get("Cached", 0))
            avail = min(total, max(0, avail))
            used = max(0, total - avail)
            pct = int(round((used / float(total)) * 100.0)) if total else 0
            sw_tot = int(info.get("SwapTotal", 0))
            sw_free = int(info.get("SwapFree", 0))
            sw_used = max(0, sw_tot - sw_free)
            sw_pct = int(round((sw_used / float(sw_tot)) * 100.0)) if sw_tot else 0
            res.update({
                "ok": total > 0,
                "total_bytes": total,
                "avail_bytes": avail,
                "used_bytes": used,
                "pct": pct,
                "swap_total_bytes": sw_tot,
                "swap_used_bytes": sw_used,
                "swap_pct": sw_pct,
            })
            return res

        if sys.platform == "darwin":
            total = int(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES"))
            res.update({"ok": total > 0, "total_bytes": total})
            return res
    except Exception:
        pass
    return res


def get_disk_stats(path: str = "") -> dict:
    """Coleta estatisticas reais de uso de disco para `path` (padrao: diretorio atual/raiz)."""
    target = path or os.getcwd()
    if not os.path.exists(target):
        target = "/" if os.name == "posix" else os.path.expanduser("~")
    try:
        u = shutil.disk_usage(target)
        pct = int(round((u.used / float(u.total)) * 100.0)) if u.total else 0
        return {
            "ok": True,
            "path": target,
            "total_bytes": int(u.total),
            "used_bytes": int(u.used),
            "free_bytes": int(u.free),
            "pct": pct,
        }
    except OSError:
        return {"ok": False, "path": target, "total_bytes": 0, "used_bytes": 0, "free_bytes": 0, "pct": 0}


def list_mounted_disks() -> list:
    """Lista volumes/particoes reais montadas com capacidade, uso e espaco livre."""
    disks = []
    seen = set()
    if sys.platform.startswith("linux") and os.path.isfile("/proc/mounts"):
        ignore_fs = {"proc", "sysfs", "tmpfs", "devtmpfs", "devpts", "cgroup", "cgroup2", "mqueue", "hugetlbfs", "debugfs", "tracefs", "securityfs", "pstore", "autofs", "fusectl", "overlay", "nsfs", "squashfs"}
        try:
            with open("/proc/mounts", "r", encoding="utf-8", errors="replace") as fh:
                for ln in fh:
                    parts = ln.split()
                    if len(parts) < 3:
                        continue
                    dev, mp, fstype = parts[0], parts[1].replace("\\040", " "), parts[2]
                    if fstype in ignore_fs or mp in seen:
                        continue
                    if not (mp == "/" or mp.startswith(("/home", "/var", "/opt", "/mnt/"))):
                        continue
                    st = get_disk_stats(mp)
                    if st["ok"] and st["total_bytes"] > 0:
                        seen.add(mp)
                        st["device"] = dev
                        st["fstype"] = fstype
                        disks.append(st)
        except OSError:
            pass
    elif sys.platform.startswith("win"):
        import string

        for letter in string.ascii_uppercase:
            root = "%s:\\" % letter
            if os.path.isdir(root):
                st = get_disk_stats(root)
                if st["ok"] and st["total_bytes"] > 0:
                    st["device"] = root
                    st["fstype"] = "Win32"
                    disks.append(st)
    if not disks:
        st = get_disk_stats()
        if st["ok"]:
            st["device"] = st["path"]
            st["fstype"] = platform.system()
            disks.append(st)
    return disks[:12]


def _memory_info() -> str:
    st = get_memory_stats()
    if not st["ok"]:
        return "indisponivel"
    if st["used_bytes"] > 0 or st["avail_bytes"] > 0:
        return "%s usados / %s livres de %s (%d%% em uso)" % (
            _gb(st["used_bytes"]), _gb(st["avail_bytes"]), _gb(st["total_bytes"]), st["pct"]
        )
    return "total %s" % _gb(st["total_bytes"])


def _disk_info(path: str = "") -> str:
    st = get_disk_stats(path)
    if not st["ok"]:
        return "indisponivel"
    return "%s usados / %s livres de %s (%d%% em uso) [%s]" % (
        _gb(st["used_bytes"]), _gb(st["free_bytes"]), _gb(st["total_bytes"]), st["pct"], st["path"]
    )


class SystemAgent(BaseAgent):
    name = "system"
    description = "informacoes do sistema, diagnostico doctor e snapshot declarativo"
    capabilities = {
        "info",
        "memory_disk",
        "state_snapshot",
        "doctor",
        "immutability_audit",
        "generations",
        "generation_create",
        "generation_diff",
        "generation_rollback",
        "ignition_template",
        "smf_status",
        "dtrace_summary",
        "unix_audit",
        "brain_status",
        "hub_status",
        "watchdog",
        "ecosystem_status",
        "platform_compat",
        "nu_table",
        "voice_d7",
        "timeline",
        "time_rollback",
        "time_replay",
        "time_diff",
        "time_proof",
        "time_replay_matrix",
        "time_burst_rollback",
        "time_merkle",
        "branch_list",
        "branch_create",
        "branch_stage",
        "branch_merge",
        "branch_discard",
        "plugin_status",
        "policy_rules",
        "a2a_card",
        "pqc_status",
        "slsa_attest",
        "sandbox_status",
        "hw_security",
        "formal_verify",
        "llm_bridge",
        "p2p_sync_status",
        "amnesic_status",
        "v7_status",
        "v7_think",
        "v7_ledger_verify",
        "v7_budget",
        "sre_preflight",
        "sre_backup",
        "sre_verify_backup",
        "sre_metrics",
        "mcp_status",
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
            "Disco   : %s" % _disk_info(getattr(self.config, "workdir", "") if self.config else ""),
        ]
        mst = get_memory_stats()
        if mst["ok"] and mst["swap_total_bytes"] > 0:
            lines.append(
                "Swap    : %s usados de %s (%d%% em uso)"
                % (_gb(mst["swap_used_bytes"]), _gb(mst["swap_total_bytes"]), mst["swap_pct"])
            )
        return "\n".join(lines)

    def do_memory_disk(self) -> str:
        """Relatorio detalhado em tempo real de Memoria RAM, Swap e Discos/Volumes."""
        mst = get_memory_stats()
        lines = ["=== Leitura de Memoria RAM & Armazenamento em Disco ==="]
        if mst["ok"]:
            lines.append(
                "  RAM  : %s %3d%%  (%s usados / %s livres / %s total)"
                % (_ascii_bar(mst["pct"]), mst["pct"], _gb(mst["used_bytes"]), _gb(mst["avail_bytes"]), _gb(mst["total_bytes"]))
            )
            if mst["swap_total_bytes"] > 0:
                lines.append(
                    "  Swap : %s %3d%%  (%s usados / %s total)"
                    % (_ascii_bar(mst["swap_pct"]), mst["swap_pct"], _gb(mst["swap_used_bytes"]), _gb(mst["swap_total_bytes"]))
                )
        else:
            lines.append("  RAM  : indisponivel nesta plataforma")
        lines.append("")
        lines.append("  Discos / Volumes Montados:")
        for d in list_mounted_disks():
            lines.append(
                "    %-12s %s %3d%%  (%s usados / %s livres / %s total) [%s]"
                % (d["path"][:12], _ascii_bar(d["pct"]), d["pct"], _gb(d["used_bytes"]), _gb(d["free_bytes"]), _gb(d["total_bytes"]), d.get("fstype", "?"))
            )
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

        # Pilar 9: NetBSD Veriexec / Darwin SSV (Integridade de Execucao SHA-256)
        try:
            from onixos.security.veriexec import VeriexecEngine

            root_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
            ve = VeriexecEngine(strict_level=2)
            ve.enroll_directory(root_dir, max_files=250)
            vres = ve.audit_all()
            checks.append((
                "PASS" if vres["ok"] and vres["total"] > 0 else "FAIL",
                "Veriexec / SSV SHA-256",
                "%d/%d modulos verificados (nivel=%s)" % (vres["verified"], vres["total"], vres["strict_name"]),
            ))
        except Exception as exc:
            checks.append(("FAIL", "Veriexec / SSV SHA-256", str(exc)))

        # Pilar 10: TCB Memory-Safe (Asterinas) + SMF (illumos/MINIX) + Pledge (OpenBSD) + Cerebro 16D
        try:
            from onixos.brain import OnixBrain
            from onixos.core.smf_reincarnator import ServiceGraphManager
            from onixos.security.attestation import compute_tcb_metrics

            root_dir = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
            tcb_m = compute_tcb_metrics(root_dir)
            rref = getattr(self, "_router_ref", None)
            smf_m = getattr(rref, "smf", None) or ServiceGraphManager()
            smf_on = sum(1 for s in smf_m._services.values() if s["state"] == "online")
            smf_tot = len(smf_m._services)
            pg = getattr(rref, "pledge_guard", None)
            pl_tag = "Pledge=%d" % len(pg.promises) if pg else "Pledge=OK"
            bst = OnixBrain().status()
            checks.append((
                "PASS" if (tcb_m["memory_safe_pct"] >= 90.0 and smf_on == smf_tot) else "WARN",
                "TCB / SMF / Brain 16D",
                "Safe=%.1f%% | SMF=%d/%d | %s | OnixIA=%dD/%dL"
                % (tcb_m["memory_safe_pct"], smf_on, smf_tot, pl_tag, bst["dimensions_count"], bst["total_layers"]),
            ))
        except Exception as exc:
            checks.append(("FAIL", "TCB / SMF / Brain 16D", str(exc)))

        # Pilar 11: Time-Travel SHA-256 Chain & Native MCP Zero-Trust Kernel
        try:
            from onixos.core.mcp_server import MCP_PROTOCOL_VERSION, MCP_TOOLS_SPEC

            tt = self._get_time_travel()
            tt_ok, tt_cnt, tt_msg = tt.verify_chain()
            checks.append((
                "PASS" if tt_ok else "FAIL",
                "Time-Travel & MCP",
                "%s (%d passo(s)) | MCP %s (%d tools)" % (tt_msg, tt_cnt, MCP_PROTOCOL_VERSION, len(MCP_TOOLS_SPEC)),
            ))
        except Exception as exc:
            checks.append(("FAIL", "Time-Travel & MCP", str(exc)))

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

    def do_ignition_template(self) -> str:
        from onixos.core.ignition import format_ignition_json

        return format_ignition_json(self.config)

    def do_smf_status(self) -> str:
        from onixos.core.smf_reincarnator import ServiceGraphManager

        rref = getattr(self, "_router_ref", None)
        mgr = getattr(rref, "smf", None) or ServiceGraphManager(max_reincarnations=3)
        return mgr.format_svcs()

    def do_dtrace_summary(self) -> str:
        from onixos.core.dtrace_probes import get_dtrace_engine

        return get_dtrace_engine().format_report()

    def do_unix_audit(self) -> str:
        import shutil
        import time as _time

        sys_p = platform.system()
        rel = platform.release()
        is_posix = os.name == "posix"
        bsd_like = any(k in sys_p.lower() for k in ("freebsd", "openbsd", "netbsd", "dragonfly", "darwin", "sunos"))
        cache = getattr(self, "_unix_tools_cache", None)
        now = _time.monotonic()
        if cache is not None and (now - cache[0]) < 30.0:
            tools = cache[1]
        else:
            tools = {}
            for bin_name in ("zfs", "zpool", "btrfs", "pfctl", "nft", "dtrace", "ktrace", "strace", "jls", "svcs", "bwrap"):
                tools[bin_name] = bool(shutil.which(bin_name))
            self._unix_tools_cache = (now, tools)
        cow_fs = [k for k in ("zfs", "btrfs") if tools[k]]
        sandboxes = []
        if sys_p == "Linux":
            sandboxes.append("Seccomp-BPF + Landlock + Namespaces")
        elif "OpenBSD" in sys_p:
            sandboxes.append("pledge(2) + unveil(2)")
        elif "FreeBSD" in sys_p:
            sandboxes.append("Capsicum + Jails + ZFS BE")
        elif "NetBSD" in sys_p:
            sandboxes.append("Veriexec + Rump Kernels")
        elif "Darwin" in sys_p:
            sandboxes.append("Seatbelt MACF + SSV")
        else:
            sandboxes.append("Onix Zero-Trust Pledge/Unveil + File Jail (portavel)")
        lines = [
            "=== Auditoria de Compatibilidade & Arquitetura Unix / BSD / POSIX ===",
            "  Plataforma / Kernel : %s %s (POSIX=%s | BSD/Darwin/SunOS=%s)" % (sys_p, rel, "SIM" if is_posix else "NAO", "SIM" if bsd_like else "NAO"),
            "  Sandboxes Nativos   : %s" % ", ".join(sandboxes),
            "  Filesystems CoW     : %s" % (", ".join(cow_fs) if cow_fs else "emulado via Onix GenerationStore A/B"),
            "  Ferramentas Unix    : %s" % (", ".join(k for k, v in sorted(tools.items()) if v) or "fallback 100% Python stdlib"),
            "  Modulos Unix Onix   : pledge/unveil (OpenBSD), Veriexec (NetBSD), SMF+Reincarnator (illumos/MINIX), 9P VFS (Plan 9), DTrace quantize()",
        ]
        return "\n".join(lines)

    def do_brain_status(self) -> str:
        hub = getattr(self, "_hub_ref", None)
        live_brain = getattr(getattr(hub, "core", None), "brain", None) if hub is not None else None
        if live_brain is not None:
            return live_brain.format_status()
        from onixos.brain import OnixBrain

        return OnixBrain().format_status()

    def do_hub_status(self, fmt: str = "text") -> str:
        hub = getattr(self, "_hub_ref", None)
        if hub is not None:
            return hub.format_unified_report(fmt=fmt)
        from onixos.config import Config
        from onixos.core.system_hub import OnixSystemHub

        cfg = self.config or Config()
        tmp_hub = OnixSystemHub.boot(cfg)
        try:
            return tmp_hub.format_unified_report(fmt=fmt)
        finally:
            tmp_hub.shutdown()

    def do_watchdog(self, auto_heal: bool = True) -> str:
        from onixos.core.watchdog import SystemWatchdog

        hub = getattr(self, "_hub_ref", None)
        if hub is not None and getattr(hub, "watchdog", None) is not None:
            rep = hub.run_watchdog(auto_heal=bool(auto_heal))
            return hub.watchdog.format_report(rep)
        wd = SystemWatchdog()
        rep = wd.run_cycle(hub=hub, auto_heal=bool(auto_heal))
        return wd.format_report(rep)

    def do_ecosystem_status(self) -> str:
        from onixos.core.toolchain_ecosystem import format_ecosystem_report

        return format_ecosystem_report()

    def do_platform_compat(self) -> str:
        from onixos.core.platform_compat import format_platform_report

        return format_platform_report()

    def do_nu_table(self, table: str = "tools", where: str = "") -> str:
        from onixos.core.toolchain_ecosystem import format_nu_table, inspect_ecosystem, nu_query_table

        tname = str(table or "tools").strip().lower()
        rows = []
        if tname in ("tools", "ferramentas", "ecosystem"):
            rows = [
                {"id": it["id"], "name": it["name"], "category": it["category"], "mode": it["mode"]}
                for it in inspect_ecosystem()["items"]
            ]
        elif tname in ("agents", "agentes"):
            rows = [
                {"agent": k, "verbs": len(getattr(v, "capabilities", set())), "desc": getattr(v, "description", "")[:32]}
                for k, v in sorted(self.agents_ref.items())
            ]
        elif tname in ("disks", "discos"):
            rows = [
                {"path": d["path"], "fstype": d.get("fstype", "?"), "pct": "%d%%" % d["pct"]}
                for d in list_mounted_disks()
            ]
        elif tname == "smf":
            rref = getattr(self, "_router_ref", None)
            if rref is not None:
                rows = [
                    {"fmri": k, "state": s["state"], "reinc": s["reincarnations"]}
                    for k, s in sorted(rref.smf._services.items())
                ]
        else:
            return "[ERRO] tabela Nushell desconhecida: '%s' (use: tools, agents, disks, smf)" % tname
        res = nu_query_table(rows, where_expr=where)
        return format_nu_table(res, title="Nushell Structured Table: %s%s" % (tname, (" | where " + where) if where else ""))

    def do_voice_d7(self, text: str = "Onix OS pronto") -> str:
        from onixos.core.toolchain_ecosystem import inspect_ecosystem, synthesize_d7_wav_bytes

        sample = str(text or "Onix OS pronto").strip()
        wav_bytes = synthesize_d7_wav_bytes(sample)
        eco = inspect_ecosystem()
        tts_item = next((x for x in eco["items"] if x["id"] == "piper_tts"), {"mode": "STDLIB_BUILTIN", "binary": "(embutido)"})
        return "\n".join([
            "=== Camada Sensorial & Voz D7 (Piper/Whisper compat + PCM stdlib) ===",
            "  Backend TTS   : %s (%s)" % (tts_item["mode"], tts_item["binary"]),
            "  Texto Sintet. : %s" % sample[:100],
            "  Buffer WAV    : %d bytes (RIFF/PCM 16-bit 16kHz valido=%s)" % (len(wav_bytes), "SIM" if wav_bytes.startswith(b"RIFF") else "NAO"),
        ])

    def _get_time_travel(self):
        rref = getattr(self, "_router_ref", None)
        tt = getattr(rref, "time_travel", None)
        if tt is not None:
            return tt
        from onixos.core.time_travel import TimeTravelEngine

        base = getattr(self.config, "audit_log_path", ".onix_audit.jsonl") if self.config else ".onix_audit.jsonl"
        return TimeTravelEngine(os.path.join(os.path.dirname(os.path.abspath(base)), ".onix_timetravel"))

    def do_timeline(self, limit: int = 12) -> str:
        try:
            lim = max(1, min(200, int(limit if limit not in (None, "") else 12)))
        except (TypeError, ValueError):
            lim = 12
        return self._get_time_travel().format_timeline(limit=lim)

    def do_time_rollback(self, step_id: str = "") -> str:
        if not str(step_id or "").strip():
            return "[ERRO] informe o step_id (ex.: rollback step-0001)"
        try:
            res = self._get_time_travel().rollback(str(step_id).strip(), config=self.config)
            return "[OK] Time-Travel Rollback concluido (%s | %s): %s" % (
                res["step_id"],
                res["original_action"],
                ", ".join(res["restored"]) or "sem alteracoes",
            )
        except Exception as exc:
            return "[ERRO] %s" % exc

    def do_time_replay(self, step_id: str = "", domain: str = "", role: str = "") -> str:
        if not str(step_id or "").strip():
            return "[ERRO] informe o step_id (ex.: replay step-0001 untrusted)"
        rref = getattr(self, "_router_ref", None)
        if rref is None:
            return "[ERRO] Router indisponivel para replay deterministico"
        try:
            rep = self._get_time_travel().replay(str(step_id).strip(), rref, domain=domain, role=role, dry_run=True)
            return "\n".join([
                "=== Time-Travel Replay Deterministico (%s) ===" % rep["step_id"],
                "  Original : status=%s | dom=%s | role=%s" % (rep["original_status"], rep["original_domain"], rep["original_role"]),
                "  Replay   : dry_run=%s | dom=%s | role=%s" % (rep["dry_run"], rep["replay_domain"], rep["replay_role"]),
                "  Resultado: %s" % rep["replay_output"],
            ])
        except Exception as exc:
            return "[ERRO] %s" % exc

    def do_time_diff(self, step_id: str = "") -> str:
        if not str(step_id or "").strip():
            return "[ERRO] informe o step_id (ex.: diff step-0001)"
        try:
            return self._get_time_travel().diff_step(str(step_id).strip(), config=self.config)
        except Exception as exc:
            return "[ERRO] %s" % exc

    def do_time_proof(self, step_id: str = "") -> str:
        if not str(step_id or "").strip():
            return "[ERRO] informe o step_id (ex.: proof step-0001)"
        try:
            signed, pub_hex, ok, msg = self._get_time_travel().export_proof(str(step_id).strip())
            sig_val = str(signed.get("signature") or signed.get("signature_hex") or "")
            return "\n".join([
                "=== Time-Travel Prova Criptografica Ed25519 (%s) ===" % signed["payload"]["step_id"],
                "  Verificacao : %s (%s)" % ("VALIDA" if ok else "INVALIDA", msg),
                "  Acao        : %s | status=%s | dom=%s/%s"
                % (signed["payload"]["action"], signed["payload"]["status"], signed["payload"]["domain"], signed["payload"]["role"]),
                "  Step SHA256 : %s" % signed["payload"]["step_hash"],
                "  Public Key  : %s" % pub_hex,
                "  Signature   : %s" % (sig_val[:64] + ("..." if len(sig_val) > 64 else "")),
            ])
        except Exception as exc:
            return "[ERRO] %s" % exc

    def do_mcp_status(self) -> str:
        from onixos.core.mcp_server import format_mcp_status

        return format_mcp_status(allow_mutations=False)

    def do_time_replay_matrix(self, step_id: str = "") -> str:
        if not str(step_id or "").strip():
            return "[ERRO] informe o step_id (ex.: replay-matrix step-0001)"
        rref = getattr(self, "_router_ref", None)
        if rref is None:
            return "[ERRO] Router indisponivel"
        try:
            tt = self._get_time_travel()
            mat = tt.replay_matrix(str(step_id).strip(), rref)
            return tt.format_replay_matrix(mat)
        except Exception as exc:
            return "[ERRO] %s" % exc

    def do_time_burst_rollback(self, count: int = 5) -> str:
        res = self._get_time_travel().rollback_last_burst(count=int(count or 5), config=self.config)
        return "[OK] Burst Rollback concluido: %d passo(s) revertido(s) | erros=%d" % (
            res["reverted_count"], len(res["errors"])
        )

    def do_time_merkle(self) -> str:
        tt = self._get_time_travel()
        tt_anc = tt.merkle_anchor()
        aud_line = "AuditLog: nao anexado"
        if self.audit_log is not None:
            aud_anc = self.audit_log.merkle_anchor()
            ap = aud_anc["anchor"]["payload"]
            aud_line = "AuditLog Merkle  : root=%s (folhas=%d | Ed25519=%s)" % (
                ap["merkle_root"][:24] + "...", ap["leaves_count"], "OK" if aud_anc["verified"] else "FAIL"
            )
        tp = tt_anc["anchor"]["payload"]
        return "\n".join([
            "=== Ancoras Criptograficas Merkle SHA-256 + Ed25519 ===",
            "  " + aud_line,
            "  Timeline Merkle  : root=%s (folhas=%d | Ed25519=%s)" % (
                tp["merkle_root"][:24] + "...", tp["leaves_count"], "OK" if tt_anc["verified"] else "FAIL"
            ),
            "  Chave Ed25519    : %s..." % tt_anc["public_key_hex"][:32],
        ])

    def do_plugin_status(self) -> str:
        from onixos.core.plugin_sdk import SignedPluginRegistry

        return SignedPluginRegistry().format_status()

    def do_policy_rules(self) -> str:
        rref = getattr(self, "_router_ref", None)
        dp = getattr(rref, "declarative_policy", None)
        if dp is None:
            from onixos.security.crypto_advanced import DeclarativePolicyEngine

            dp = DeclarativePolicyEngine()
        return dp.format_rules()

    def do_a2a_card(self, fmt: str = "text") -> str:
        from onixos.security.standards_2026 import build_a2a_agent_card

        hub = getattr(self, "_hub_ref", None)
        env = build_a2a_agent_card(hub=hub)
        if str(fmt or "").strip().lower() == "json":
            return json.dumps(env, indent=2, ensure_ascii=False)
        p = env["payload"]
        return "\n".join([
            "=== Onix OS - Agent2Agent (A2A) Signed Agent Card ===",
            "  Schema     : %s" % p["schema"],
            "  SPIFFE ID  : %s" % p["spiffe_id"],
            "  Skills     : %d agentes fechados | MCP %s (%d tools)" % (
                len(p["skills"]), p["capabilities"]["mcp_protocol_version"], p["capabilities"]["mcp_tools_count"]
            ),
            "  Ed25519 Key: %s..." % env["public_key"][:32],
        ])

    def do_pqc_status(self) -> str:
        from onixos.security.standards_2026 import pqc_posture

        st = pqc_posture()
        return "\n".join([
            "=== Postura Criptografica Pos-Quantica (NIST FIPS 203 / 204) ===",
            "  Modo Ativo : %s" % st["mode"],
            "  Padroes    : %s" % ", ".join(st["standards"]),
            "  Backends   : liboqs=%s | cryptography(ML-KEM=%s, ML-DSA=%s) | Ed25519-stdlib=OK"
            % (
                "OK" if st["backends"]["liboqs"] else "ausente",
                "OK" if st["backends"]["pyca_cryptography_mlkem"] else "ausente",
                "OK" if st["backends"]["pyca_cryptography_mldsa"] else "ausente",
            ),
        ])

    def do_slsa_attest(self, path: str = "") -> str:
        from onixos.security.permissions import check_file_jail
        from onixos.security.standards_2026 import build_in_toto_slsa_statement, verify_in_toto_dsse

        target = str(path or "").strip()
        if target:
            resolved = os.path.abspath(os.path.expanduser(target))
            jerr = check_file_jail(self.config, resolved)
            if jerr:
                return "[NEGADO] %s" % jerr
            if not os.path.isfile(resolved):
                return "[ERRO] arquivo nao encontrado para atestacao SLSA: %s" % resolved
            h = hashlib.sha256()
            with open(resolved, "rb") as fh:
                for chunk in iter(lambda: fh.read(65536), b""):
                    h.update(chunk)
            subject_name = os.path.basename(resolved)
            subject_sha = h.hexdigest()
        else:
            snap_json = self.do_state_snapshot()
            subject_name = "onix-os-state-snapshot.json"
            subject_sha = hashlib.sha256(snap_json.encode("utf-8")).hexdigest()

        env = build_in_toto_slsa_statement(subject_name, subject_sha)
        ok, msg, stmt = verify_in_toto_dsse(env)
        return "\n".join([
            "=== Atestacao in-toto Statement v1 + SLSA Provenance v1.0 (DSSE) ===",
            "  Verificacao : [%s] %s" % ("OK" if ok else "FAIL", msg),
            "  Subject     : %s" % subject_name,
            "  Type        : %s" % stmt.get("_type", "?"),
            "  Predicate   : %s" % stmt.get("predicateType", "?"),
            "  Subject SHA : %s" % subject_sha,
        ])

    def do_branch_list(self) -> str:
        tt = self._get_time_travel()
        items = tt.list_branches()
        lines = ["=== Time-Travel Branches (Git para o SO - %d ativo(s)) ===" % len(items)]
        if not items:
            lines.append("  [INFO] Nenhum branch efemero ativo (use 'branch criar <nome> [arquivo]').")
            return "\n".join(lines)
        for br in items:
            lines.append(
                "  - %-18s base=step-%04d | arquivos=%d | staged=%d | %s"
                % (
                    br.get("name", "?"),
                    int(br.get("base_step", 0)),
                    len(br.get("files") or []),
                    len(br.get("staged") or {}),
                    br.get("created_utc", ""),
                )
            )
        return "\n".join(lines)

    def do_branch_create(self, name: str = "", files: list = None) -> str:
        if not str(name or "").strip():
            return "[ERRO] informe o nome do branch (ex.: branch criar teste README.md)"
        try:
            br = self._get_time_travel().create_branch(name, files=files or [], config=self.config)
            return "[OK] Branch Time-Travel '%s' criado (base=step-%04d, arquivos=%d)." % (
                br["name"], int(br["base_step"]), len(br["files"])
            )
        except Exception as exc:
            return "[ERRO] %s" % exc

    def do_branch_stage(self, name: str = "", path: str = "", content: str = "") -> str:
        if not (str(name or "").strip() and str(path or "").strip()):
            return "[ERRO] uso: branch stage <nome> <arquivo> <conteudo>"
        try:
            res = self._get_time_travel().stage_in_branch(name, path, content, config=self.config)
            return "[OK] Alteracao staged no branch '%s': %s (blob=%s, staged=%d)." % (
                res["branch"], res["path"], res["blob"][:12], res["staged_count"]
            )
        except Exception as exc:
            return "[ERRO] %s" % exc

    def do_branch_merge(self, name: str = "") -> str:
        if not str(name or "").strip():
            return "[ERRO] informe o nome do branch para merge (ex.: branch merge teste)"
        try:
            res = self._get_time_travel().merge_branch(name, config=self.config)
            return "[OK] Branch '%s' aplicado atomicamente (%d arquivo(s): %s)." % (
                res["branch"], len(res["merged_files"]), ", ".join(os.path.basename(p) for p in res["merged_files"]) or "nenhum"
            )
        except Exception as exc:
            return "[ERRO] %s" % exc

    def do_branch_discard(self, name: str = "") -> str:
        if not str(name or "").strip():
            return "[ERRO] informe o nome do branch para descartar"
        try:
            ok = self._get_time_travel().discard_branch(name)
            return "[OK] Branch '%s' descartado." % name if ok else "[INFO] Branch '%s' nao encontrado." % name
        except Exception as exc:
            return "[ERRO] %s" % exc

    def do_sandbox_status(self) -> str:
        from onixos.security.sandbox_runtime import format_sandbox_status

        return format_sandbox_status()

    def do_hw_security(self, test_seal: bool = False) -> str:
        from onixos.security.hw_keystore import (
            format_hardware_security_report,
            seal_to_os_keystore,
            unseal_from_os_keystore,
        )

        out = format_hardware_security_report()
        if test_seal:
            env = seal_to_os_keystore(b"onix-hw-selftest-token", purpose="onix-doctor-seal")
            dec = unseal_from_os_keystore(env)
            ok = dec == b"onix-hw-selftest-token"
            out += "\n  Teste Selagem   : [%s] backend=%s" % ("OK" if ok else "FAIL", env["backend"])
        return out

    def do_formal_verify(self) -> str:
        from onixos.security.policy_verifier import format_formal_verification

        return format_formal_verification(agents_dict=self.agents_ref)

    def do_llm_bridge(self, prompt: str = "", model: str = "") -> str:
        from onixos.brain.local_llm_bridge import LocalAIBridge

        bridge = LocalAIBridge()
        q = str(prompt or "").strip()
        if not q:
            return bridge.format_status(probe_http=False)
        res = bridge.query(q, model=model)
        if not res.get("ok"):
            return str(res.get("error") or "[ERRO] falha no LocalAIBridge")
        return "[LocalAIBridge | backend=%s | DLP=%d redacao(oes) | D8=%s]\n%s" % (
            res.get("backend", "?"),
            int(res.get("dlp_redactions", 0)),
            res.get("output_d8_risk", "BAIXO"),
            res.get("reply", ""),
        )

    def do_p2p_sync_status(self, peer_pub: str = "") -> str:
        from onixos.security.sync_bundle import generate_sas_code

        tt = self._get_time_travel()
        _, local_pub = tt._load_or_create_keypair()
        lines = [
            "=== Onix P2P LAN Sync Daemon (Zero-Server E2EE + Ed25519 + SAS) ===",
            "  Chave Local Ed25519 : %s" % local_pub,
            "  Protocolo           : onix-p2p-sync/2.0 (challenge-response + anti-replay nonce + SHA-256)",
        ]
        if str(peer_pub or "").strip():
            sas = generate_sas_code(local_pub, str(peer_pub).strip())
            lines.append("  Codigo SAS Pareado  : %s" % sas)
        else:
            lines.append("  Dica                : use 'p2p-sync <peer_pubkey_hex>' para calcular o codigo SAS.")
        return "\n".join(lines)

    def do_amnesic_status(self) -> str:
        from onixos.security.amnesic_mode import format_amnesic_status

        return format_amnesic_status()

    def _get_live_brain(self):
        hub = getattr(self, "_hub_ref", None)
        if hub is not None and getattr(hub.core, "brain", None) is not None:
            return hub.core.brain
        from onixos.brain import OnixBrain

        base = getattr(self.config, "audit_log_path", "") if self.config else ""
        bdir = os.path.dirname(os.path.abspath(base)) if base else ""
        ledger_p = os.path.join(bdir, ".onix_v7_decision_ledger.db") if bdir else ""
        return OnixBrain(ledger_db=ledger_p)

    def do_v7_status(self, fmt: str = "text") -> str:
        import json as _json

        brain = self._get_live_brain()
        st = brain.status()
        ver = brain.verify_reasoning_ledger()
        payload = {
            "schema": "onix-v7-cognitive/1.0",
            "version": st.get("v7_version", "7.0.0"),
            "engine": st["engine"],
            "total_passes": st["total_passes"],
            "semantic_memories": st["semantic_memories"],
            "encyclopedia_articles": st["encyclopedia_articles"],
            "quantum_16d": st["quantum_16d"],
            "neuroplasticity_hub": st["neuroplasticity_hub"],
            "proof_ledger": ver,
        }
        if str(fmt or "").strip().lower() == "json":
            return _json.dumps(payload, indent=2, ensure_ascii=True)
        return (
            brain.format_status()
            + "\n  Proof Ledger v7.0  : %s (%d recibo(s) | head=%s...)"
            % ("INTEGRA" if ver["chain_valid"] else "ADULTERADA", ver["receipts_verified"], ver["head_receipt_sha256"][:16])
        )

    def do_v7_think(self, prompt: str = "", fmt: str = "text") -> str:
        import json as _json

        q = str(prompt or "").strip()
        if not q:
            return "[ERRO] informe uma pergunta ou formula para ONIX v7.0 (ex.: v7 pensar verifique tautologia ((A -> B) & A) -> B)"
        brain = self._get_live_brain()
        res = brain.think_v7(q)
        if str(fmt or "").strip().lower() == "json":
            return _json.dumps(res, indent=2, ensure_ascii=True)
        rec = res.get("proof_receipt") or {}
        return "\n".join([
            res["reply"],
            "--- ONIX v7.0 Proof-of-Reasoning ---",
            "  Tier / Latencia : %s | %.2f ms" % (rec.get("compute_tier", "?"), float(res.get("latency_ms", 0.0))),
            "  Merkle Root     : %s" % rec.get("merkle_root", ""),
            "  Receipt SHA-256 : %s" % rec.get("receipt_sha256", ""),
        ])

    def do_v7_ledger_verify(self, fmt: str = "text") -> str:
        import json as _json

        brain = self._get_live_brain()
        ver = brain.verify_reasoning_ledger()
        ver["recent"] = brain.proof_ledger.list_recent(limit=5)
        if str(fmt or "").strip().lower() == "json":
            return _json.dumps(ver, indent=2, ensure_ascii=True)
        return "\n".join([
            "=== ONIX v7.0 Merkle Proof-of-Reasoning Ledger ===",
            "  Integridade     : %s" % ("INTEGRA" if ver["chain_valid"] else "ADULTERADA"),
            "  Recibos Selados : %d (broken_seq=%s)" % (ver["receipts_verified"], ver["broken_at_seq"]),
            "  Head SHA-256    : %s" % ver["head_receipt_sha256"],
        ])

    def do_v7_budget(self, prompt: str = "", fmt: str = "text") -> str:
        import json as _json

        q = str(prompt or "").strip()
        if not q:
            return "[ERRO] informe um prompt para calcular o orcamento System 1<->2"
        brain = self._get_live_brain()
        b = brain.compute_budget(q)
        if str(fmt or "").strip().lower() == "json":
            return _json.dumps(b, indent=2, ensure_ascii=True)
        return "[ONIX v7.0 System 1<->2] tier=%s | complexity=%.4f | steps=%d | debate=%s | formal=%s" % (
            b["compute_tier"], b["complexity_score"], b["max_reasoning_steps"], b["enable_multi_agent_debate"], b["has_formal_operators"]
        )

    def do_sre_preflight(self, fmt: str = "text", strict: bool = False) -> str:
        import json as _json
        from onixos.core.sre_readiness import format_preflight_report, run_production_preflight

        hub = getattr(self, "_hub_ref", None)
        rep = run_production_preflight(hub=hub, config=self.config, strict_env=bool(strict))
        if str(fmt or "").strip().lower() == "json":
            return _json.dumps(rep, indent=2, ensure_ascii=True)
        return format_preflight_report(rep)

    def do_sre_backup(self, backup_dir: str = "") -> str:
        from onixos.core.sre_readiness import create_atomic_backup
        from onixos.security.permissions import check_file_jail

        audit_p = getattr(self.config, "audit_log_path", ".onix_audit.jsonl") if self.config else ".onix_audit.jsonl"
        state_dir = os.path.dirname(os.path.abspath(audit_p))
        dst_dir = os.path.abspath(os.path.expanduser(backup_dir)) if str(backup_dir or "").strip() else os.path.join(state_dir, "sre_backups")
        jerr = check_file_jail(self.config, dst_dir)
        if jerr:
            return jerr
        res = create_atomic_backup(state_dir=state_dir, backup_dir=dst_dir)
        return "[OK] Backup Online Atomico criado: %s (%d arquivo(s) | %d bytes | SHA-256=%s... | %.1fms)" % (
            res["archive_path"], res["files_backed_up"], res["size_bytes"], res["archive_sha256"][:16], res["elapsed_ms"]
        )

    def do_sre_verify_backup(self, path: str = "") -> str:
        from onixos.core.sre_readiness import verify_backup_archive
        from onixos.security.permissions import check_file_jail

        if not str(path or "").strip():
            return "[ERRO] informe o caminho do arquivo .zip de backup (ex.: sre verify backup.zip)"
        target = os.path.abspath(os.path.expanduser(str(path).strip()))
        jerr = check_file_jail(self.config, target)
        if jerr:
            return jerr
        ver = verify_backup_archive(target)
        if ver["ok"]:
            return "[OK] Backup integro (%d arquivo(s) verificados via SHA-256 | versao=%s): %s" % (
                ver["files_verified"], ver["version"], target
            )
        return "[FALHA] Backup invalido: %s (%s)" % (ver.get("error") or "divergencia SHA-256", ", ".join(ver.get("mismatches") or []))

    def do_sre_metrics(self) -> str:
        from onixos.core.sre_readiness import render_prometheus_metrics

        hub = getattr(self, "_hub_ref", None)
        return render_prometheus_metrics(hub=hub)
