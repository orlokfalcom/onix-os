"""LinuxAgent - diagnostico defensivo da base Linux/Debian, hardening e forense local.

Inspirado em principios defensivos de distros Linux endurecidas:
- Servicos de rede desativados por padrao (auditoria de portas em escuta local)
- Endurecimento de kernel (sysctl: ASLR, SYN cookies, kptr_restrict, dmesg_restrict...)
- Privacidade e higiene local (execucao sem root, permissoes de arquivos sensiveis)
- Coleta forense local somente leitura (snapshot estruturado)

Verbos fechados:
    distro_info       identifica base Linux/Debian/WSL2 ou SO hospedeiro
    services_audit    audita portas em escuta local (sinaliza exposicao nao-loopback)
    kernel_hardening  verifica parametros de hardening do kernel Linux
    forensic_snapshot gera relatorio forense local somente leitura
    privacy_check     avalia postura de privacidade e menor privilegio
"""

import json
import os
import platform
import shutil
import socket
import stat
import subprocess
import sys
import time

from onixos.agents.base_agent import BaseAgent

KERNEL_BASELINE = [
    ("kernel.randomize_va_space", "/proc/sys/kernel/randomize_va_space", "2", "eq"),
    ("kernel.kptr_restrict", "/proc/sys/kernel/kptr_restrict", "2", "ge"),
    ("kernel.dmesg_restrict", "/proc/sys/kernel/dmesg_restrict", "1", "ge"),
    ("kernel.yama.ptrace_scope", "/proc/sys/kernel/yama/ptrace_scope", "1", "ge"),
    ("kernel.unprivileged_bpf_disabled", "/proc/sys/kernel/unprivileged_bpf_disabled", "1", "ge"),
    ("kernel.kexec_load_disabled", "/proc/sys/kernel/kexec_load_disabled", "1", "eq"),
    ("kernel.sysrq", "/proc/sys/kernel/sysrq", "0", "eq"),
    ("kernel.perf_event_paranoid", "/proc/sys/kernel/perf_event_paranoid", "3", "ge"),
    ("kernel.io_uring_disabled", "/proc/sys/kernel/io_uring_disabled", "2", "ge"),
    ("vm.mmap_min_addr", "/proc/sys/vm/mmap_min_addr", "65536", "ge"),
    ("net.core.bpf_jit_harden", "/proc/sys/net/core/bpf_jit_harden", "2", "ge"),
    ("fs.protected_hardlinks", "/proc/sys/fs/protected_hardlinks", "1", "eq"),
    ("fs.protected_symlinks", "/proc/sys/fs/protected_symlinks", "1", "eq"),
    ("fs.protected_fifos", "/proc/sys/fs/protected_fifos", "2", "ge"),
    ("fs.protected_regular", "/proc/sys/fs/protected_regular", "2", "ge"),
    ("fs.suid_dumpable", "/proc/sys/fs/suid_dumpable", "0", "eq"),
    ("net.ipv4.tcp_syncookies", "/proc/sys/net/ipv4/tcp_syncookies", "1", "eq"),
    ("net.ipv4.tcp_rfc1337", "/proc/sys/net/ipv4/tcp_rfc1337", "1", "eq"),
    ("net.ipv4.conf.all.rp_filter", "/proc/sys/net/ipv4/conf/all/rp_filter", "1", "eq"),
    ("net.ipv4.conf.all.accept_redirects", "/proc/sys/net/ipv4/conf/all/accept_redirects", "0", "eq"),
    ("net.ipv4.conf.all.accept_source_route", "/proc/sys/net/ipv4/conf/all/accept_source_route", "0", "eq"),
    ("net.ipv6.conf.all.accept_redirects", "/proc/sys/net/ipv6/conf/all/accept_redirects", "0", "eq"),
]


def _sysctl_matches(val: str, expected: str, op: str) -> bool:
    if op == "ge":
        try:
            return int(val) >= int(expected)
        except ValueError:
            return val == expected
    return val == expected


def _read_os_release() -> dict:
    data = {}
    if not os.path.isfile("/etc/os-release"):
        return data
    with open("/etc/os-release", "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            data[k.strip()] = v.strip().strip('"').strip("'")
    return data


def _is_wsl() -> bool:
    rel = platform.release().lower()
    if "microsoft" in rel or "wsl" in rel:
        return True
    if os.path.isfile("/proc/version"):
        try:
            with open("/proc/version", "r", encoding="ascii", errors="replace") as fh:
                return "microsoft" in fh.read().lower()
        except OSError:
            pass
    return False


def _parse_proc_net_tcp(path: str, is_v6: bool = False) -> list:
    listeners = []
    if not os.path.isfile(path):
        return listeners
    try:
        with open(path, "r", encoding="ascii", errors="replace") as fh:
            lines = fh.readlines()[1:]
    except OSError:
        return listeners
    for line in lines:
        cols = line.split()
        if len(cols) < 4 or cols[3] != "0A":  # 0A = TCP_LISTEN
            continue
        ip_hex, port_hex = cols[1].split(":")
        port = int(port_hex, 16)
        if not is_v6 and len(ip_hex) == 8:
            octets = [str(int(ip_hex[i:i + 2], 16)) for i in (6, 4, 2, 0)]
            addr = ".".join(octets)
        else:
            addr = "::" if ip_hex == "0" * 32 else ip_hex
        listeners.append((addr, port))
    return listeners


def _windows_listeners() -> list:
    listeners = []
    try:
        raw = subprocess.check_output(
            ["netstat", "-ano", "-p", "TCP"],
            stderr=subprocess.DEVNULL,
            timeout=5,
        )
        out = raw.decode("utf-8", errors="replace")
    except Exception:
        return listeners
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[0].upper() == "TCP" and parts[3].upper() in ("LISTENING", "ESCUTANDO"):
            local = parts[1]
            if ":" in local:
                addr, port_s = local.rsplit(":", 1)
                if port_s.isdigit():
                    listeners.append((addr, int(port_s)))
    return listeners


def _collect_listeners() -> list:
    if sys.platform.startswith("linux"):
        return _parse_proc_net_tcp("/proc/net/tcp", False) + _parse_proc_net_tcp("/proc/net/tcp6", True)
    if sys.platform.startswith("win"):
        return _windows_listeners()
    return []


class LinuxAgent(BaseAgent):
    name = "linux"
    description = "base Linux/Debian: hardening de kernel, servicos, privacidade e forense"
    capabilities = {
        "distro_info",
        "services_audit",
        "kernel_hardening",
        "forensic_snapshot",
        "privacy_check",
        "resources",
        "systemd_check",
        "env_compat",
        "isolation_audit",
        "containers_audit",
        "isolation_plan",
    }

    def __init__(self, config=None, audit_log=None):
        super().__init__(config)
        self.audit_log = audit_log

    def do_distro_info(self) -> str:
        os_rel = _read_os_release()
        lines = [
            "Plataforma : %s %s" % (platform.system(), platform.release()),
            "Arquit.    : %s" % platform.machine(),
        ]
        if os_rel:
            pretty = os_rel.get("PRETTY_NAME", os_rel.get("NAME", "Linux"))
            distro_id = os_rel.get("ID", "").lower()
            id_like = os_rel.get("ID_LIKE", distro_id or "?")
            lines.append("Distro     : %s (id=%s, base=%s)" % (pretty, distro_id or "?", id_like))
            lines.append("WSL2       : %s" % ("sim" if _is_wsl() else "nao"))
            is_kali = distro_id == "kali" or "kali" in pretty.lower()
            if is_kali:
                kex = shutil.which("kex")
                undercover = shutil.which("kali-undercover")
                lines.append("Kali Linux : COMPATIVEL (rolling | Win-KeX=%s | Undercover=%s)" % (
                    "OK" if kex else "ausente",
                    "OK" if undercover else "nativo-Onix",
                ))
        else:
            lines.append("Base Linux : hospedeiro nao-Linux (use linux/Dockerfile, WSL2 Debian/Ubuntu ou Kali Linux)")
            lines.append("Blueprints : linux/Dockerfile, linux/debian_hardening.sh, onix-installer/lib/kali_compat.sh")
        return "\n".join(lines)

    def do_services_audit(self) -> str:
        listeners = _collect_listeners()
        if not listeners:
            return "[OK] Nenhuma porta TCP em escuta detectada (ou coleta indisponivel nesta plataforma)."
        loopback = []
        exposed = []
        for addr, port in sorted(set(listeners), key=lambda x: (x[1], x[0])):
            if addr in ("127.0.0.1", "::1", "[::1]") or addr.startswith("127."):
                loopback.append((addr, port))
            else:
                exposed.append((addr, port))

        lines = [
            "Auditoria local de servicos TCP em escuta:",
            "  loopback (isolados) : %d | expostos (todas interfaces): %d"
            % (len(loopback), len(exposed)),
        ]
        if exposed:
            lines.append("  [AVISO] Principio 'servicos de rede desativados por padrao': revise portas expostas:")
            for addr, port in exposed[:20]:
                lines.append("    [EXPOSTA]  %s:%d" % (addr, port))
            if len(exposed) > 20:
                lines.append("    ... (+%d portas)" % (len(exposed) - 20))
        else:
            lines.append("  [OK] Nenhum servico exposto fora de loopback.")
        for addr, port in loopback[:10]:
            lines.append("    [LOCAL]    %s:%d" % (addr, port))
        return "\n".join(lines)

    def do_kernel_hardening(self) -> str:
        if not sys.platform.startswith("linux"):
            lines = [
                "Hardening avancado de kernel Linux (modo referencia - hospedeiro atual: %s):"
                % platform.system(),
                "  Aplique em Debian/WSL2 com: sudo bash linux/debian_hardening.sh",
                "  Baseline alvo KSPP/CIS (linux/sysctl-onix-hardening.conf):",
            ]
            for name, _, expected, op in KERNEL_BASELINE:
                sym = ">=" if op == "ge" else "="
                lines.append("    %-38s %s %s" % (name, sym, expected))
            lines.append("  LSM/Boot alvo: landlock,lockdown,yama,integrity,apparmor,bpf + pti=on + init_on_alloc=1")
            return "\n".join(lines)

        ok_count = 0
        lines = ["Auditoria avancada de hardening do kernel Linux (/proc/sys + LSM):"]
        for name, proc_path, expected, op in KERNEL_BASELINE:
            if not os.path.isfile(proc_path):
                lines.append("  [N/A]   %s (nao disponivel)" % name)
                continue
            try:
                with open(proc_path, "r", encoding="ascii", errors="replace") as fh:
                    val = fh.read().strip()
            except OSError:
                lines.append("  [N/A]   %s (sem permissao de leitura)" % name)
                continue
            if _sysctl_matches(val, expected, op):
                ok_count += 1
                lines.append("  [OK]    %s = %s" % (name, val))
            else:
                sym = ">=" if op == "ge" else "="
                lines.append("  [RISCO] %s = %s (recomendado: %s %s)" % (name, val, sym, expected))

        # Inspeccao de LSMs ativos, Kernel Lockdown e Seccomp do processo atual
        if os.path.isfile("/sys/kernel/security/lsm"):
            try:
                with open("/sys/kernel/security/lsm", "r", encoding="ascii", errors="replace") as fh:
                    lines.append("  [LSM]   ativos: %s" % fh.read().strip())
            except OSError:
                pass
        if os.path.isfile("/sys/kernel/security/lockdown"):
            try:
                with open("/sys/kernel/security/lockdown", "r", encoding="ascii", errors="replace") as fh:
                    lines.append("  [LOCK]  kernel lockdown: %s" % fh.read().strip())
            except OSError:
                pass
        if os.path.isfile("/proc/self/status"):
            try:
                with open("/proc/self/status", "r", encoding="ascii", errors="replace") as fh:
                    for raw in fh:
                        if raw.startswith(("Seccomp:", "NoNewPrivs:")):
                            lines.append("  [PROC]  %s" % raw.strip())
            except OSError:
                pass

        lines.append("Conformidade sysctl: %d/%d parametros" % (ok_count, len(KERNEL_BASELINE)))
        return "\n".join(lines)

    def do_privacy_check(self) -> str:
        checks = []

        # 1. Execucao sem privilegio de root/admin (menor privilegio)
        is_root = hasattr(os, "geteuid") and os.geteuid() == 0
        checks.append((
            not is_root,
            "Execucao sem privilegio root (menor privilegio)",
            "execute o Onix OS com usuario dedicado sem root",
        ))

        # 2. Ausencia de variaveis de proxy nao confiaveis / telemetria
        proxy_vars = [k for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY") if os.environ.get(k)]
        checks.append((
            not proxy_vars,
            "Sem variaveis de proxy externas ativas",
            "verifique variaveis: %s" % ", ".join(proxy_vars),
        ))

        # 3. Permissoes da pasta ~/.ssh (em sistemas POSIX)
        ssh_dir = os.path.expanduser("~/.ssh")
        if os.path.isdir(ssh_dir) and os.name == "posix":
            mode = stat.S_IMODE(os.stat(ssh_dir).st_mode)
            ssh_ok = (mode & 0o077) == 0
            checks.append((
                ssh_ok,
                "Permissoes restritas em ~/.ssh (%o)" % mode,
                "ajuste com: chmod 700 ~/.ssh",
            ))
        else:
            checks.append((True, "Verificacao de ~/.ssh (nao aplicavel ou inexistente)", ""))

        # 4. Historico de shell exposto no diretorio home
        hist_files = [
            f for f in (".bash_history", ".zsh_history", ".python_history")
            if os.path.isfile(os.path.join(os.path.expanduser("~"), f))
        ]
        checks.append((
            len(hist_files) == 0,
            "Higiene de historico local (%d arquivo(s) encontrados)" % len(hist_files),
            "revise ou limpe arquivos de historico se operar em sessao efemera",
        ))

        passed = sum(1 for ok, _, _ in checks if ok)
        lines = ["Postura de privacidade e menor privilegio: %d/%d" % (passed, len(checks))]
        for ok, label, advice in checks:
            if ok:
                lines.append("  [OK]     %s" % label)
            else:
                lines.append("  [AVISO]  %s -> %s" % (label, advice))
        return "\n".join(lines)

    def do_forensic_snapshot(self) -> str:
        listeners = _collect_listeners()
        exposed_count = sum(
            1
            for addr, _ in set(listeners)
            if not (addr in ("127.0.0.1", "::1", "[::1]") or addr.startswith("127."))
        )
        audit_ok, audit_total, audit_msg = (
            self.audit_log.verify_chain() if self.audit_log else (False, 0, "desativada")
        )
        snapshot = {
            "collected_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "host": socket.gethostname(),
            "platform": "%s %s (%s)" % (platform.system(), platform.release(), platform.machine()),
            "python": platform.python_version(),
            "distro": _read_os_release().get("PRETTY_NAME", platform.system()),
            "is_wsl": _is_wsl(),
            "tcp_listeners_total": len(set(listeners)),
            "tcp_listeners_exposed": exposed_count,
            "audit_chain_ok": audit_ok,
            "audit_events": audit_total,
            "audit_status": audit_msg,
        }
        return json.dumps(snapshot, indent=2, sort_keys=True)

    def do_resources(self) -> str:
        lines = ["Recursos locais (disco, carga e uptime):"]
        try:
            usage = shutil.disk_usage(os.getcwd())
            total_gb = usage.total / (1024 ** 3)
            free_gb = usage.free / (1024 ** 3)
            used_pct = int((usage.used / usage.total) * 100) if usage.total else 0
            lines.append(
                "  Disco (%s): %.2f GB livres de %.2f GB (%d%% em uso)"
                % (os.getcwd(), free_gb, total_gb, used_pct)
            )
        except OSError as exc:
            lines.append("  Disco: indisponivel (%s)" % type(exc).__name__)

        if os.path.isfile("/proc/loadavg"):
            try:
                with open("/proc/loadavg", "r", encoding="ascii", errors="replace") as fh:
                    parts = fh.read().split()[:3]
                lines.append("  Load avg (1m/5m/15m): %s" % " / ".join(parts))
            except OSError:
                pass
        else:
            lines.append("  CPUs disponiveis: %s" % (os.cpu_count() or "?"))

        if os.path.isfile("/proc/uptime"):
            try:
                with open("/proc/uptime", "r", encoding="ascii", errors="replace") as fh:
                    secs = int(float(fh.read().split()[0]))
                hours, rem = divmod(secs, 3600)
                mins, _ = divmod(rem, 60)
                lines.append("  Uptime: %dh %dm" % (hours, mins))
            except OSError:
                pass
        return "\n".join(lines)

    def do_systemd_check(self) -> str:
        if not sys.platform.startswith("linux"):
            return "[INFO] systemd disponivel apenas em sistemas Linux (atual: %s)." % platform.system()
        if shutil.which("systemctl") is None:
            return "[INFO] systemctl nao encontrado neste ambiente Linux (container ou init alternativo)."
        try:
            raw = subprocess.check_output(
                ["systemctl", "--failed", "--no-legend", "--no-pager"],
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
            out = raw.decode("utf-8", errors="replace").strip()
        except Exception as exc:
            return "[AVISO] nao foi possivel consultar systemd (%s)" % type(exc).__name__
        if not out:
            return "[OK] systemd: nenhuma unidade com falha."
        lines = ["[AVISO] Unidades systemd com falha:"]
        for ln in out.splitlines()[:20]:
            lines.append("  %s" % ln)
        return "\n".join(lines)

    def do_env_compat(self) -> str:
        has_readline = False
        try:
            import readline  # noqa: F401
            has_readline = True
        except Exception:
            has_readline = False

        in_container = os.path.isfile("/.dockerenv") or os.path.isfile("/run/.containerenv")
        items = [
            ("SO", "%s %s" % (platform.system(), platform.release())),
            ("POSIX", "sim" if os.name == "posix" else "nao (Windows)"),
            ("TTY interativo", "sim" if sys.stdout.isatty() else "nao (pipe/nao-interativo)"),
            ("readline (tab/historico)", "disponivel" if has_readline else "indisponivel (fallback ativo)"),
            ("WSL2", "sim" if _is_wsl() else "nao"),
            ("Container", "sim" if in_container else "nao"),
            ("systemctl", "disponivel" if shutil.which("systemctl") else "nao encontrado"),
            ("ufw", "disponivel" if shutil.which("ufw") else "nao encontrado"),
            ("Kali / Win-KeX", "Kali=%s | kex=%s" % (
                "SIM" if _read_os_release().get("ID", "").lower() == "kali" else "nao",
                "OK" if shutil.which("kex") else "ausente",
            )),
        ]
        lines = ["Compatibilidade do ambiente Linux/POSIX:"]
        for k, v in items:
            lines.append("  %-26s: %s" % (k, v))
        return "\n".join(lines)

    def do_isolation_audit(self) -> str:
        from onixos.security.isolation import format_isolation_report

        return format_isolation_report()

    def do_isolation_plan(self, domain: str = "", command: str = "id") -> str:
        from onixos.security.isolation import build_isolated_command

        dom = str(domain or (getattr(self.config, "security_domain", "work") if self.config else "work")).strip().lower()
        argv = [tok for tok in str(command or "id").split() if tok]
        wrapped = build_isolated_command(dom, argv)
        return "Plano de execucao confinada (dominio=%s):\n  argv: %s" % (dom, " ".join(wrapped))

    def do_containers_audit(self) -> str:
        runtimes = {}
        for rt in ("docker", "podman", "flatpak", "lxc", "firecracker", "qemu-system-x86_64", "wsl"):
            p = shutil.which(rt)
            if p:
                runtimes[rt] = p
        lines = [
            "=== Auditoria de Conteineres, MicroVMs & Sandboxes ===",
            "  Plataforma       : %s" % platform.system(),
            "  Dentro container : %s" % ("sim" if (os.path.isfile("/.dockerenv") or os.path.isfile("/run/.containerenv")) else "nao"),
            "  WSL2 ativo       : %s" % ("sim" if _is_wsl() else "nao"),
        ]
        if runtimes:
            for k, v in sorted(runtimes.items()):
                lines.append("  [OK] %-18s -> %s" % (k, v))
        else:
            lines.append("  [INFO] Nenhum runtime OCI/MicroVM encontrado no PATH.")
        return "\n".join(lines)
