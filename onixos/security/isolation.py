"""Isolamento de Kernel por Dominio (Linux Namespaces / bwrap / cgroups v2 / Win32).

Fornece auditoria de primitivas de isolamento do hospedeiro e geracao segura de
comandos confinados (estilo Qubes OS / Bubblewrap / OpenBSD unveil) sem dependencias.
"""

import os
import platform
import shutil
import sys


def isolation_posture() -> dict:
    """Detecta capacidades reais de isolamento do kernel atual."""
    is_linux = sys.platform.startswith("linux")
    unshare_bin = shutil.which("unshare") if is_linux else None
    bwrap_bin = shutil.which("bwrap") if is_linux else None
    flatpak_bin = shutil.which("flatpak") if is_linux else None

    cgroups_v2 = os.path.isfile("/sys/fs/cgroup/cgroup.controllers") if is_linux else False
    lsm_list = ""
    if is_linux and os.path.isfile("/sys/kernel/security/lsm"):
        try:
            with open("/sys/kernel/security/lsm", "r", encoding="ascii", errors="replace") as fh:
                lsm_list = fh.read().strip()
        except OSError:
            pass

    userns_ok = False
    if is_linux:
        p_ns = "/proc/sys/kernel/unprivileged_userns_clone"
        if os.path.isfile(p_ns):
            try:
                with open(p_ns, "r", encoding="ascii", errors="replace") as fh:
                    userns_ok = fh.read().strip() == "1"
            except OSError:
                pass
        else:
            userns_ok = os.path.isdir("/proc/self/ns")

    seccomp_avail = False
    if is_linux and os.path.isfile("/proc/self/status"):
        try:
            with open("/proc/self/status", "r", encoding="ascii", errors="replace") as fh:
                seccomp_avail = "Seccomp:" in fh.read()
        except OSError:
            pass

    return {
        "platform": platform.system(),
        "is_linux": is_linux,
        "unshare_available": bool(unshare_bin),
        "bwrap_available": bool(bwrap_bin),
        "flatpak_available": bool(flatpak_bin),
        "cgroups_v2": cgroups_v2,
        "user_namespaces": userns_ok,
        "seccomp_kernel": seccomp_avail,
        "landlock_lsm": "landlock" in lsm_list.lower(),
        "apparmor_lsm": "apparmor" in lsm_list.lower(),
        "selinux_lsm": "selinux" in lsm_list.lower(),
        "lsm_active": lsm_list or ("Win32-Mitigations" if sys.platform.startswith("win") else "desconhecido"),
    }


def build_isolated_command(domain: str, argv: list, rw_paths: list = None) -> list:
    """Monta argv confinado para o dominio de seguranca usando bwrap/unshare quando disponivel."""
    dom = str(domain or "work").strip().lower()
    cmd = list(argv or [])
    if not cmd:
        return []
    if not sys.platform.startswith("linux"):
        return cmd

    bwrap = shutil.which("bwrap")
    if bwrap:
        wrapped = [bwrap, "--die-with-parent", "--new-session", "--unshare-pid", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]
        if dom == "untrusted":
            wrapped.extend(["--unshare-net", "--ro-bind", "/", "/"])
        elif dom in ("vault", "soc"):
            wrapped.extend(["--unshare-net", "--ro-bind", "/", "/"])
            for p in (rw_paths or []):
                wrapped.extend(["--bind", p, p])
        else:
            wrapped.extend(["--ro-bind", "/", "/"])
            for p in (rw_paths or []):
                wrapped.extend(["--bind", p, p])
        wrapped.append("--")
        wrapped.extend(cmd)
        return wrapped

    unshare = shutil.which("unshare")
    if unshare and dom in ("untrusted", "vault"):
        return [unshare, "--user", "--map-root-user", "--net", "--"] + cmd

    return cmd


def format_isolation_report() -> str:
    st = isolation_posture()
    lines = [
        "=== Auditoria de Isolamento de Kernel & Namespaces ===",
        "  Plataforma       : %s" % st["platform"],
        "  LSMs ativos      : %s" % st["lsm_active"],
        "  Seccomp-BPF      : %s" % ("SIM" if st["seccomp_kernel"] else "nao/Windows"),
        "  Landlock LSM     : %s" % ("SIM" if st["landlock_lsm"] else "nao"),
        "  AppArmor/SELinux : AppArmor=%s | SELinux=%s" % ("SIM" if st["apparmor_lsm"] else "nao", "SIM" if st["selinux_lsm"] else "nao"),
        "  cgroups v2       : %s" % ("ATIVO" if st["cgroups_v2"] else "indisponivel"),
        "  User Namespaces  : %s" % ("ATIVO" if st["user_namespaces"] else "indisponivel"),
        "  Bubblewrap/Flatpk: bwrap=%s | unshare=%s | flatpak=%s" % (
            "OK" if st["bwrap_available"] else "ausente",
            "OK" if st["unshare_available"] else "ausente",
            "OK" if st["flatpak_available"] else "ausente",
        ),
        "  Politica Dominio : untrusted=rede-bloqueada+RO | vault=rede-bloqueada | work=jail+s/N",
    ]
    return "\n".join(lines)
