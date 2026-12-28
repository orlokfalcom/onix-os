"""Identidade Multi-Usuario, PAM/Polkit & Hardware Key / FIDO2 Posture (100% stdlib)."""

import getpass
import os
import platform
import shutil
import subprocess
import sys


def identity_posture(rbac_role: str = "operator", security_domain: str = "work") -> dict:
    """Audita sessao de usuario, privilegios administrativos, PAM/Polkit e FIDO2/TPM."""
    user = getpass.getuser()
    is_linux = sys.platform.startswith("linux")
    is_win = sys.platform.startswith("win")
    is_privileged = False
    groups = []
    pam_present = False
    polkit_present = False
    fido2_ready = False
    tpm2_ready = False

    if is_linux:
        is_privileged = hasattr(os, "geteuid") and os.geteuid() == 0
        try:
            import grp

            for g in grp.getgrall():
                if user in g.gr_mem:
                    groups.append(g.gr_name)
        except Exception:
            pass
        if any(g in ("sudo", "wheel", "admin", "root") for g in groups):
            is_privileged = True
        pam_present = os.path.isdir("/etc/pam.d")
        polkit_present = bool(shutil.which("pkexec") or os.path.isdir("/etc/polkit-1"))
        fido2_ready = bool(shutil.which("fido2-token") or os.path.isfile("/lib/x86_64-linux-gnu/security/pam_u2f.so") or os.path.isdir("/dev/hidraw0"))
        tpm2_ready = bool(os.path.exists("/dev/tpmrm0") or os.path.exists("/dev/tpm0"))
    elif is_win:
        try:
            import ctypes

            is_privileged = bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            is_privileged = False
        try:
            raw = subprocess.check_output(["whoami", "/groups"], stderr=subprocess.DEVNULL, timeout=4).decode("utf-8", errors="replace")
            for ln in raw.splitlines():
                if "Administrators" in ln or "Administradores" in ln:
                    groups.append("Administrators")
                elif "Users" in ln or "Usuarios" in ln:
                    groups.append("Users")
        except Exception:
            pass
        fido2_ready = os.path.isfile(os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "webauthn.dll"))
        tpm2_ready = os.path.isfile(os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "tbs.dll"))

    return {
        "user": user,
        "platform": platform.system(),
        "rbac_role": str(rbac_role or "operator"),
        "security_domain": str(security_domain or "work"),
        "is_privileged_host": is_privileged,
        "groups": sorted(set(groups))[:12],
        "pam_present": pam_present,
        "polkit_present": polkit_present,
        "fido2_webauthn_ready": fido2_ready,
        "tpm2_ready": tpm2_ready,
    }


def format_identity_report(rbac_role: str = "operator", security_domain: str = "work") -> str:
    st = identity_posture(rbac_role=rbac_role, security_domain=security_domain)
    lines = [
        "=== Auditoria de Identidade, Multi-Usuario & FIDO2 ===",
        "  Usuario / Sessao  : %s (%s)" % (st["user"], st["platform"]),
        "  Mapeamento RBAC   : role=%s | dominio=%s" % (st["rbac_role"].upper(), st["security_domain"].upper()),
        "  Privilegio Host   : %s (principio do menor privilegio)" % ("ELEVADO/ADMIN" if st["is_privileged_host"] else "PADRAO (nao-admin)"),
        "  Grupos Detectados : %s" % (", ".join(st["groups"]) if st["groups"] else "padrao"),
        "  PAM / Polkit      : PAM=%s | Polkit=%s" % ("OK" if st["pam_present"] else "n/a", "OK" if st["polkit_present"] else "n/a"),
        "  FIDO2 / WebAuthn  : %s | TPM 2.0=%s" % (
            "SUPORTADO" if st["fido2_webauthn_ready"] else "ausente",
            "DISPONIVEL" if st["tpm2_ready"] else "ausente",
        ),
    ]
    return "\n".join(lines)
