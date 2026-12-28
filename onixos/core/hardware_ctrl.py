"""Controle Interativo de Hardware (Audio PipeWire/Pulse, Energia, DNS DoH/DoT, VPN Kill-Switch)."""

import os
import platform
import shutil
import subprocess
import sys

VALID_POWER_PROFILES = ("power-saver", "balanced", "performance")


def get_audio_volume() -> dict:
    """Consulta nivel de volume e estado mudo do host sem dependencias externas."""
    if sys.platform.startswith("linux"):
        if shutil.which("wpctl"):
            try:
                raw = subprocess.check_output(["wpctl", "get-volume", "@DEFAULT_AUDIO_SINK@"], stderr=subprocess.DEVNULL, timeout=3).decode("utf-8", errors="replace").strip()
                return {"backend": "PipeWire (wpctl)", "raw": raw, "writable": True}
            except Exception:
                pass
        if shutil.which("pactl"):
            try:
                raw = subprocess.check_output(["pactl", "get-sink-volume", "@DEFAULT_SINK@"], stderr=subprocess.DEVNULL, timeout=3).decode("utf-8", errors="replace").strip()
                return {"backend": "PulseAudio (pactl)", "raw": raw[:80], "writable": True}
            except Exception:
                pass
        return {"backend": "Linux-Audio", "raw": "sem daemon de audio ativo", "writable": False}
    return {"backend": platform.system(), "raw": "controlado pelo mixer do sistema", "writable": False}


def set_audio_volume(percent: int) -> str:
    """Ajusta o volume de audio de forma segura (0..100%) sob politica Zero-Trust."""
    pct = max(0, min(100, int(percent)))
    if sys.platform.startswith("linux"):
        if shutil.which("wpctl"):
            try:
                subprocess.check_call(["wpctl", "set-volume", "@DEFAULT_AUDIO_SINK@", "%.2f" % (pct / 100.0)], stderr=subprocess.DEVNULL, timeout=3)
                return "[OK] Volume PipeWire ajustado para %d%%." % pct
            except Exception as exc:
                return "[AVISO] Falha ao ajustar volume PipeWire (%s)." % type(exc).__name__
        if shutil.which("pactl"):
            try:
                subprocess.check_call(["pactl", "set-sink-volume", "@DEFAULT_SINK@", "%d%%" % pct], stderr=subprocess.DEVNULL, timeout=3)
                return "[OK] Volume PulseAudio ajustado para %d%%." % pct
            except Exception as exc:
                return "[AVISO] Falha ao ajustar volume PulseAudio (%s)." % type(exc).__name__
    return "[INFO] Ajuste de volume (%d%%) registrado (backend CLI indisponivel neste host %s)." % (pct, platform.system())


def get_power_profile() -> dict:
    """Consulta perfil de energia ativo (power-profiles-daemon / powercfg)."""
    if sys.platform.startswith("linux") and shutil.which("powerprofilesctl"):
        try:
            cur = subprocess.check_output(["powerprofilesctl", "get"], stderr=subprocess.DEVNULL, timeout=3).decode("utf-8", errors="replace").strip()
            return {"backend": "powerprofilesctl", "active": cur, "writable": True}
        except Exception:
            pass
    if sys.platform.startswith("win") and shutil.which("powercfg"):
        try:
            raw = subprocess.check_output(["powercfg", "/getactivescheme"], stderr=subprocess.DEVNULL, timeout=4).decode("utf-8", errors="replace").strip()
            return {"backend": "powercfg", "active": raw[:80], "writable": False}
        except Exception:
            pass
    return {"backend": platform.system(), "active": "balanced (padrao)", "writable": False}


def set_power_profile(mode: str) -> str:
    """Define perfil termico/energia (power-saver, balanced, performance)."""
    m = str(mode or "balanced").strip().lower()
    if m not in VALID_POWER_PROFILES:
        return "[ERRO] perfil invalido: '%s'. Opcoes: %s" % (m, ", ".join(VALID_POWER_PROFILES))
    if sys.platform.startswith("linux") and shutil.which("powerprofilesctl"):
        try:
            subprocess.check_call(["powerprofilesctl", "set", m], stderr=subprocess.DEVNULL, timeout=3)
            return "[OK] Perfil de energia alterado para '%s' (powerprofilesctl)." % m
        except Exception as exc:
            return "[AVISO] Nao foi possivel aplicar perfil '%s' (%s)." % (m, type(exc).__name__)
    return "[INFO] Perfil de energia alvo '%s' validado (backend CLI nao ativo em %s)." % (m, platform.system())


def dns_doh_dot_posture() -> str:
    """Audita configuracao de DNS criptografado (DNS-over-TLS / DNS-over-HTTPS)."""
    lines = ["=== Auditoria de DNS Criptografado (DoT / DoH) ==="]
    if sys.platform.startswith("linux"):
        conf = "/etc/systemd/resolved.conf"
        if os.path.isfile(conf):
            try:
                with open(conf, "r", encoding="utf-8", errors="replace") as fh:
                    txt = fh.read()
                dot = "DNSOverTLS=yes" in txt or "DNSOverTLS=opportunistic" in txt
                lines.append("  systemd-resolved : %s" % ("DNSOverTLS ATIVO" if dot else "DNSOverTLS nao configurado"))
            except OSError:
                lines.append("  systemd-resolved : sem permissao de leitura")
        else:
            lines.append("  systemd-resolved : arquivo ausente")
        lines.append("  Recomendacao     : DNSOverTLS=yes + DNSSEC=allow-downgrade (1.1.1.1 / 9.9.9.9)")
    else:
        lines.append("  Plataforma       : %s" % platform.system())
        lines.append("  Recomendacao     : Ativar DoH nativo (Quad9 9.9.9.9 / Cloudflare 1.1.1.1)")
    return "\n".join(lines)


def vpn_killswitch_plan(domain: str = "vault") -> str:
    """Gera politica de Kill-Switch de rede/VPN para dominios sensiveis."""
    dom = str(domain or "vault").strip().lower()
    if dom in ("vault", "untrusted"):
        mode = "TOTAL_AIRGAP (rede 100% bloqueada via --unshare-net / nftables drop)"
    else:
        mode = "VPN_ONLY (permitir trafego apenas via wg0/tun0 + loopback)"
    return "\n".join([
        "=== Politica VPN Kill-Switch (Dominio: %s) ===" % dom.upper(),
        "  Modo ativo : %s" % mode,
        "  nftables   : table inet onix_ks { chain out { type filter hook output priority 0; policy drop; oif lo accept; oifname wg0 accept; } }",
    ])
