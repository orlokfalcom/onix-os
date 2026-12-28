"""NetworkAgent - diagnostico de interfaces, rotas, DNS e postura de firewall.

Verbos fechados (100% somente leitura, sem alteracao de rede):
    interfaces       lista interfaces de rede, estado, MAC e IPs
    routes           exibe tabela de roteamento IPv4 local
    dns_check        audita servidores DNS, DNS-over-TLS e /etc/hosts
    firewall_status  verifica postura de firewall (UFW/nftables/Windows Firewall)
"""

import os
import platform
import shutil
import socket
import subprocess
import sys

from onixos.agents.base_agent import BaseAgent
from onixos.security.native_bridge import get_native_bridge


def _hex_ip_le(hex_str: str) -> str:
    if len(hex_str) != 8:
        return hex_str
    return ".".join(str(int(hex_str[i:i + 2], 16)) for i in (6, 4, 2, 0))


class NetworkAgent(BaseAgent):
    name = "network"
    description = "interfaces de rede, rotas, DNS e postura de firewall"
    capabilities = {"interfaces", "routes", "dns_check", "firewall_status", "vpn_wifi", "dns_doh", "vpn_killswitch", "l7_status", "l7_rule_set", "l7_check"}

    def do_interfaces(self) -> str:
        lines = ["Interfaces de Rede (host: %s):" % socket.gethostname()]
        if sys.platform.startswith("linux"):
            if shutil.which("ip"):
                try:
                    raw = subprocess.check_output(
                        ["ip", "-brief", "addr"],
                        stderr=subprocess.DEVNULL,
                        timeout=5,
                    )
                    for ln in raw.decode("utf-8", errors="replace").splitlines():
                        lines.append("  %s" % ln.strip())
                    return "\n".join(lines)
                except Exception:
                    pass
            net_dir = "/sys/class/net"
            if os.path.isdir(net_dir):
                for iface in sorted(os.listdir(net_dir)):
                    ip_dir = os.path.join(net_dir, iface)
                    st = "?"
                    mac = "?"
                    mtu = "?"
                    for fname, attr in (("operstate", "st"), ("address", "mac"), ("mtu", "mtu")):
                        fp = os.path.join(ip_dir, fname)
                        if os.path.isfile(fp):
                            with open(fp, "r", encoding="ascii", errors="replace") as fh:
                                val = fh.read().strip()
                            if attr == "st":
                                st = val
                            elif attr == "mac":
                                mac = val
                            else:
                                mtu = val
                    lines.append("  %-14s estado=%-8s mac=%-18s mtu=%s" % (iface, st, mac, mtu))
                return "\n".join(lines)

        if sys.platform.startswith("win"):
            try:
                raw = subprocess.check_output(
                    ["ipconfig"],
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                )
                text = raw.decode("cp850", errors="replace")
                kept = []
                for ln in text.splitlines():
                    s = ln.strip()
                    if not s:
                        continue
                    if s.endswith(":") or "IPv4" in s or "IPv6" in s or "Gateway" in s or "Mask" in s or "Sub-rede" in s:
                        kept.append("  " + s)
                if kept:
                    lines.extend(kept[:35])
                    return "\n".join(lines)
            except Exception:
                pass

        # Fallback portavel via socket.getaddrinfo
        try:
            addrs = sorted({info[4][0] for info in socket.getaddrinfo(socket.gethostname(), None)})
            for a in addrs:
                lines.append("  [IP] %s" % a)
        except OSError:
            lines.append("  [INFO] Interfaces indisponiveis.")
        return "\n".join(lines)

    def do_routes(self) -> str:
        if sys.platform.startswith("linux") and os.path.isfile("/proc/net/route"):
            lines = ["Tabela de Rotas IPv4 (/proc/net/route):"]
            lines.append("  %-12s %-16s %-16s %-16s" % ("IFACE", "DESTINO", "GATEWAY", "MASCARA"))
            try:
                with open("/proc/net/route", "r", encoding="ascii", errors="replace") as fh:
                    for raw in fh.readlines()[1:25]:
                        cols = raw.split()
                        if len(cols) < 8:
                            continue
                        lines.append(
                            "  %-12s %-16s %-16s %-16s"
                            % (cols[0], _hex_ip_le(cols[1]), _hex_ip_le(cols[2]), _hex_ip_le(cols[7]))
                        )
            except OSError as exc:
                return "[ERRO] Falha ao ler rotas: %s" % type(exc).__name__
            return "\n".join(lines)

        if sys.platform.startswith("win"):
            try:
                raw = subprocess.check_output(
                    ["route", "print", "-4"],
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                )
                text = raw.decode("cp850", errors="replace")
                lines = ["Tabela de Rotas IPv4 (Windows):"]
                in_active = False
                for ln in text.splitlines():
                    s = ln.strip()
                    if "0.0.0.0" in s:
                        in_active = True
                    if in_active and s:
                        if s.startswith("==="):
                            break
                        lines.append("  " + s)
                        if len(lines) >= 22:
                            break
                return "\n".join(lines)
            except Exception as exc:
                return "[ERRO] Falha ao consultar rotas: %s" % type(exc).__name__

        return "[INFO] Tabela de rotas indisponivel em %s." % platform.system()

    def do_dns_check(self) -> str:
        lines = ["Auditoria de DNS e Resolucao Local:"]
        if sys.platform.startswith("linux"):
            if os.path.isfile("/etc/resolv.conf"):
                ns = []
                with open("/etc/resolv.conf", "r", encoding="utf-8", errors="replace") as fh:
                    for ln in fh:
                        s = ln.strip()
                        if s.startswith("nameserver"):
                            parts = s.split()
                            if len(parts) >= 2:
                                ns.append(parts[1])
                lines.append("  Nameservers   : %s" % (", ".join(ns) or "(nenhum)"))
            dot = "nao configurado"
            if os.path.isfile("/etc/systemd/resolved.conf"):
                try:
                    with open("/etc/systemd/resolved.conf", "r", encoding="utf-8", errors="replace") as fh:
                        txt = fh.read()
                    for ln in txt.splitlines():
                        if ln.strip().startswith("DNSOverTLS="):
                            dot = ln.strip().split("=", 1)[1]
                except OSError:
                    pass
            lines.append("  DNS-over-TLS  : %s" % dot)
            hosts_path = "/etc/hosts"
        elif sys.platform.startswith("win"):
            hosts_path = os.path.join(
                os.environ.get("SystemRoot", r"C:\Windows"),
                "System32",
                "drivers",
                "etc",
                "hosts",
            )
            try:
                raw = subprocess.check_output(
                    ["ipconfig", "/all"],
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                )
                text = raw.decode("cp850", errors="replace")
                dns_lines = [ln.strip() for ln in text.splitlines() if "DNS" in ln and ":" in ln]
                for dl in dns_lines[:6]:
                    lines.append("  %s" % dl)
            except Exception:
                pass
        else:
            hosts_path = "/etc/hosts"

        custom_hosts = 0
        if os.path.isfile(hosts_path):
            try:
                with open(hosts_path, "r", encoding="utf-8", errors="replace") as fh:
                    for ln in fh:
                        s = ln.strip()
                        if not s or s.startswith("#"):
                            continue
                        parts = s.split()
                        if parts and parts[0] not in ("127.0.0.1", "::1", "127.0.1.1"):
                            custom_hosts += 1
            except OSError:
                pass
        tag = "[AVISO]" if custom_hosts > 0 else "[OK]"
        lines.append("  %s Entradas customizadas em hosts: %d" % (tag, custom_hosts))
        return "\n".join(lines)

    def do_firewall_status(self) -> str:
        if sys.platform.startswith("win"):
            wp = get_native_bridge().windows_posture()
            if isinstance(wp, dict):
                dom = wp.get("firewall_domain") == 1
                prv = wp.get("firewall_private") == 1
                pub = wp.get("firewall_public") == 1
                all_on = dom and prv and pub
                return "\n".join([
                    "Postura de Firewall (Windows C# WinGuard): %s" % ("[OK] TODOS ATIVOS" if all_on else "[RISCO] PERFIL INATIVO"),
                    "  Dominio : %s | Privado : %s | Publico : %s"
                    % ("ON" if dom else "OFF", "ON" if prv else "OFF", "ON" if pub else "OFF"),
                ])
            try:
                raw = subprocess.check_output(
                    ["netsh", "advfirewall", "show", "allprofiles", "state"],
                    stderr=subprocess.DEVNULL,
                    timeout=5,
                )
                text = raw.decode("cp850", errors="replace").strip()
                kept = [ln.strip() for ln in text.splitlines() if ln.strip()][:12]
                return "Postura de Firewall (netsh):\n  " + "\n  ".join(kept)
            except Exception as exc:
                return "[AVISO] Nao foi possivel consultar Windows Firewall (%s)." % type(exc).__name__

        if sys.platform.startswith("linux"):
            if shutil.which("ufw"):
                try:
                    raw = subprocess.check_output(["ufw", "status"], stderr=subprocess.STDOUT, timeout=5)
                    return "Postura de Firewall (UFW):\n" + raw.decode("utf-8", errors="replace").strip()
                except Exception:
                    pass
            if shutil.which("nft"):
                try:
                    raw = subprocess.check_output(["nft", "list", "tables"], stderr=subprocess.STDOUT, timeout=5)
                    out = raw.decode("utf-8", errors="replace").strip() or "(nenhuma tabela nftables ativa)"
                    return "Postura de Firewall (nftables):\n  " + out.replace("\n", "\n  ")
                except Exception:
                    pass
            return "[AVISO] Nenhum firewall gerenciavel (ufw/nftables) acessivel sem root."

        return "[INFO] Auditoria de firewall indisponivel em %s." % platform.system()

    def do_vpn_wifi(self) -> str:
        """Audita tuneis VPN (WireGuard/Tailscale/OpenVPN) e Wi-Fi (NetworkManager/netsh)."""
        lines = ["Subsistemas de VPN & Wi-Fi (%s):" % platform.system()]
        if sys.platform.startswith("linux"):
            net_dir = "/sys/class/net"
            vpns = []
            wifis = []
            if os.path.isdir(net_dir):
                for iface in sorted(os.listdir(net_dir)):
                    low = iface.lower()
                    if low.startswith(("wg", "tun", "tap", "tailscale", "zt")):
                        vpns.append(iface)
                    elif low.startswith(("wl", "wifi")):
                        wifis.append(iface)
            lines.append("  VPNs ativas    : %s" % (", ".join(vpns) if vpns else "nenhum tunel detectado"))
            lines.append("  Interfaces WiFi: %s" % (", ".join(wifis) if wifis else "nenhuma"))
            lines.append("  Ferramentas    : nmcli=%s | wg=%s | tailscale=%s" % (
                "OK" if shutil.which("nmcli") else "ausente",
                "OK" if shutil.which("wg") else "ausente",
                "OK" if shutil.which("tailscale") else "ausente",
            ))
        elif sys.platform.startswith("win"):
            lines.append("  VPN / Wi-Fi    : pilha nativa Windows (use 'rede interfaces' para adaptadores ativos)")
            lines.append("  Ferramentas    : netsh=%s | tailscale=%s | wireguard=%s" % (
                "OK" if shutil.which("netsh") else "ausente",
                "OK" if shutil.which("tailscale") else "ausente",
                "OK" if shutil.which("wireguard") else "ausente",
            ))
        else:
            lines.append("  [INFO] Indisponivel nesta plataforma.")
        return "\n".join(lines)

    def do_dns_doh(self) -> str:
        from onixos.core.hardware_ctrl import dns_doh_dot_posture

        return dns_doh_dot_posture()

    def do_vpn_killswitch(self, domain: str = "") -> str:
        from onixos.core.hardware_ctrl import vpn_killswitch_plan

        dom = domain or (getattr(self.config, "security_domain", "vault") if self.config else "vault")
        return vpn_killswitch_plan(dom)

    def _l7(self):
        from onixos.security.firewall_l7 import FirewallL7Engine

        fp = getattr(self.config, "firewall_l7_path", ".onix_fw_l7.json") if self.config else ".onix_fw_l7.json"
        return FirewallL7Engine(fp)

    def do_l7_status(self) -> str:
        fw = self._l7()
        dom = getattr(self.config, "security_domain", "work") if self.config else "work"
        rules = fw.list_rules()
        lines = [
            "=== Firewall Aplicacional L7 (Estilo Little Snitch / OpenSnitch) ===",
            "  Politica padrao : DENY | Dominio atual: %s (kill-switch=%s)" % (dom.upper(), "ON" if dom in ("vault", "untrusted") else "OFF"),
            "  Regras ativas   : %d" % len(rules),
        ]
        for r in rules[:20]:
            lines.append("    - %-24s -> %-16s:%-6s [%s]" % (r["app"], r["dest"], r["port"], r["action"].upper()))
        return "\n".join(lines)

    def do_l7_rule_set(self, app: str = "", action: str = "deny", dest: str = "*", port: str = "*") -> str:
        fw = self._l7()
        try:
            r = fw.set_rule(app, action, dest=dest, port=port)
        except ValueError as exc:
            return "[ERRO] %s" % exc
        return "[OK] Regra L7 aplicada: %s -> %s:%s = %s" % (r["app"], r["dest"], r["port"], r["action"].upper())

    def do_l7_check(self, app: str = "", dest: str = "*", port: str = "443") -> str:
        fw = self._l7()
        dom = getattr(self.config, "security_domain", "work") if self.config else "work"
        ok, reason = fw.evaluate(app, dest=dest, port=port, domain=dom)
        return "[%s] L7 %s -> %s:%s (%s)" % ("PERMITIDO" if ok else "BLOQUEADO", app, dest, port, reason)
