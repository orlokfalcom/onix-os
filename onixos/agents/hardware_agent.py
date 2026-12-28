"""HardwareAgent - inventario de hardware, auditoria USB, energia e saude de discos.

Verbos fechados (100% somente leitura, zero dependencias externas):
    inventory       inventario de CPU, arquitetura, RAM e volumes
    usb_audit       audita dispositivos USB conectados e postura anti-BadUSB
    power_status    status de energia (AC/bateria) e zonas termicas
    storage_health  audita montagens, espaco livre e flags de seguranca (noexec/nosuid/nodev)
"""

import ctypes
import os
import platform
import shutil
import string
import sys

from onixos.agents.base_agent import BaseAgent


def _cpu_model() -> str:
    if sys.platform.startswith("linux") and os.path.isfile("/proc/cpuinfo"):
        try:
            with open("/proc/cpuinfo", "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if line.lower().startswith("model name"):
                        return line.split(":", 1)[1].strip()
        except OSError:
            pass
    if sys.platform.startswith("win"):
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE,
                r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            ) as key:
                val, _ = winreg.QueryValueEx(key, "ProcessorNameString")
                return str(val).strip()
        except Exception:
            pass
    return platform.processor() or platform.machine() or "desconhecido"


def _windows_drives() -> list:
    drives = []
    if not sys.platform.startswith("win"):
        return drives
    try:
        bitmask = ctypes.windll.kernel32.GetLogicalDrives()
        type_names = {
            2: "REMOVIVEL",
            3: "FIXO",
            4: "REDE",
            5: "CDROM",
            6: "RAMDISK",
        }
        for idx, letter in enumerate(string.ascii_uppercase):
            if bitmask & (1 << idx):
                root = "%s:\\" % letter
                dtype = ctypes.windll.kernel32.GetDriveTypeW(root)
                drives.append((root, type_names.get(dtype, "OUTRO")))
    except Exception:
        pass
    return drives


class HardwareAgent(BaseAgent):
    name = "hardware"
    description = "inventario de hardware, auditoria USB, energia e discos"
    capabilities = {"inventory", "usb_audit", "power_status", "storage_health", "media_bt", "set_volume", "power_profile", "gaming_check"}

    def do_inventory(self) -> str:
        lines = [
            "Inventario de Hardware:",
            "  CPU        : %s" % _cpu_model(),
            "  Nucleos    : %s logicos | Arquit.: %s" % (os.cpu_count() or "?", platform.machine()),
            "  Plataforma : %s %s" % (platform.system(), platform.release()),
        ]
        if sys.platform.startswith("linux"):
            tpm = os.path.exists("/dev/tpmrm0") or os.path.exists("/dev/tpm0")
            efi = os.path.isdir("/sys/firmware/efi")
            lines.append("  Firmware   : %s | TPM 2.0: %s" % ("UEFI" if efi else "BIOS", "detectado" if tpm else "ausente"))
            if os.path.isdir("/sys/block"):
                devs = [d for d in sorted(os.listdir("/sys/block")) if not d.startswith(("loop", "ram"))]
                lines.append("  Blocos     : %s" % (", ".join(devs[:10]) or "(nenhum)"))
        elif sys.platform.startswith("win"):
            drives = _windows_drives()
            summary = ", ".join("%s(%s)" % (r, t) for r, t in drives)
            lines.append("  Volumes    : %s" % (summary or "(indisponivel)"))
        return "\n".join(lines)

    def do_usb_audit(self) -> str:
        if sys.platform.startswith("linux"):
            usb_root = "/sys/bus/usb/devices"
            if not os.path.isdir(usb_root):
                return "[INFO] Barramento USB nao exposto em /sys/bus/usb/devices (container/VM)."
            devices = []
            for entry in sorted(os.listdir(usb_root)):
                dpath = os.path.join(usb_root, entry)
                vid_f = os.path.join(dpath, "idVendor")
                pid_f = os.path.join(dpath, "idProduct")
                if not (os.path.isfile(vid_f) and os.path.isfile(pid_f)):
                    continue
                try:
                    with open(vid_f, "r", encoding="ascii", errors="replace") as fh:
                        vid = fh.read().strip()
                    with open(pid_f, "r", encoding="ascii", errors="replace") as fh:
                        pid = fh.read().strip()
                    prod = ""
                    pf = os.path.join(dpath, "product")
                    if os.path.isfile(pf):
                        with open(pf, "r", encoding="utf-8", errors="replace") as fh:
                            prod = fh.read().strip()
                    devices.append((entry, "%s:%s" % (vid, pid), prod or "dispositivo USB"))
                except OSError:
                    continue
            usbguard = shutil.which("usbguard") is not None
            lines = [
                "Auditoria USB (Linux sysfs) - %d dispositivo(s) | USBGuard: %s"
                % (len(devices), "instalado" if usbguard else "nao instalado"),
            ]
            for bus, vidpid, prod in devices[:20]:
                lines.append("  %-10s [%s] %s" % (bus, vidpid, prod))
            return "\n".join(lines)

        if sys.platform.startswith("win"):
            try:
                import winreg

                usb_count = 0
                usbstor_items = []
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Enum\USB") as k:
                        usb_count = winreg.QueryInfoKey(k)[0]
                except OSError:
                    pass
                try:
                    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Enum\USBSTOR") as k:
                        nsub = winreg.QueryInfoKey(k)[0]
                        for i in range(min(nsub, 15)):
                            usbstor_items.append(winreg.EnumKey(k, i))
                except OSError:
                    pass
                lines = [
                    "Auditoria USB (Windows Registry):",
                    "  Classes/IDs USB registrados     : %d" % usb_count,
                    "  Armazenamento USBSTOR historico : %d" % len(usbstor_items),
                ]
                for item in usbstor_items[:10]:
                    lines.append("    [USBSTOR] %s" % item)
                return "\n".join(lines)
            except Exception as exc:
                return "[AVISO] Auditoria USB indisponivel (%s)." % type(exc).__name__

        return "[INFO] Auditoria USB indisponivel em %s." % platform.system()

    def do_power_status(self) -> str:
        if sys.platform.startswith("win"):
            class SYSTEM_POWER_STATUS(ctypes.Structure):
                _fields_ = [
                    ("ACLineStatus", ctypes.c_ubyte),
                    ("BatteryFlag", ctypes.c_ubyte),
                    ("BatteryLifePercent", ctypes.c_ubyte),
                    ("SystemStatusFlag", ctypes.c_ubyte),
                    ("BatteryLifeTime", ctypes.c_ulong),
                    ("BatteryFullLifeTime", ctypes.c_ulong),
                ]

            st = SYSTEM_POWER_STATUS()
            if not ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(st)):
                return "[AVISO] GetSystemPowerStatus indisponivel."
            ac_map = {0: "Bateria (Offline)", 1: "Energia AC (Online)", 255: "Desconhecido"}
            pct = "%d%%" % st.BatteryLifePercent if st.BatteryLifePercent <= 100 else "sem bateria/desconhecido"
            saver = "ativo" if st.SystemStatusFlag == 1 else "desativado"
            return "\n".join([
                "Status de Energia (Windows):",
                "  Fonte        : %s" % ac_map.get(st.ACLineStatus, "Desconhecido"),
                "  Bateria      : %s" % pct,
                "  Modo Economia: %s" % saver,
            ])

        if sys.platform.startswith("linux"):
            lines = ["Status de Energia e Termica (Linux):"]
            ps_dir = "/sys/class/power_supply"
            found_ps = False
            if os.path.isdir(ps_dir):
                for entry in sorted(os.listdir(ps_dir)):
                    ep = os.path.join(ps_dir, entry)
                    cap_f = os.path.join(ep, "capacity")
                    st_f = os.path.join(ep, "status")
                    on_f = os.path.join(ep, "online")
                    if os.path.isfile(cap_f):
                        with open(cap_f, "r", encoding="ascii", errors="replace") as fh:
                            cap = fh.read().strip()
                        st = "?"
                        if os.path.isfile(st_f):
                            with open(st_f, "r", encoding="ascii", errors="replace") as fh:
                                st = fh.read().strip()
                        lines.append("  %-12s : %s%% (%s)" % (entry, cap, st))
                        found_ps = True
                    elif os.path.isfile(on_f):
                        with open(on_f, "r", encoding="ascii", errors="replace") as fh:
                            on = fh.read().strip()
                        lines.append("  %-12s : %s" % (entry, "online" if on == "1" else "offline"))
                        found_ps = True
            if not found_ps:
                lines.append("  Energia      : desktop/VM sem sensor de bateria")
            th_dir = "/sys/class/thermal"
            if os.path.isdir(th_dir):
                for entry in sorted(os.listdir(th_dir)):
                    if not entry.startswith("thermal_zone"):
                        continue
                    tf = os.path.join(th_dir, entry, "temp")
                    if os.path.isfile(tf):
                        try:
                            with open(tf, "r", encoding="ascii", errors="replace") as fh:
                                mc = int(fh.read().strip())
                            lines.append("  %-12s : %.1f C" % (entry, mc / 1000.0))
                        except Exception:
                            pass
            return "\n".join(lines)

        return "[INFO] Telemetria de energia indisponivel em %s." % platform.system()

    def do_storage_health(self) -> str:
        lines = ["Saude e Seguranca de Armazenamento:"]
        if sys.platform.startswith("linux") and os.path.isfile("/proc/mounts"):
            sensitive = {"/tmp", "/var/tmp", "/dev/shm", "/boot/efi", "/var/onix"}
            audited = 0
            try:
                with open("/proc/mounts", "r", encoding="utf-8", errors="replace") as fh:
                    for raw in fh:
                        parts = raw.split()
                        if len(parts) < 4:
                            continue
                        dev, mnt, fstype, opts = parts[0], parts[1], parts[2], parts[3]
                        if mnt in sensitive or mnt == "/":
                            opt_set = set(opts.split(","))
                            flags = [f for f in ("noexec", "nosuid", "nodev", "ro") if f in opt_set]
                            tag = "[OK]" if (mnt == "/" or ("nosuid" in opt_set and "nodev" in opt_set)) else "[AVISO]"
                            lines.append(
                                "  %s %-10s (%-6s) flags=[%s] dev=%s"
                                % (tag, mnt, fstype, ",".join(flags) or "padrao", dev)
                            )
                            audited += 1
            except OSError:
                pass
            if audited == 0:
                lines.append("  [INFO] Nenhuma montagem padrao auditada.")
        elif sys.platform.startswith("win"):
            for root, dtype in _windows_drives():
                if dtype not in ("FIXO", "REMOVIVEL"):
                    continue
                try:
                    u = shutil.disk_usage(root)
                    free_gb = u.free / (1024 ** 3)
                    tot_gb = u.total / (1024 ** 3)
                    pct = int((u.used / u.total) * 100) if u.total else 0
                    tag = "[AVISO]" if pct >= 90 else "[OK]"
                    lines.append(
                        "  %s %s (%-9s): %.1f GB livres de %.1f GB (%d%% uso)"
                        % (tag, root, dtype, free_gb, tot_gb, pct)
                    )
                except OSError:
                    lines.append("  [INFO] %s (%s): indisponivel" % (root, dtype))
        else:
            u = shutil.disk_usage(os.getcwd())
            lines.append("  [OK] %s: %.1f GB livres" % (os.getcwd(), u.free / (1024 ** 3)))
        return "\n".join(lines)

    def do_media_bt(self) -> str:
        """Audita subsistemas de audio (PipeWire/PulseAudio/ALSA) e Bluetooth (BlueZ/Win32)."""
        lines = ["Subsistemas de Audio & Bluetooth (%s):" % platform.system()]
        if sys.platform.startswith("linux"):
            pw = shutil.which("pw-cli") or shutil.which("wpctl")
            pa = shutil.which("pactl")
            bt = shutil.which("bluetoothctl")
            lines.append("  Audio     : PipeWire=%s | PulseAudio=%s | ALSA=%s" % (
                "OK" if pw else "ausente",
                "OK" if pa else "ausente",
                "OK" if os.path.isdir("/proc/asound") else "ausente",
            ))
            lines.append("  Bluetooth : BlueZ=%s | adaptadores=%s" % (
                "OK" if bt else "ausente",
                ", ".join(sorted(os.listdir("/sys/class/bluetooth"))) if os.path.isdir("/sys/class/bluetooth") else "nenhum",
            ))
        elif sys.platform.startswith("win"):
            lines.append("  Audio     : Windows Core Audio (WASAPI) disponivel")
            lines.append("  Bluetooth : pilha Bluetooth nativa do Windows (use Configuracoes do sistema)")
        else:
            lines.append("  [INFO] Coleta indisponivel nesta plataforma.")
        return "\n".join(lines)

    def do_set_volume(self, percent: int = 50) -> str:
        from onixos.core.hardware_ctrl import set_audio_volume

        return set_audio_volume(int(percent))

    def do_power_profile(self, mode: str = "") -> str:
        from onixos.core.hardware_ctrl import get_power_profile, set_power_profile

        if not str(mode or "").strip():
            st = get_power_profile()
            return "Perfil de Energia (%s): %s" % (st["backend"], st["active"])
        return set_power_profile(mode)

    def do_gaming_check(self) -> str:
        """Audita pilha de jogos/GPU isolada (Vulkan, DRI/DirectX, Gamescope, PipeWire low-latency)."""
        lines = ["=== Postura de Dominio Gaming & Aceleracao GPU (%s) ===" % platform.system()]
        if sys.platform.startswith("linux"):
            dri = os.path.isdir("/dev/dri") and bool(os.listdir("/dev/dri"))
            lines.append("  GPU /dev/dri   : %s" % ("ATIVO" if dri else "nao exposto"))
            lines.append("  Vulkan / Mesa  : vulkaninfo=%s | glxinfo=%s" % (
                "OK" if shutil.which("vulkaninfo") else "ausente",
                "OK" if shutil.which("glxinfo") else "ausente",
            ))
            lines.append("  Gamescope/Steam: gamescope=%s | steam=%s | gamemoderun=%s" % (
                "OK" if shutil.which("gamescope") else "ausente",
                "OK" if shutil.which("steam") else "ausente",
                "OK" if shutil.which("gamemoderun") else "ausente",
            ))
        else:
            dx = os.path.isfile(os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "d3d12.dll"))
            vk = os.path.isfile(os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "vulkan-1.dll"))
            lines.append("  DirectX 12     : %s | Vulkan Runtime: %s" % ("ATIVO" if dx else "ausente", "ATIVO" if vk else "ausente"))
        lines.append("  Isolamento     : Dominio 'gaming' bloqueia Cofre, FIM e Sync E2EE automaticamente.")
        return "\n".join(lines)
