#!/usr/bin/env python3
"""Onix Disk Creator v1.1.0 - gerador executavel de midia/disco de instalacao do Onix OS.

Funciona 100% em Python stdlib (zero dependencias externas) em Windows, Linux e macOS.
Recursos v1.1.0:
    - Deteccao instantanea de pendrives USB via ctypes Win32 (zero PowerShell) / Linux mounts
    - Perfis: Disco Dedicado UEFI, Dual-Boot Windows/Linux e BIOS/Legacy
    - Suporte integrado a LUKS2 (--encrypt), UEFI Secure Boot (--secure-boot), ZRAM, Firmware e Blue Team
    - Embute answer-file opcional (onix-answer.conf) para instalacao unattended em frotas
    - Geracao assincrona na GUI (thread dedicada sem travar janela)
    - Verificacao SHA-256 estrita (detecta alteracao, remocao e arquivos extras injetados)
"""

import argparse
import ctypes
import hashlib
import json
import os
import platform
import shutil
import string
import subprocess
import sys
import tempfile
import threading
import time
import zipfile

VERSION = "7.0.0"

SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "dist", "build", "target", "node_modules", ".onix_timetravel"}
SKIP_FILES = {
    "onix-os.zip",
    "onix-disk-creator.pyz",
    ".onix_audit.jsonl",
    ".onix_audit.jsonl.lock",
    ".onix_fim_baseline.json",
    ".onix_canaries.json",
    ".onix_history",
    ".onix_semantic_memory.db",
    ".onix_brain_plasticity.json",
    ".onix_v7_decision_ledger.db",
    ".onix_v7_decision_ledger.db.lock",
    ".onix_vault.json",
    ".onix_app_perms.json",
    ".onix_firewall_l7.json",
}


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def find_project_root(explicit: str = "") -> str:
    candidates = []
    if explicit:
        candidates.append(explicit)
    exe_dir = os.path.dirname(os.path.abspath(__file__))
    candidates.extend([
        os.getcwd(),
        exe_dir,
        os.path.dirname(exe_dir),
    ])
    for cand in candidates:
        if not cand:
            continue
        root = os.path.abspath(cand)
        if os.path.isfile(os.path.join(root, "main.py")) and os.path.isdir(os.path.join(root, "onixos")):
            return root
    raise FileNotFoundError(
        "Projeto Onix OS nao encontrado (esperado main.py e onixos/). Use --source <pasta>."
    )


def list_removable_drives() -> list:
    """Lista apenas unidades USB removiveis (nunca retorna C:\\ ou disco do sistema)."""
    drives = []
    if sys.platform.startswith("win"):
        try:
            k32 = ctypes.windll.kernel32
            bitmask = k32.GetLogicalDrives()
            sys_drive = os.environ.get("SystemDrive", "C:").upper()
            for idx, letter in enumerate(string.ascii_uppercase):
                if not (bitmask & (1 << idx)):
                    continue
                root = "%s:\\" % letter
                if root.upper().startswith(sys_drive):
                    continue
                # DRIVE_REMOVABLE = 2
                if k32.GetDriveTypeW(root) != 2:
                    continue
                vol_buf = ctypes.create_unicode_buffer(128)
                label = "USB"
                if k32.GetVolumeInformationW(root, vol_buf, 128, None, None, None, None, 0):
                    label = vol_buf.value.strip() or "USB"
                size_txt = "?"
                try:
                    total_gb = shutil.disk_usage(root).total / (1024 ** 3)
                    size_txt = "%.1fGB" % total_gb
                except OSError:
                    pass
                drives.append((root, "%s (%s, %s)" % (root, label, size_txt)))
        except Exception:
            pass
    elif sys.platform.startswith("linux"):
        for base in ("/media", "/run/media", "/mnt"):
            if os.path.isdir(base):
                try:
                    for entry in sorted(os.listdir(base)):
                        full = os.path.join(base, entry)
                        if os.path.ismount(full):
                            drives.append((full, full))
                except OSError:
                    pass
    return drives


def _is_safe_usb_target(target_dir: str) -> bool:
    """Trava de seguranca: impede gravacao na raiz do disco do sistema."""
    norm = os.path.abspath(target_dir)
    if sys.platform.startswith("win"):
        sys_drive = os.environ.get("SystemDrive", "C:").upper()
        if norm.upper() in (sys_drive, sys_drive + "\\"):
            return False
    else:
        if norm in ("/", "/boot", "/etc", "/usr", "/var", "/home"):
            return False
    return True


def _copy_tree_clean(src: str, dst: str, include_onix_core: bool = True, lf_shell: bool = True) -> int:
    count = 0
    for cur, dirs, files in os.walk(src):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        rel_dir = os.path.relpath(cur, src)
        out_dir = dst if rel_dir == "." else os.path.join(dst, rel_dir)
        os.makedirs(out_dir, exist_ok=True)
        for fname in sorted(files):
            if fname in SKIP_FILES or fname.endswith(".pyc") or fname.endswith(".db-wal") or fname.endswith(".db-shm"):
                continue
            if fname == "onix_core.py" and not include_onix_core:
                continue
            src_f = os.path.join(cur, fname)
            dst_f = os.path.join(out_dir, fname)
            if lf_shell and (fname.endswith(".sh") or fname.endswith(".conf")):
                with open(src_f, "rb") as fh:
                    data = fh.read().replace(b"\r\n", b"\n")
                with open(dst_f, "wb") as fh:
                    fh.write(data)
            else:
                shutil.copy2(src_f, dst_f)
            count += 1
    return count


def _build_flag_suffix(blue_team: bool, encrypt: bool, secure_boot: bool, zram: bool, firmware: bool, profile: str) -> str:
    flags = []
    if blue_team:
        flags.append("--blue-team")
    if encrypt:
        flags.append("--encrypt")
    if secure_boot and profile != "bios":
        flags.append("--secure-boot")
    if zram:
        flags.append("--zram")
    if firmware:
        flags.append("--firmware")
    return (" " + " ".join(flags)) if flags else ""


def _autorun_script(
    profile: str,
    blue_team: bool,
    encrypt: bool = False,
    secure_boot: bool = False,
    zram: bool = False,
    firmware: bool = False,
    has_answer_file: bool = False,
) -> str:
    extra = _build_flag_suffix(blue_team, encrypt, secure_boot, zram, firmware, profile)
    if profile == "dual-boot":
        hint = "sudo bash onix-installer/onix-install.sh --dual-boot --root-part /dev/sdXN --efi-part /dev/sdX1 --windows-rtc" + extra
    elif profile == "bios":
        hint = "sudo bash onix-installer/onix-install.sh --disk /dev/sdX --bios" + extra
    else:
        hint = "sudo bash onix-installer/onix-install.sh --disk /dev/sdX" + extra

    answer_hint = (
        'echo "  [Unattended] sudo bash ${MEDIA_DIR}/onix-installer/onix-install.sh --answer-file ${MEDIA_DIR}/onix-answer.conf --dry-run"\n'
        if has_answer_file
        else ""
    )

    return (
        "#!/usr/bin/env bash\n"
        "# Onix OS - Assistente da Midia de Instalacao (v" + VERSION + ")\n"
        "# Execute a partir de um ambiente Linux Live: sudo bash AUTORUN_ONIX.sh\n"
        "set -euo pipefail\n\n"
        'MEDIA_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"\n'
        'echo "============================================================"\n'
        'echo "  ONIX OS - MIDIA OFICIAL DE INSTALACAO (Perfil: ' + profile + ')"\n'
        'echo "============================================================"\n'
        'if [ -f "${MEDIA_DIR}/SHA256SUMS.txt" ] && command -v sha256sum >/dev/null 2>&1; then\n'
        '    echo "[1/3] Verificando integridade SHA-256 da midia..."\n'
        '    (cd "${MEDIA_DIR}" && sha256sum -c --quiet SHA256SUMS.txt) && echo "[OK] Midia 100% integra."\n'
        "fi\n"
        'echo ""\n'
        'echo "[2/3] Diagnostico rapido do ambiente live:"\n'
        'bash "${MEDIA_DIR}/onix-installer/onix-install.sh" --check-env || true\n'
        'echo ""\n'
        'echo "[3/3] Discos disponiveis nesta maquina:"\n'
        'lsblk -o NAME,SIZE,MODEL,SERIAL,FSTYPE,MOUNTPOINT 2>/dev/null || true\n'
        'echo ""\n'
        'echo "Modos de instalacao disponiveis:"\n'
        'echo "  [Guiado]     sudo bash ${MEDIA_DIR}/onix-installer/onix-install.sh --interactive"\n'
        'echo "  [Perfil]     ' + hint + '"\n'
        + answer_hint
        + 'echo ""\n'
        'echo "Dica: adicione --dry-run para simular sem tocar no disco."\n'
    )


def _readme_boot_text(
    profile: str,
    blue_team: bool,
    encrypt: bool = False,
    secure_boot: bool = False,
    zram: bool = False,
    firmware: bool = False,
) -> str:
    extra = _build_flag_suffix(blue_team, encrypt, secure_boot, zram, firmware, profile)
    return (
        "ONIX OS - DISCO DE INSTALACAO (v%s)\n"
        "====================================\n\n"
        "Perfil selecionado : %s\n"
        "Criptografia LUKS2 : %s\n"
        "UEFI Secure Boot   : %s\n"
        "Swap ZRAM (zstd)   : %s\n"
        "Defesa Blue Team   : %s\n"
        "Firmware Hardware  : %s\n\n"
        "COMO INSTALAR (ASSISTENTE GUIADO OU CLI):\n"
        "1. Inicie o computador com um pendrive Linux Live (Debian/Ubuntu Live).\n"
        "2. Conecte esta midia (ou copie esta pasta) e abra o terminal.\n"
        "3. Verifique a integridade e ambiente live:\n"
        "     sudo bash AUTORUN_ONIX.sh\n"
        "4. Instalacao guiada passo a passo (RECOMENDADO):\n"
        "     sudo bash onix-installer/onix-install.sh --interactive\n"
        "5. Disco dedicado (CLI direta):\n"
        "     sudo bash onix-installer/onix-install.sh --disk /dev/sdX%s\n"
        "6. Dual-Boot com Windows/Linux (sem apagar o sistema atual):\n"
        "     sudo bash onix-installer/onix-install.sh --dual-boot --root-part /dev/sdX5 --efi-part /dev/sdX1 --windows-rtc%s\n\n"
        "MODO PORTATIL & AMNESICO (SEM FORMATAR):\n"
        "- No Windows ou Linux com Python 3.10+, execute: python main.py (ou OnixDesktop.bat)\n"
        "- Modo Amnesico RAM-Only (zero rastros): python main.py --amnesic\n"
        "- Instalador Standalone Universal: python install_onix_standalone.py --wizard\n"
        % (
            VERSION,
            profile,
            "ativado (AES-XTS-512 + Argon2id)" if encrypt else "opcional (--encrypt)",
            "ativado (shim-signed + GRUB)" if (secure_boot and profile != "bios") else "opcional (--secure-boot)",
            "ativado (zstd 25% RAM)" if zram else "opcional (--zram)",
            "ativado (ufw, fail2ban, lynis, apparmor)" if blue_team else "padrao",
            "incluido (firmware-linux)" if firmware else "opcional (--firmware)",
            extra,
            extra,
        )
    )


def build_install_disk(
    source_root: str,
    output_dir: str,
    profile: str = "dedicated",
    blue_team: bool = True,
    encrypt: bool = False,
    secure_boot: bool = False,
    zram: bool = False,
    firmware: bool = False,
    include_onix_core: bool = True,
    answer_file: str = "",
    zip_out: str = "",
    iso_out: str = "",
    log_cb=None,
) -> dict:
    """Gera a midia completa de instalacao do Onix OS com manifesto e SHA256SUMS."""
    def log(msg: str) -> None:
        if log_cb is not None:
            log_cb(msg)

    if not _is_safe_usb_target(output_dir):
        raise ValueError("Destino recusado por trava de seguranca: %s" % output_dir)

    src = os.path.abspath(source_root)
    out = os.path.abspath(output_dir)
    if os.path.abspath(out) == src:
        raise ValueError("Destino nao pode ser igual a pasta fonte do projeto.")

    os.makedirs(out, exist_ok=True)
    log("[1/5] Copiando Onix OS e onix-installer (normalizando scripts para LF)...")

    copied = 0
    for item in ("main.py", "pyproject.toml", "install_onix_standalone.py", "LICENSE", "NOTICE", "README.md", "CHANGELOG.md", "ARQUITETURA.md", "PROMPT_MESTRE.md"):
        p = os.path.join(src, item)
        if os.path.isfile(p):
            shutil.copy2(p, os.path.join(out, item))
            copied += 1

    for folder in ("onixos", "integrations", "linux", "onix-installer", "native", "web-dashboard", "scripts", "docs"):
        sdir = os.path.join(src, folder)
        if os.path.isdir(sdir):
            copied += _copy_tree_clean(
                sdir,
                os.path.join(out, folder),
                include_onix_core=include_onix_core,
                lf_shell=True,
            )

    has_answer = False
    if answer_file:
        af_src = os.path.abspath(answer_file)
        if not os.path.isfile(af_src):
            raise FileNotFoundError("Answer-file nao encontrado: %s" % af_src)
        with open(af_src, "rb") as fh:
            af_data = fh.read().replace(b"\r\n", b"\n")
        with open(os.path.join(out, "onix-answer.conf"), "wb") as fh:
            fh.write(af_data)
        has_answer = True

    log("[2/5] Gerando AUTORUN_ONIX.sh, README_BOOT.txt e MANIFEST.json...")
    autorun_path = os.path.join(out, "AUTORUN_ONIX.sh")
    with open(autorun_path, "wb") as fh:
        fh.write(
            _autorun_script(
                profile,
                blue_team,
                encrypt=encrypt,
                secure_boot=secure_boot,
                zram=zram,
                firmware=firmware,
                has_answer_file=has_answer,
            ).encode("utf-8")
        )
    if os.name == "posix":
        os.chmod(autorun_path, 0o755)

    readme_path = os.path.join(out, "README_BOOT.txt")
    with open(readme_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(
            _readme_boot_text(
                profile,
                blue_team,
                encrypt=encrypt,
                secure_boot=secure_boot,
                zram=zram,
                firmware=firmware,
            )
        )

    manifest = {
        "creator_version": VERSION,
        "created_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host_os": "%s %s" % (platform.system(), platform.release()),
        "profile": profile,
        "blue_team": bool(blue_team),
        "encrypt_luks2": bool(encrypt),
        "secure_boot": bool(secure_boot and profile != "bios"),
        "zram": bool(zram),
        "firmware": bool(firmware),
        "answer_file_embedded": has_answer,
        "include_onix_core": bool(include_onix_core),
        "files_copied": copied,
    }
    manifest_path = os.path.join(out, "MANIFEST.json")
    with open(manifest_path, "w", encoding="utf-8", newline="\n") as fh:
        json.dump(manifest, fh, indent=2, sort_keys=True)

    log("[3/5] Calculando checksums SHA-256 (SHA256SUMS.txt)...")
    sums = []
    for cur, dirs, files in os.walk(out):
        dirs.sort()
        for fname in sorted(files):
            if fname == "SHA256SUMS.txt":
                continue
            full = os.path.join(cur, fname)
            rel = os.path.relpath(full, out).replace("\\", "/")
            sums.append("%s  %s" % (sha256_file(full), rel))
    sums_path = os.path.join(out, "SHA256SUMS.txt")
    with open(sums_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(sums) + "\n")

    zip_created = ""
    if zip_out:
        log("[4/5] Empacotando imagem ZIP: %s" % zip_out)
        zpath = os.path.abspath(zip_out)
        with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as zf:
            for cur, dirs, files in os.walk(out):
                dirs.sort()
                for fname in sorted(files):
                    full = os.path.join(cur, fname)
                    rel = os.path.relpath(full, out).replace("\\", "/")
                    zf.write(full, os.path.join("onix-install-disk", rel))
        zip_created = zpath

    iso_created = ""
    if iso_out:
        tool = shutil.which("xorriso") or shutil.which("genisoimage") or shutil.which("mkisofs")
        if tool:
            log("[5/5] Gerando imagem ISO via %s: %s" % (os.path.basename(tool), iso_out))
            iso_abs = os.path.abspath(iso_out)
            if os.path.basename(tool).startswith("xorriso"):
                cmd = [tool, "-as", "mkisofs", "-R", "-J", "-V", "ONIX_OS", "-o", iso_abs, out]
            else:
                cmd = [tool, "-R", "-J", "-V", "ONIX_OS", "-o", iso_abs, out]
            subprocess.check_call(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            iso_created = iso_abs
        else:
            log("[AVISO] xorriso/mkisofs nao encontrado neste SO; ISO pulada (pasta e ZIP prontos).")

    log("[OK] Disco de instalacao gerado com sucesso (%d arquivos verificados)." % len(sums))
    return {
        "output_dir": out,
        "file_count": len(sums),
        "zip_path": zip_created,
        "iso_path": iso_created,
    }


def verify_install_disk(target_dir: str, strict_extra: bool = True):
    """Valida checksums SHA-256 (e arquivos extras nao listados). Retorna (ok, total, msg)."""
    out = os.path.abspath(target_dir)
    sums_path = os.path.join(out, "SHA256SUMS.txt")
    if not os.path.isfile(sums_path):
        return False, 0, "SHA256SUMS.txt nao encontrado em %s" % out
    expected_map = {}
    with open(sums_path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            if "  " not in line:
                return False, len(expected_map), "linha malformada em SHA256SUMS.txt"
            expected, rel = line.split("  ", 1)
            expected_map[rel] = expected

    total = 0
    for rel, expected in sorted(expected_map.items()):
        full = os.path.join(out, rel.replace("/", os.sep))
        if not os.path.isfile(full):
            return False, total, "arquivo ausente: %s" % rel
        actual = sha256_file(full)
        if actual != expected:
            return False, total, "hash divergente em %s" % rel
        total += 1

    if strict_extra:
        for cur, dirs, files in os.walk(out):
            dirs.sort()
            for fname in sorted(files):
                if fname == "SHA256SUMS.txt":
                    continue
                full = os.path.join(cur, fname)
                rel = os.path.relpath(full, out).replace("\\", "/")
                if rel not in expected_map:
                    return False, total, "arquivo extra nao assinado encontrado: %s" % rel

    return True, total, "integridade 100%% verificada (%d arquivo(s))" % total


def run_selftest(source_root: str) -> int:
    tmpdir = tempfile.mkdtemp(prefix="onix_disk_creator_test_")
    try:
        out_dir = os.path.join(tmpdir, "media")
        zip_path = os.path.join(tmpdir, "media.zip")
        ans_path = os.path.join(tmpdir, "sample-answer.conf")
        with open(ans_path, "w", encoding="utf-8") as fh:
            fh.write("HOSTNAME=onix-test\nENCRYPT_ROOT=1\nENABLE_ZRAM=1\n")

        res = build_install_disk(
            source_root=source_root,
            output_dir=out_dir,
            profile="dual-boot",
            blue_team=True,
            encrypt=True,
            secure_boot=True,
            zram=True,
            firmware=True,
            answer_file=ans_path,
            zip_out=zip_path,
        )
        ok, total, msg = verify_install_disk(out_dir)
        assert ok and total > 20, "verificacao falhou: %s" % msg
        assert os.path.isfile(zip_path), "zip nao gerado"
        assert os.path.isfile(os.path.join(out_dir, "AUTORUN_ONIX.sh")), "AUTORUN ausente"
        assert os.path.isfile(os.path.join(out_dir, "onix-answer.conf")), "answer-file ausente"

        # 1. Testa deteccao de arquivo extra injetado
        extra_f = os.path.join(out_dir, "injetado.txt")
        with open(extra_f, "w", encoding="utf-8") as fh:
            fh.write("extra\n")
        ok_extra, _, msg_extra = verify_install_disk(out_dir)
        assert (not ok_extra) and "extra" in msg_extra, "nao detectou arquivo extra"
        os.unlink(extra_f)

        # 2. Testa deteccao de adulteracao de conteudo
        with open(os.path.join(out_dir, "README_BOOT.txt"), "a", encoding="utf-8") as fh:
            fh.write("tamper\n")
        ok_after, _, _ = verify_install_disk(out_dir)
        assert not ok_after, "nao detectou adulteracao"
        print("[OK] Onix Disk Creator v%s selftest aprovado (%d arquivos, zip=%s)" % (VERSION, res["file_count"], os.path.basename(zip_path)))
        return 0
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def launch_gui(default_source: str) -> int:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    root = tk.Tk()
    root.title("Onix OS - Gerador de Disco de Instalacao v%s" % VERSION)
    root.geometry("720x600")
    root.configure(bg="#111827")

    style = ttk.Style()
    try:
        style.theme_use("clam")
    except Exception:
        pass
    style.configure("TFrame", background="#111827")
    style.configure("TLabel", background="#111827", foreground="#E5E7EB", font=("Segoe UI", 10))
    style.configure("Header.TLabel", background="#111827", foreground="#38BDF8", font=("Segoe UI", 14, "bold"))
    style.configure("TCheckbutton", background="#111827", foreground="#E5E7EB")
    style.configure("TRadiobutton", background="#111827", foreground="#E5E7EB")

    main_frame = ttk.Frame(root, padding=16)
    main_frame.pack(fill=tk.BOTH, expand=True)

    ttk.Label(main_frame, text="ONIX OS - Gerador de Disco de Instalacao v%s" % VERSION, style="Header.TLabel").pack(anchor="w")
    ttk.Label(main_frame, text="Cria midia bootavel/dual-boot com LUKS2, Secure Boot, ZRAM e verificacao SHA-256.").pack(anchor="w", pady=(0, 12))

    dest_var = tk.StringVar(value=os.path.join(default_source, "dist", "onix-install-disk"))
    row_dest = ttk.Frame(main_frame)
    row_dest.pack(fill=tk.X, pady=4)
    ttk.Label(row_dest, text="Destino (Pasta ou USB):", width=22).pack(side=tk.LEFT)
    ttk.Entry(row_dest, textvariable=dest_var).pack(side=tk.LEFT, fill=tk.X, expand=True, padx=6)

    def pick_dest():
        chosen = filedialog.askdirectory(title="Selecione pasta destino ou unidade USB")
        if chosen:
            dest_var.set(chosen)

    ttk.Button(row_dest, text="Escolher...", command=pick_dest).pack(side=tk.LEFT)

    usb_frame = ttk.Frame(main_frame)
    usb_frame.pack(fill=tk.X, pady=4)
    ttk.Label(usb_frame, text="Pendrive USB detectado:", width=22).pack(side=tk.LEFT)
    usb_combo = ttk.Combobox(usb_frame, state="readonly")
    usb_combo.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=6)
    usb_map = {}

    def refresh_usb():
        usb_map.clear()
        found = list_removable_drives()
        labels = []
        for path, lbl in found:
            usb_map[lbl] = path
            labels.append(lbl)
        usb_combo["values"] = labels or ["(nenhum pendrive removivel detectado)"]
        usb_combo.current(0)

    def use_usb():
        sel = usb_combo.get()
        if sel in usb_map:
            dest_var.set(os.path.join(usb_map[sel], "ONIX_INSTALL"))

    ttk.Button(usb_frame, text="Usar USB", command=use_usb).pack(side=tk.LEFT, padx=(0, 4))
    ttk.Button(usb_frame, text="Atualizar", command=refresh_usb).pack(side=tk.LEFT)
    refresh_usb()

    profile_var = tk.StringVar(value="dedicated")
    prof_frame = ttk.Frame(main_frame)
    prof_frame.pack(fill=tk.X, pady=8)
    ttk.Label(prof_frame, text="Perfil de Instalacao:", width=22).pack(side=tk.LEFT)
    ttk.Radiobutton(prof_frame, text="Disco Dedicado (UEFI)", variable=profile_var, value="dedicated").pack(side=tk.LEFT, padx=6)
    ttk.Radiobutton(prof_frame, text="Dual-Boot Win/Linux", variable=profile_var, value="dual-boot").pack(side=tk.LEFT, padx=6)
    ttk.Radiobutton(prof_frame, text="BIOS/Legacy", variable=profile_var, value="bios").pack(side=tk.LEFT, padx=6)

    blueteam_var = tk.BooleanVar(value=True)
    encrypt_var = tk.BooleanVar(value=True)
    secboot_var = tk.BooleanVar(value=False)
    zram_var = tk.BooleanVar(value=True)
    firmware_var = tk.BooleanVar(value=False)
    zip_var = tk.BooleanVar(value=True)
    core_var = tk.BooleanVar(value=True)

    opt_frame = ttk.Frame(main_frame)
    opt_frame.pack(fill=tk.X, pady=4)
    ttk.Checkbutton(opt_frame, text="Criptografia completa LUKS2 (AES-XTS-512 + Argon2id)", variable=encrypt_var).pack(anchor="w")
    ttk.Checkbutton(opt_frame, text="UEFI Secure Boot assinado (shim-signed + GRUB)", variable=secboot_var).pack(anchor="w")
    ttk.Checkbutton(opt_frame, text="Defesa Blue Team (ufw, fail2ban, lynis, apparmor)", variable=blueteam_var).pack(anchor="w")
    ttk.Checkbutton(opt_frame, text="Swap comprimido ZRAM (zstd) + Firmware hardware", variable=zram_var).pack(anchor="w")
    ttk.Checkbutton(opt_frame, text="Incluir firmware-linux (Wi-Fi/GPU hardware real)", variable=firmware_var).pack(anchor="w")
    ttk.Checkbutton(opt_frame, text="Gerar tambem pacote ZIP pronto (onix-install-disk.zip)", variable=zip_var).pack(anchor="w")
    ttk.Checkbutton(opt_frame, text="Incluir integrations/onix_core.py (nucleo Onix IA local)", variable=core_var).pack(anchor="w")

    log_box = tk.Text(main_frame, height=10, bg="#0B1220", fg="#A7F3D0", font=("Consolas", 9))
    log_box.pack(fill=tk.BOTH, expand=True, pady=10)

    def append_log(msg: str) -> None:
        root.after(0, lambda: (log_box.insert(tk.END, msg + "\n"), log_box.see(tk.END)))

    busy = {"running": False}

    def on_generate():
        if busy["running"]:
            return
        log_box.delete("1.0", tk.END)
        target = dest_var.get().strip()
        if not target:
            messagebox.showerror("Erro", "Informe uma pasta destino ou pendrive USB.")
            return
        z_out = os.path.join(os.path.dirname(os.path.abspath(target)), "onix-install-disk.zip") if zip_var.get() else ""
        busy["running"] = True
        gen_btn.configure(state="disabled")

        def worker():
            try:
                res = build_install_disk(
                    source_root=default_source,
                    output_dir=target,
                    profile=profile_var.get(),
                    blue_team=blueteam_var.get(),
                    encrypt=encrypt_var.get(),
                    secure_boot=secboot_var.get(),
                    zram=zram_var.get(),
                    firmware=firmware_var.get(),
                    include_onix_core=core_var.get(),
                    zip_out=z_out,
                    log_cb=append_log,
                )
                root.after(
                    0,
                    lambda: messagebox.showinfo(
                        "Concluido",
                        "Disco de instalacao gerado!\nArquivos: %d\nPasta: %s" % (res["file_count"], res["output_dir"]),
                    ),
                )
            except Exception as exc:
                err_txt = "%s: %s" % (type(exc).__name__, exc)
                append_log("[ERRO] " + err_txt)
                root.after(0, lambda: messagebox.showerror("Erro", err_txt))
            finally:
                busy["running"] = False
                root.after(0, lambda: gen_btn.configure(state="normal"))

        threading.Thread(target=worker, daemon=True).start()

    def on_verify():
        target = dest_var.get().strip()
        ok, total, msg = verify_install_disk(target)
        append_log("[%s] %s" % ("OK" if ok else "ALERTA", msg))
        if ok:
            messagebox.showinfo("Integridade OK", msg)
        else:
            messagebox.showwarning("Falha de Integridade", msg)

    btn_frame = ttk.Frame(main_frame)
    btn_frame.pack(fill=tk.X)
    gen_btn = ttk.Button(btn_frame, text="Gerar Disco de Instalacao", command=on_generate)
    gen_btn.pack(side=tk.LEFT, padx=(0, 8))
    ttk.Button(btn_frame, text="Verificar SHA-256", command=on_verify).pack(side=tk.LEFT)
    ttk.Button(btn_frame, text="Sair", command=root.destroy).pack(side=tk.RIGHT)

    root.mainloop()
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Onix OS - Gerador de Disco de Instalacao v%s" % VERSION)
    parser.add_argument("--source", default="", help="Pasta raiz do projeto Onix OS")
    parser.add_argument("--output", default="", help="Pasta destino ou pendrive USB")
    parser.add_argument("--zip", dest="zip_out", default="", help="Caminho do arquivo ZIP de saida")
    parser.add_argument("--iso", dest="iso_out", default="", help="Caminho da imagem ISO (se xorriso/mkisofs disponivel)")
    parser.add_argument("--profile", choices=("dedicated", "dual-boot", "bios"), default="dedicated")
    parser.add_argument("--blue-team", action="store_true", help="Ativa defesa Blue Team por padrao no assistente")
    parser.add_argument("--encrypt", action="store_true", help="Pre-habilita criptografia LUKS2 no assistente da midia")
    parser.add_argument("--secure-boot", action="store_true", help="Pre-habilita UEFI Secure Boot no assistente")
    parser.add_argument("--zram", action="store_true", help="Pre-habilita swap ZRAM no assistente")
    parser.add_argument("--firmware", action="store_true", help="Pre-habilita firmware-linux no assistente")
    parser.add_argument("--answer-file", default="", metavar="ARQ", help="Embute answer-file (onix-answer.conf) na midia")
    parser.add_argument("--include-onix-core", action="store_true", default=True, help="Inclui integrations/onix_core.py (padrao)")
    parser.add_argument("--exclude-onix-core", action="store_true", help="Omite integrations/onix_core.py (usa StubCore)")
    parser.add_argument("--verify", default="", metavar="PASTA", help="Verifica integridade SHA-256 de uma midia gerada")
    parser.add_argument("--gui", action="store_true", help="Abre interface grafica")
    parser.add_argument("--selftest", action="store_true", help="Executa autoteste do gerador")
    args = parser.parse_args(argv)

    if args.verify:
        ok, _, msg = verify_install_disk(args.verify)
        print("[%s] %s" % ("OK" if ok else "FALHA", msg))
        return 0 if ok else 1

    src = find_project_root(args.source)

    if args.selftest:
        return run_selftest(src)

    if args.output:
        build_install_disk(
            source_root=src,
            output_dir=args.output,
            profile=args.profile,
            blue_team=args.blue_team,
            encrypt=args.encrypt,
            secure_boot=args.secure_boot,
            zram=args.zram,
            firmware=args.firmware,
            include_onix_core=(not args.exclude_onix_core),
            answer_file=args.answer_file,
            zip_out=args.zip_out,
            iso_out=args.iso_out,
            log_cb=print,
        )
        return 0

    return launch_gui(src)


if __name__ == "__main__":
    sys.exit(main())
