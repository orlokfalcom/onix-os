#!/usr/bin/env python3
"""Onix Disk Creator - gerador executavel de midia/disco de instalacao do Onix OS.

Funciona 100% em Python stdlib (zero dependencias externas) em Windows, Linux e macOS.
Modos:
    - GUI (tkinter) ao executar sem argumentos ou com --gui
    - CLI automatizado com --output / --zip / --verify / --selftest
"""

import argparse
import hashlib
import json
import os
import platform
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile

VERSION = "1.0.0"

SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "dist", "build", "target", "node_modules"}
SKIP_FILES = {
    "onix-os.zip",
    "onix-disk-creator.pyz",
    ".onix_audit.jsonl",
    ".onix_fim_baseline.json",
    ".onix_canaries.json",
    ".onix_history",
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
    # Diretorio do .pyz ou do script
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
            raw = subprocess.check_output(
                [
                    "powershell",
                    "-NoProfile",
                    "-Command",
                    "Get-Volume | Where-Object { $_.DriveType -eq 'Removable' -and $_.DriveLetter } "
                    "| ForEach-Object { \"$($_.DriveLetter):\\|$($_.FileSystemLabel)|$([math]::Round($_.Size/1GB,1))GB\" }",
                ],
                stderr=subprocess.DEVNULL,
                timeout=6,
            )
            for ln in raw.decode("utf-8", errors="replace").splitlines():
                ln = ln.strip()
                if not ln or "|" not in ln:
                    continue
                letter, label, size = (ln.split("|") + ["", ""])[:3]
                if letter.upper().startswith("C:"):
                    continue
                drives.append((letter, "%s (%s, %s)" % (letter, label or "USB", size)))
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


def _copy_tree_clean(src: str, dst: str, include_onix_core: bool = False, lf_shell: bool = True) -> int:
    count = 0
    for cur, dirs, files in os.walk(src):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        rel_dir = os.path.relpath(cur, src)
        out_dir = dst if rel_dir == "." else os.path.join(dst, rel_dir)
        os.makedirs(out_dir, exist_ok=True)
        for fname in sorted(files):
            if fname in SKIP_FILES or fname.endswith(".pyc"):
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


def _autorun_script(profile: str, blue_team: bool) -> str:
    extra = " --blue-team" if blue_team else ""
    if profile == "dual-boot":
        hint = "sudo bash onix-installer/onix-install.sh --dual-boot --root-part /dev/sdXN --efi-part /dev/sdX1 --windows-rtc" + extra
    elif profile == "bios":
        hint = "sudo bash onix-installer/onix-install.sh --disk /dev/sdX --bios" + extra
    else:
        hint = "sudo bash onix-installer/onix-install.sh --disk /dev/sdX" + extra

    return (
        "#!/usr/bin/env bash\n"
        "# Onix OS - Assistente da Midia de Instalacao\n"
        "# Execute a partir de um ambiente Linux Live: sudo bash AUTORUN_ONIX.sh\n"
        "set -euo pipefail\n\n"
        'MEDIA_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"\n'
        'echo "============================================================"\n'
        'echo "  ONIX OS - MIDIA OFICIAL DE INSTALACAO (Perfil: ' + profile + ')"\n'
        'echo "============================================================"\n'
        'if [ -f "${MEDIA_DIR}/SHA256SUMS.txt" ] && command -v sha256sum >/dev/null 2>&1; then\n'
        '    echo "[1/2] Verificando integridade SHA-256 da midia..."\n'
        '    (cd "${MEDIA_DIR}" && sha256sum -c --quiet SHA256SUMS.txt) && echo "[OK] Midia integra."\n'
        "fi\n"
        'echo ""\n'
        'echo "[2/2] Discos disponiveis nesta maquina:"\n'
        'lsblk -o NAME,SIZE,MODEL,SERIAL,FSTYPE,MOUNTPOINT 2>/dev/null || true\n'
        'echo ""\n'
        'echo "Comando recomendado para este perfil:"\n'
        'echo "  ' + hint + '"\n'
        'echo ""\n'
        'echo "Para simular sem alterar o disco, adicione --dry-run."\n'
        'echo "Para diagnostico do ambiente live, execute:"\n'
        'echo "  bash ${MEDIA_DIR}/onix-installer/onix-install.sh --check-env"\n'
    )


def _readme_boot_text(profile: str, blue_team: bool) -> str:
    return (
        "ONIX OS - DISCO DE INSTALACAO\n"
        "==============================\n\n"
        "Perfil selecionado : %s\n"
        "Defesa Blue Team   : %s\n\n"
        "COMO INSTALAR (BOOT / DUAL-BOOT):\n"
        "1. Inicie o computador com um pendrive Linux Live (Debian/Ubuntu Live).\n"
        "2. Conecte esta midia (ou copie esta pasta) e abra o terminal.\n"
        "3. Verifique a integridade e liste os discos com:\n"
        "     sudo bash AUTORUN_ONIX.sh\n"
        "4. Disco dedicado (UEFI):\n"
        "     sudo bash onix-installer/onix-install.sh --disk /dev/sdX%s\n"
        "5. Dual-Boot com Windows/Linux (sem apagar o sistema atual):\n"
        "     sudo bash onix-installer/onix-install.sh --dual-boot --root-part /dev/sdX5 --efi-part /dev/sdX1 --windows-rtc%s\n\n"
        "MODO PORTATIL (SEM FORMATAR):\n"
        "- No Windows ou Linux com Python 3.10+, execute: python main.py\n"
        % (
            profile,
            "ativado (ufw, fail2ban, lynis)" if blue_team else "padrao",
            " --blue-team" if blue_team else "",
            " --blue-team" if blue_team else "",
        )
    )


def build_install_disk(
    source_root: str,
    output_dir: str,
    profile: str = "dedicated",
    blue_team: bool = True,
    include_onix_core: bool = False,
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
    for item in ("main.py", "README.md", "ARQUITETURA.md", "PROMPT_MESTRE.md"):
        p = os.path.join(src, item)
        if os.path.isfile(p):
            shutil.copy2(p, os.path.join(out, item))
            copied += 1

    for folder in ("onixos", "integrations", "linux", "onix-installer", "native", "web-dashboard", "scripts"):
        sdir = os.path.join(src, folder)
        if os.path.isdir(sdir):
            copied += _copy_tree_clean(
                sdir,
                os.path.join(out, folder),
                include_onix_core=include_onix_core,
                lf_shell=True,
            )

    log("[2/5] Gerando AUTORUN_ONIX.sh, README_BOOT.txt e MANIFEST.json...")
    autorun_path = os.path.join(out, "AUTORUN_ONIX.sh")
    with open(autorun_path, "wb") as fh:
        fh.write(_autorun_script(profile, blue_team).encode("utf-8"))
    if os.name == "posix":
        os.chmod(autorun_path, 0o755)

    readme_path = os.path.join(out, "README_BOOT.txt")
    with open(readme_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(_readme_boot_text(profile, blue_team))

    manifest = {
        "creator_version": VERSION,
        "created_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "host_os": "%s %s" % (platform.system(), platform.release()),
        "profile": profile,
        "blue_team": bool(blue_team),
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


def verify_install_disk(target_dir: str):
    """Valida todos os checksums SHA-256 de uma midia gerada. Retorna (ok, total, msg)."""
    out = os.path.abspath(target_dir)
    sums_path = os.path.join(out, "SHA256SUMS.txt")
    if not os.path.isfile(sums_path):
        return False, 0, "SHA256SUMS.txt nao encontrado em %s" % out
    total = 0
    with open(sums_path, "r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            if "  " not in line:
                return False, total, "linha malformada em SHA256SUMS.txt"
            expected, rel = line.split("  ", 1)
            full = os.path.join(out, rel.replace("/", os.sep))
            if not os.path.isfile(full):
                return False, total, "arquivo ausente: %s" % rel
            actual = sha256_file(full)
            if actual != expected:
                return False, total, "hash divergente em %s" % rel
            total += 1
    return True, total, "integridade 100%% verificada (%d arquivo(s))" % total


def run_selftest(source_root: str) -> int:
    tmpdir = tempfile.mkdtemp(prefix="onix_disk_creator_test_")
    try:
        out_dir = os.path.join(tmpdir, "media")
        zip_path = os.path.join(tmpdir, "media.zip")
        res = build_install_disk(
            source_root=source_root,
            output_dir=out_dir,
            profile="dual-boot",
            blue_team=True,
            zip_out=zip_path,
        )
        ok, total, msg = verify_install_disk(out_dir)
        assert ok and total > 20, "verificacao falhou: %s" % msg
        assert os.path.isfile(zip_path), "zip nao gerado"
        assert os.path.isfile(os.path.join(out_dir, "AUTORUN_ONIX.sh")), "AUTORUN ausente"
        # Testa deteccao de adulteracao
        with open(os.path.join(out_dir, "README_BOOT.txt"), "a", encoding="utf-8") as fh:
            fh.write("tamper\n")
        ok_after, _, _ = verify_install_disk(out_dir)
        assert not ok_after, "nao detectou adulteracao"
        print("[OK] Onix Disk Creator selftest aprovado (%d arquivos, zip=%s)" % (res["file_count"], os.path.basename(zip_path)))
        return 0
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def launch_gui(default_source: str) -> int:
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk

    root = tk.Tk()
    root.title("Onix OS - Gerador de Disco de Instalacao v%s" % VERSION)
    root.geometry("680x520")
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

    ttk.Label(main_frame, text="ONIX OS - Gerador de Disco de Instalacao", style="Header.TLabel").pack(anchor="w")
    ttk.Label(main_frame, text="Cria midia bootavel/dual-boot com checksums SHA-256 e instalador Debian endurecido.").pack(anchor="w", pady=(0, 12))

    # Pasta destino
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

    # Unidades USB removiveis detectadas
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

    # Perfil
    profile_var = tk.StringVar(value="dedicated")
    prof_frame = ttk.Frame(main_frame)
    prof_frame.pack(fill=tk.X, pady=8)
    ttk.Label(prof_frame, text="Perfil de Instalacao:", width=22).pack(side=tk.LEFT)
    ttk.Radiobutton(prof_frame, text="Disco Dedicado (UEFI)", variable=profile_var, value="dedicated").pack(side=tk.LEFT, padx=6)
    ttk.Radiobutton(prof_frame, text="Dual-Boot Win/Linux", variable=profile_var, value="dual-boot").pack(side=tk.LEFT, padx=6)
    ttk.Radiobutton(prof_frame, text="BIOS/Legacy", variable=profile_var, value="bios").pack(side=tk.LEFT, padx=6)

    # Opcoes
    blueteam_var = tk.BooleanVar(value=True)
    zip_var = tk.BooleanVar(value=True)
    core_var = tk.BooleanVar(value=False)
    opt_frame = ttk.Frame(main_frame)
    opt_frame.pack(fill=tk.X, pady=4)
    ttk.Checkbutton(opt_frame, text="Defesa Blue Team (ufw, fail2ban, lynis)", variable=blueteam_var).pack(anchor="w")
    ttk.Checkbutton(opt_frame, text="Gerar tambem pacote ZIP pronto (onix-install-disk.zip)", variable=zip_var).pack(anchor="w")
    ttk.Checkbutton(opt_frame, text="Incluir integrations/onix_core.py (nucleo Onix IA local)", variable=core_var).pack(anchor="w")

    # Log
    log_box = tk.Text(main_frame, height=11, bg="#0B1220", fg="#A7F3D0", font=("Consolas", 9))
    log_box.pack(fill=tk.BOTH, expand=True, pady=10)

    def append_log(msg: str) -> None:
        log_box.insert(tk.END, msg + "\n")
        log_box.see(tk.END)
        root.update_idletasks()

    def on_generate():
        log_box.delete("1.0", tk.END)
        target = dest_var.get().strip()
        if not target:
            messagebox.showerror("Erro", "Informe uma pasta destino ou pendrive USB.")
            return
        z_out = os.path.join(os.path.dirname(os.path.abspath(target)), "onix-install-disk.zip") if zip_var.get() else ""
        try:
            res = build_install_disk(
                source_root=default_source,
                output_dir=target,
                profile=profile_var.get(),
                blue_team=blueteam_var.get(),
                include_onix_core=core_var.get(),
                zip_out=z_out,
                log_cb=append_log,
            )
            messagebox.showinfo(
                "Concluido",
                "Disco de instalacao gerado!\nArquivos: %d\nPasta: %s" % (res["file_count"], res["output_dir"]),
            )
        except Exception as exc:
            append_log("[ERRO] %s: %s" % (type(exc).__name__, exc))
            messagebox.showerror("Erro", str(exc))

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
    ttk.Button(btn_frame, text="Gerar Disco de Instalacao", command=on_generate).pack(side=tk.LEFT, padx=(0, 8))
    ttk.Button(btn_frame, text="Verificar SHA-256", command=on_verify).pack(side=tk.LEFT)
    ttk.Button(btn_frame, text="Sair", command=root.destroy).pack(side=tk.RIGHT)

    root.mainloop()
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Onix OS - Gerador de Disco de Instalacao")
    parser.add_argument("--source", default="", help="Pasta raiz do projeto Onix OS")
    parser.add_argument("--output", default="", help="Pasta destino ou pendrive USB")
    parser.add_argument("--zip", dest="zip_out", default="", help="Caminho do arquivo ZIP de saida")
    parser.add_argument("--iso", dest="iso_out", default="", help="Caminho da imagem ISO (se xorriso/mkisofs disponivel)")
    parser.add_argument("--profile", choices=("dedicated", "dual-boot", "bios"), default="dedicated")
    parser.add_argument("--blue-team", action="store_true", help="Ativa defesa Blue Team por padrao no assistente")
    parser.add_argument("--include-onix-core", action="store_true", help="Inclui integrations/onix_core.py")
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
            include_onix_core=args.include_onix_core,
            zip_out=args.zip_out,
            iso_out=args.iso_out,
            log_cb=print,
        )
        return 0

    return launch_gui(src)


if __name__ == "__main__":
    sys.exit(main())
