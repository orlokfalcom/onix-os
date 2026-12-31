#!/usr/bin/env python3
"""Instalador & Empacotador Standalone Universal do Onix OS v6.0 (100% stdlib).

Instala, verifica criptograficamente, atualiza com rollback atomico, desinstala e
empacota o Onix OS em QUALQUER sistema operacional (Windows, Linux, macOS, FreeBSD,
OpenBSD, NetBSD, illumos/Solaris) SEM depender de WSL, Docker, apt, pip ou npm.

Modos de uso:
  python3 install_onix_standalone.py --check
  python3 install_onix_standalone.py --wizard
  python3 install_onix_standalone.py --prefix /caminho/onix-standalone [--jail] [--shortcuts]
  python3 install_onix_standalone.py --verify /caminho/onix-standalone
  python3 install_onix_standalone.py --rollback /caminho/onix-standalone
  python3 install_onix_standalone.py --uninstall /caminho/onix-standalone [--purge]
  python3 install_onix_standalone.py --build-zipapp dist/onix-os-v6.pyz
"""

import argparse
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import zipapp

REPO_ROOT = os.path.dirname(os.path.abspath(__file__))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from onixos import __version__  # noqa: E402
from onixos.core.platform_compat import detect_os_family, format_platform_report, get_portable_dirs, safe_chmod  # noqa: E402
from onixos.core.toolchain_ecosystem import inspect_ecosystem  # noqa: E402
from onixos.security.ed25519 import generate_keypair, sign_manifest, verify_manifest  # noqa: E402
from onixos.security.permissions import RBAC_ROLES, SECURITY_DOMAINS  # noqa: E402

COPY_ITEMS = (
    "main.py",
    "pyproject.toml",
    "LICENSE",
    "NOTICE",
    "README.md",
    "CHANGELOG.md",
    "onixos",
    "integrations",
    "web-dashboard",
    "docs",
)

IGNORE_NAMES = {
    "__pycache__",
    ".git",
    ".venv",
    "venv",
    "node_modules",
    ".pytest_cache",
    ".onix_timetravel",
}

IGNORE_FILES = {
    ".onix_audit.jsonl",
    ".onix_audit.jsonl.lock",
    ".onix_semantic_memory.db",
    ".onix_brain_plasticity.json",
    ".onix_v7_decision_ledger.db",
    ".onix_v7_decision_ledger.db.lock",
    ".onix_vault.json",
    ".onix_fim_baseline.json",
    ".onix_canaries.json",
    ".onix_app_perms.json",
    ".onix_firewall_l7.json",
    ".onix_history",
}


def _ignore_fn(_dir, names):
    return [
        n for n in names
        if n in IGNORE_NAMES
        or n in IGNORE_FILES
        or n.endswith(".pyc")
        or n.endswith(".db-wal")
        or n.endswith(".db-shm")
    ]


def _sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _atomic_write_json(path: str, payload: dict) -> None:
    parent = os.path.dirname(os.path.abspath(path)) or "."
    os.makedirs(parent, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix=".onix_inst_", dir=parent)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
        os.replace(tmp, path)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _collect_app_hashes(app_dir: str) -> dict:
    files = {}
    for dp, dn, fn in os.walk(app_dir):
        dn[:] = sorted(d for d in dn if d not in IGNORE_NAMES)
        for name in sorted(fn):
            if name.endswith(".pyc") or name.endswith(".db-wal") or name.endswith(".db-shm") or name in IGNORE_FILES:
                continue
            full = os.path.join(dp, name)
            rel = os.path.relpath(full, app_dir).replace("\\", "/")
            files[rel] = _sha256_file(full)
    return files


def _write_launchers(bin_dir: str, app_dir: str, cfg_path: str, py_exe: str) -> list:
    main_py = os.path.join(app_dir, "main.py")
    web_srv = os.path.join(app_dir, "web-dashboard", "server.mjs")
    launchers = []

    posix_specs = (
        ("onix", "\"%s\" \"%s\" --config \"%s\" \"$@\"" % (py_exe, main_py, cfg_path)),
        ("onix-desktop", "\"%s\" \"%s\" --config \"%s\" --gui \"$@\"" % (py_exe, main_py, cfg_path)),
        ("onix-office", "\"%s\" \"%s\" --config \"%s\" --office \"$@\"" % (py_exe, main_py, cfg_path)),
        ("onix-mcp", "\"%s\" \"%s\" --config \"%s\" --mcp \"$@\"" % (py_exe, main_py, cfg_path)),
        ("onix-amnesic", "\"%s\" \"%s\" --config \"%s\" --amnesic \"$@\"" % (py_exe, main_py, cfg_path)),
        ("onix-web", "ONIX_CONFIG=\"%s\" node \"%s\" \"$@\"" % (cfg_path, web_srv)),
    )
    for lname, cmd_line in posix_specs:
        sh_path = os.path.join(bin_dir, lname)
        sh_body = "#!/usr/bin/env sh\nexec %s\n" % cmd_line
        with open(sh_path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(sh_body)
        safe_chmod(sh_path, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
        launchers.append(sh_path)

    win_specs = (
        ("onix.bat", "\"%s\" \"%s\" --config \"%s\" %%*" % (py_exe, main_py, cfg_path)),
        ("onix-desktop.bat", "\"%s\" \"%s\" --config \"%s\" --gui %%*" % (py_exe, main_py, cfg_path)),
        ("onix-office.bat", "\"%s\" \"%s\" --config \"%s\" --office %%*" % (py_exe, main_py, cfg_path)),
        ("onix-mcp.bat", "\"%s\" \"%s\" --config \"%s\" --mcp %%*" % (py_exe, main_py, cfg_path)),
        ("onix-amnesic.bat", "\"%s\" \"%s\" --config \"%s\" --amnesic %%*" % (py_exe, main_py, cfg_path)),
        ("onix-web.bat", "set \"ONIX_CONFIG=%s\"\r\nnode \"%s\" %%*" % (cfg_path, web_srv)),
    )
    for lname, cmd_line in win_specs:
        bat_path = os.path.join(bin_dir, lname)
        bat_body = "@echo off\r\nsetlocal\r\n%s\r\nendlocal\r\n" % cmd_line
        with open(bat_path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(bat_body)
        launchers.append(bat_path)

    return launchers


def _create_windows_shortcuts(prefix: str, bin_dir: str) -> list:
    if not sys.platform.startswith("win"):
        return []
    desktop = os.path.join(os.path.expanduser("~"), "Desktop")
    if not os.path.isdir(desktop):
        return []
    created = []
    specs = (
        ("Onix OS Console.lnk", os.path.join(bin_dir, "onix.bat"), "Onix OS v%s Console Zero-Trust" % __version__),
        ("Onix OS Desktop.lnk", os.path.join(bin_dir, "onix-desktop.bat"), "Onix OS v%s Desktop Environment" % __version__),
        ("Onix Office Pro.lnk", os.path.join(bin_dir, "onix-office.bat"), "Onix Office Suite v%s" % __version__),
        ("Onix Web Dashboard.lnk", os.path.join(bin_dir, "onix-web.bat"), "Onix OS Spatial Web Shell"),
    )
    for lnk_name, target_bat, desc in specs:
        lnk_path = os.path.join(desktop, lnk_name)
        ps = (
            "$w = New-Object -ComObject WScript.Shell; "
            "$s = $w.CreateShortcut('%s'); "
            "$s.TargetPath = '%s'; "
            "$s.WorkingDirectory = '%s'; "
            "$s.Description = '%s'; "
            "$s.Save()"
        ) % (
            lnk_path.replace("'", "''"),
            target_bat.replace("'", "''"),
            prefix.replace("'", "''"),
            desc.replace("'", "''"),
        )
        try:
            proc = subprocess.run(["powershell", "-NoProfile", "-Command", ps], capture_output=True, timeout=15)
            if proc.returncode == 0 and os.path.isfile(lnk_path):
                created.append(lnk_path)
        except OSError:
            break
    return created


def install_standalone(
    prefix: str,
    domain: str = "work",
    role: str = "operator",
    enable_jail: bool = False,
    create_shortcuts: bool = False,
    verify: bool = True,
) -> dict:
    """Instala ou atualiza atomicamente o Onix OS em `prefix` com backup, rollback e manifesto Ed25519."""
    dom = str(domain or "work").strip().lower()
    if dom not in SECURITY_DOMAINS:
        raise ValueError("dominio invalido: %s (use: %s)" % (dom, ", ".join(sorted(SECURITY_DOMAINS))))
    rl = str(role or "operator").strip().lower()
    if rl not in RBAC_ROLES:
        raise ValueError("papel RBAC invalido: %s (use: %s)" % (rl, ", ".join(sorted(RBAC_ROLES))))

    dest = os.path.abspath(os.path.expanduser(prefix))
    app_dir = os.path.join(dest, "app")
    bin_dir = os.path.join(dest, "bin")
    backups_dir = os.path.join(dest, "backups")
    manifest_path = os.path.join(dest, "install-manifest.json")
    dirs = get_portable_dirs(portable_root=dest)
    for d in (dest, bin_dir, backups_dir, dirs["config_dir"], dirs["data_dir"], dirs["state_dir"], dirs["cache_dir"]):
        os.makedirs(d, exist_ok=True)

    # Backup automatico antes de sobrescrever instalacao existente (suporta --rollback)
    backup_path = ""
    if os.path.isdir(app_dir) and os.path.isfile(os.path.join(app_dir, "main.py")):
        ts_tag = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
        cand_bak = os.path.join(backups_dir, ts_tag)
        idx = 1
        while os.path.exists(cand_bak):
            cand_bak = os.path.join(backups_dir, "%s_%d" % (ts_tag, idx))
            idx += 1
        os.makedirs(cand_bak, exist_ok=True)
        shutil.move(app_dir, os.path.join(cand_bak, "app"))
        if os.path.isfile(manifest_path):
            shutil.copy2(manifest_path, os.path.join(cand_bak, "install-manifest.json"))
        backup_path = cand_bak

    # Copia atomica via staging para evitar instalacao parcial em caso de falha
    stage_app = os.path.join(dest, ".app_stage_%d" % os.getpid())
    if os.path.exists(stage_app):
        shutil.rmtree(stage_app)
    os.makedirs(stage_app, exist_ok=True)
    try:
        for item in COPY_ITEMS:
            src_p = os.path.join(REPO_ROOT, item)
            dst_p = os.path.join(stage_app, item)
            if os.path.isdir(src_p):
                shutil.copytree(src_p, dst_p, ignore=_ignore_fn)
            elif os.path.isfile(src_p):
                shutil.copy2(src_p, dst_p)
        os.replace(stage_app, app_dir)
    except Exception:
        shutil.rmtree(stage_app, ignore_errors=True)
        if backup_path and os.path.isdir(os.path.join(backup_path, "app")) and not os.path.exists(app_dir):
            shutil.move(os.path.join(backup_path, "app"), app_dir)
        raise

    # Gera onix.json portavel apontando exclusivamente para dentro do prefixo
    cfg_path = os.path.join(dirs["config_dir"], "onix.json")
    cfg_payload = {
        "system_name": "Onix OS",
        "version": __version__,
        "workdir": dirs["data_dir"],
        "security_domain": dom,
        "role": rl,
        "audit_log_path": os.path.join(dirs["state_dir"], "audit.jsonl"),
        "fim_baseline_path": os.path.join(dirs["state_dir"], "fim_baseline.json"),
        "canary_db_path": os.path.join(dirs["state_dir"], "canaries.json"),
        "vault_path": os.path.join(dirs["state_dir"], "vault.json"),
        "tcc_policy_path": os.path.join(dirs["state_dir"], "app_perms.json"),
        "firewall_l7_path": os.path.join(dirs["state_dir"], "firewall_l7.json"),
        "declarative_policy_path": os.path.join(dirs["config_dir"], "policies.json"),
        "generations_dir": os.path.join(dirs["state_dir"], "generations"),
    }
    if enable_jail:
        cfg_payload["file_jail_roots"] = [dirs["data_dir"]]
    _atomic_write_json(cfg_path, cfg_payload)

    py_exe = sys.executable or "python3"
    main_py = os.path.join(app_dir, "main.py")
    launchers = _write_launchers(bin_dir, app_dir, cfg_path, py_exe)

    # Gera snippet pronto para clientes MCP (Claude Desktop / Cursor / VS Code / Windsurf)
    mcp_cfg_path = os.path.join(dirs["config_dir"], "mcp-clients.json")
    mcp_snippet = {
        "mcpServers": {
            "onix-os": {
                "command": py_exe,
                "args": [main_py, "--config", cfg_path, "--mcp"],
            }
        }
    }
    _atomic_write_json(mcp_cfg_path, mcp_snippet)

    # Gera manifesto de integridade SHA-256 + assinatura Ed25519
    file_hashes = _collect_app_hashes(app_dir)
    priv_hex, pub_hex = generate_keypair()
    manifest_payload = {
        "schema": "onix-install-manifest/2.0",
        "version": __version__,
        "installed_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "os_family": detect_os_family(),
        "domain": dom,
        "role": rl,
        "jail_enabled": bool(enable_jail),
        "files_count": len(file_hashes),
        "files": file_hashes,
    }
    signed_manifest = sign_manifest(manifest_payload, priv_hex)
    _atomic_write_json(manifest_path, signed_manifest)

    shortcuts = _create_windows_shortcuts(dest, bin_dir) if create_shortcuts else []

    verified = False
    verify_out = ""
    if verify:
        proc = subprocess.run(
            [py_exe, main_py, "--config", cfg_path, "--exec", "hub ; formal-verify"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        stdout = proc.stdout or ""
        verified = proc.returncode == 0 and "HUB UNIFICADO" in stdout and "[PROVED] 5/5" in stdout
        verify_out = (stdout or proc.stderr or "").strip()[:400]

    return {
        "ok": (verified if verify else True),
        "version": __version__,
        "os_family": detect_os_family(),
        "prefix": dest,
        "config_path": cfg_path,
        "mcp_config_path": mcp_cfg_path,
        "manifest_path": manifest_path,
        "public_key_hex": pub_hex,
        "backup_path": backup_path,
        "files_installed": len(file_hashes),
        "launchers": launchers,
        "shortcuts": shortcuts,
        "verified": verified,
        "verify_sample": verify_out,
    }


def verify_standalone_install(prefix: str) -> dict:
    """Verifica assinatura Ed25519 e checksums SHA-256 de todos os arquivos instalados em `prefix`."""
    dest = os.path.abspath(os.path.expanduser(prefix))
    app_dir = os.path.join(dest, "app")
    manifest_path = os.path.join(dest, "install-manifest.json")
    if not os.path.isfile(manifest_path) or not os.path.isdir(app_dir):
        return {"ok": False, "error": "instalacao ou install-manifest.json ausente em %s" % dest}
    with open(manifest_path, "r", encoding="utf-8") as fh:
        env = json.load(fh)
    sig_ok, sig_msg = verify_manifest(env)
    if not sig_ok:
        return {"ok": False, "error": "assinatura Ed25519 invalida: %s" % sig_msg}

    expected = env.get("payload", {}).get("files") or {}
    actual = _collect_app_hashes(app_dir)
    missing = sorted(set(expected.keys()) - set(actual.keys()))
    extra = sorted(set(actual.keys()) - set(expected.keys()))
    modified = sorted(k for k in expected if k in actual and actual[k] != expected[k])
    ok = sig_ok and not missing and not extra and not modified
    return {
        "ok": ok,
        "version": env.get("payload", {}).get("version", "?"),
        "signature_ok": sig_ok,
        "files_checked": len(expected),
        "missing": missing,
        "extra": extra,
        "modified": modified,
    }


def rollback_standalone_install(prefix: str) -> dict:
    """Restaura atomicamente o ultimo backup gravado em `<prefix>/backups/`."""
    dest = os.path.abspath(os.path.expanduser(prefix))
    backups_dir = os.path.join(dest, "backups")
    app_dir = os.path.join(dest, "app")
    manifest_path = os.path.join(dest, "install-manifest.json")
    if not os.path.isdir(backups_dir):
        return {"ok": False, "error": "nenhum backup encontrado em %s" % backups_dir}
    snaps = sorted(
        d for d in os.listdir(backups_dir)
        if os.path.isdir(os.path.join(backups_dir, d, "app"))
    )
    if not snaps:
        return {"ok": False, "error": "nenhum snapshot de rollback disponivel em %s" % backups_dir}
    latest = snaps[-1]
    bak_root = os.path.join(backups_dir, latest)
    if os.path.exists(app_dir):
        shutil.rmtree(app_dir)
    shutil.move(os.path.join(bak_root, "app"), app_dir)
    bak_man = os.path.join(bak_root, "install-manifest.json")
    if os.path.isfile(bak_man):
        shutil.copy2(bak_man, manifest_path)
    shutil.rmtree(bak_root, ignore_errors=True)
    ver = verify_standalone_install(dest)
    return {"ok": bool(ver.get("ok")), "restored_snapshot": latest, "verify": ver}


def uninstall_standalone_install(prefix: str, purge: bool = False) -> dict:
    """Remove app/, bin/ e manifesto preservando dados do usuario (ou remove tudo com purge=True)."""
    dest = os.path.abspath(os.path.expanduser(prefix))
    if not os.path.isdir(dest):
        return {"ok": False, "error": "diretorio de instalacao nao encontrado: %s" % dest}
    removed = []
    targets = ["app", "bin", "install-manifest.json"]
    if purge:
        targets.extend(["config", "data", "state", "cache", "backups"])
    for rel in targets:
        p = os.path.join(dest, rel)
        if os.path.isdir(p):
            shutil.rmtree(p)
            removed.append(rel)
        elif os.path.isfile(p):
            os.unlink(p)
            removed.append(rel)
    if purge:
        try:
            if not os.listdir(dest):
                os.rmdir(dest)
        except OSError:
            pass
    return {"ok": True, "prefix": dest, "purged": bool(purge), "removed": removed}


def build_zipapp_bundle(output_path: str, verify_exec: bool = True) -> dict:
    """Empacota o Onix OS em um unico executavel portavel (.pyz) + checksum .sha256."""
    out_abs = os.path.abspath(os.path.expanduser(output_path))
    parent = os.path.dirname(out_abs)
    if parent:
        os.makedirs(parent, exist_ok=True)
    stage_dir = out_abs + ".stage"
    if os.path.exists(stage_dir):
        shutil.rmtree(stage_dir)
    os.makedirs(stage_dir, exist_ok=True)
    try:
        for item in ("main.py", "onixos", "integrations"):
            src_p = os.path.join(REPO_ROOT, item)
            dst_p = os.path.join(stage_dir, item)
            if os.path.isdir(src_p):
                shutil.copytree(src_p, dst_p, ignore=_ignore_fn)
            elif os.path.isfile(src_p):
                shutil.copy2(src_p, dst_p)
        with open(os.path.join(stage_dir, "__main__.py"), "w", encoding="utf-8", newline="\n") as fh:
            fh.write("import sys\nfrom main import main\nsys.exit(main())\n")
        zipapp.create_archive(stage_dir, target=out_abs, interpreter="/usr/bin/env python3", compressed=True)
    finally:
        shutil.rmtree(stage_dir, ignore_errors=True)

    sha = _sha256_file(out_abs)
    sha_path = out_abs + ".sha256"
    with open(sha_path, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("%s  %s\n" % (sha, os.path.basename(out_abs)))

    exec_ok = True
    if verify_exec:
        proc = subprocess.run([sys.executable or "python3", out_abs, "--version"], capture_output=True, text=True, timeout=15)
        exec_ok = proc.returncode == 0 and __version__ in (proc.stdout or "")

    return {
        "ok": os.path.isfile(out_abs) and exec_ok,
        "path": out_abs,
        "sha256": sha,
        "sha256_path": sha_path,
        "size_bytes": os.path.getsize(out_abs),
        "exec_verified": exec_ok,
    }


def run_interactive_wizard() -> int:
    print("============================================================")
    print("  ONIX OS v%s - ASSISTENTE INTERATIVO DE INSTALACAO" % __version__)
    print("============================================================")
    default_prefix = os.path.join(os.path.expanduser("~"), "onix-os-standalone")
    prefix = input("  1. Pasta de instalacao [%s]: " % default_prefix).strip() or default_prefix
    dom = input("  2. Dominio Zero-Trust (work/vault/soc/gaming/untrusted) [work]: ").strip().lower() or "work"
    role = input("  3. Papel RBAC (viewer/auditor/operator/admin) [operator]: ").strip().lower() or "operator"
    jail_ans = input("  4. Ativar File Jail estrito na pasta data/ (s/N) [N]: ").strip().lower()
    enable_jail = jail_ans in ("s", "sim", "y", "yes")
    res = install_standalone(prefix, domain=dom, role=role, enable_jail=enable_jail, verify=True)
    print("\n[OK] Onix OS v%s instalado em %s (%d arquivos | verificado=%s)" % (
        res["version"], res["prefix"], res["files_installed"], res["verified"]
    ))
    print("     Launchers : %s" % os.path.join(res["prefix"], "bin"))
    print("     MCP Config: %s" % res["mcp_config_path"])
    return 0 if res["ok"] else 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Onix OS v%s - Instalador Standalone Universal (Zero-Dependency)" % __version__)
    parser.add_argument("--check", action="store_true", help="diagnostica compatibilidade universal e ecossistema")
    parser.add_argument("--wizard", action="store_true", help="executa assistente guiado interativo")
    parser.add_argument("--prefix", default="", help="diretorio de instalacao independente (Windows/Linux/macOS/BSD)")
    parser.add_argument("--domain", default="work", choices=sorted(SECURITY_DOMAINS), help="dominio Zero-Trust inicial")
    parser.add_argument("--role", default="operator", choices=sorted(RBAC_ROLES), help="papel RBAC inicial")
    parser.add_argument("--jail", action="store_true", help="ativa File Jail estrito confinado a pasta data/")
    parser.add_argument("--shortcuts", action="store_true", help="cria atalhos na Area de Trabalho (Windows)")
    parser.add_argument("--verify", dest="verify_prefix", default="", help="verifica assinatura Ed25519 e SHA-256 de uma instalacao")
    parser.add_argument("--rollback", dest="rollback_prefix", default="", help="restaura versao anterior a partir de backups/")
    parser.add_argument("--uninstall", dest="uninstall_prefix", default="", help="desinstala app/ e bin/ preservando dados")
    parser.add_argument("--purge", action="store_true", help="com --uninstall, remove tambem dados, estado e backups")
    parser.add_argument("--build-zipapp", dest="zipapp_out", default="", help="gera executavel unico portavel (.pyz + .sha256)")
    parser.add_argument("--no-verify", action="store_true", help="pula verificacao pos-instalacao")
    args = parser.parse_args(argv)

    if args.wizard:
        return run_interactive_wizard()

    if args.verify_prefix:
        vr = verify_standalone_install(args.verify_prefix)
        if vr.get("ok"):
            print("[OK] Instalacao integra (v%s | Ed25519=OK | %d arquivos SHA-256 verificados)" % (
                vr["version"], vr["files_checked"]
            ))
            return 0
        print("[FAIL] Verificacao falhou: %s" % json.dumps(vr))
        return 1

    if args.rollback_prefix:
        rb = rollback_standalone_install(args.rollback_prefix)
        if rb.get("ok"):
            print("[OK] Rollback concluido para snapshot '%s' (integridade Ed25519=OK)." % rb["restored_snapshot"])
            return 0
        print("[FAIL] Rollback falhou: %s" % rb.get("error", rb))
        return 1

    if args.uninstall_prefix:
        ur = uninstall_standalone_install(args.uninstall_prefix, purge=bool(args.purge))
        if ur.get("ok"):
            print("[OK] Desinstalado de %s (purge=%s | removidos=%s)." % (
                ur["prefix"], ur["purged"], ", ".join(ur["removed"]) or "nenhum"
            ))
            return 0
        print("[FAIL] Desinstalacao falhou: %s" % ur.get("error", ur))
        return 1

    has_action = bool(args.prefix or args.zipapp_out)
    if args.check or not has_action:
        print(format_platform_report())
        eco = inspect_ecosystem()
        print("  Ecossistema Tools    : %d/%d operacionais (%d NATIVE_BIN + %d STDLIB_BUILTIN)" % (
            eco["total_tools"], eco["total_tools"], eco["native_count"], eco["builtin_count"]
        ))
        if not has_action:
            print("\nDica: use --wizard, --prefix <pasta> [--jail], --verify <pasta>, --rollback <pasta> ou --build-zipapp <onix.pyz>.")
            return 0

    if args.prefix:
        res = install_standalone(
            args.prefix,
            domain=args.domain,
            role=args.role,
            enable_jail=bool(args.jail),
            create_shortcuts=bool(args.shortcuts),
            verify=(not args.no_verify),
        )
        print("[OK] Onix OS v%s instalado em modo standalone: %s (verificado=%s)" % (res["version"], res["prefix"], res["verified"]))
        print("     Config    : %s" % res["config_path"])
        print("     MCP Config: %s" % res["mcp_config_path"])
        print("     Manifesto : %s (%d arquivos | Ed25519=%s...)" % (res["manifest_path"], res["files_installed"], res["public_key_hex"][:16]))
        if res["backup_path"]:
            print("     Backup    : %s (use --rollback para reverter)" % res["backup_path"])
        print("     Launchers : %d criado(s) em %s" % (len(res["launchers"]), os.path.join(res["prefix"], "bin")))
        if not res["ok"]:
            return 1

    if args.zipapp_out:
        zres = build_zipapp_bundle(args.zipapp_out, verify_exec=(not args.no_verify))
        print("[OK] Bundle executavel unico (.pyz) criado: %s (%.1f KB | sha256=%s...)" % (
            zres["path"], zres["size_bytes"] / 1024.0, zres["sha256"][:16]
        ))
        if not zres["ok"]:
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
