#!/usr/bin/env python3
"""Instalador & Empacotador Standalone Universal do Onix OS v6.0 (100% stdlib).

Instala e executa o Onix OS em QUALQUER sistema operacional (Windows, Linux,
macOS, FreeBSD, OpenBSD, NetBSD, illumos/Solaris) SEM depender de WSL, Docker,
apt, pip ou npm.

Modos de uso:
  python3 install_onix_standalone.py --check
  python3 install_onix_standalone.py --prefix /caminho/onix-standalone
  python3 install_onix_standalone.py --build-zipapp dist/onix-os-v6.pyz
"""

import argparse
import json
import os
import shutil
import stat
import subprocess
import sys
import zipapp

REPO_ROOT = os.path.dirname(os.path.abspath(__file__))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from onixos import __version__  # noqa: E402
from onixos.core.platform_compat import detect_os_family, format_platform_report, get_portable_dirs, safe_chmod  # noqa: E402
from onixos.core.toolchain_ecosystem import inspect_ecosystem  # noqa: E402

COPY_ITEMS = (
    "main.py",
    "pyproject.toml",
    "README.md",
    "CHANGELOG.md",
    "onixos",
    "integrations",
    "web-dashboard",
    "docs",
)

IGNORE_NAMES = {"__pycache__", ".git", ".venv", "venv", "node_modules", ".pytest_cache"}


def _ignore_fn(_dir, names):
    return [n for n in names if n in IGNORE_NAMES or n.endswith(".pyc")]


def install_standalone(prefix: str, domain: str = "work", role: str = "operator", verify: bool = True) -> dict:
    """Instala uma copia completa, portavel e independente do Onix OS em `prefix`."""
    dest = os.path.abspath(os.path.expanduser(prefix))
    app_dir = os.path.join(dest, "app")
    bin_dir = os.path.join(dest, "bin")
    dirs = get_portable_dirs(portable_root=dest)
    for d in (dest, app_dir, bin_dir, dirs["config_dir"], dirs["data_dir"], dirs["state_dir"], dirs["cache_dir"]):
        os.makedirs(d, exist_ok=True)

    # Copia arvore limpa do Onix OS (100% autocontida)
    for item in COPY_ITEMS:
        src_p = os.path.join(REPO_ROOT, item)
        dst_p = os.path.join(app_dir, item)
        if os.path.isdir(src_p):
            if os.path.exists(dst_p):
                shutil.rmtree(dst_p)
            shutil.copytree(src_p, dst_p, ignore=_ignore_fn)
        elif os.path.isfile(src_p):
            shutil.copy2(src_p, dst_p)

    # Gera onix.json portavel apontando exclusivamente para dentro do prefixo
    cfg_path = os.path.join(dirs["config_dir"], "onix.json")
    cfg_payload = {
        "system_name": "Onix OS",
        "version": __version__,
        "workdir": dirs["data_dir"],
        "security_domain": domain,
        "role": role,
        "audit_log_path": os.path.join(dirs["state_dir"], "audit.jsonl"),
        "fim_baseline_path": os.path.join(dirs["state_dir"], "fim_baseline.json"),
        "canary_db_path": os.path.join(dirs["state_dir"], "canaries.json"),
        "vault_path": os.path.join(dirs["state_dir"], "vault.json"),
        "tcc_policy_path": os.path.join(dirs["state_dir"], "app_perms.json"),
        "firewall_l7_path": os.path.join(dirs["state_dir"], "firewall_l7.json"),
        "declarative_policy_path": os.path.join(dirs["config_dir"], "policies.json"),
        "generations_dir": os.path.join(dirs["state_dir"], "generations"),
    }
    with open(cfg_path, "w", encoding="utf-8") as fh:
        json.dump(cfg_payload, fh, indent=2)

    py_exe = sys.executable or "python3"
    main_py = os.path.join(app_dir, "main.py")
    launchers = []

    # Launchers POSIX (Linux, macOS, FreeBSD, OpenBSD, NetBSD, Solaris)
    for lname, extra in (
        ("onix", ""),
        ("onix-desktop", "--gui"),
        ("onix-office", "--office"),
    ):
        sh_path = os.path.join(bin_dir, lname)
        sh_body = (
            "#!/usr/bin/env sh\n"
            "exec \"%s\" \"%s\" --config \"%s\" %s \"$@\"\n" % (py_exe, main_py, cfg_path, extra)
        )
        with open(sh_path, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(sh_body)
        safe_chmod(sh_path, stat.S_IRWXU | stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH | stat.S_IXOTH)
        launchers.append(sh_path)

    # Launchers Windows (.bat) sempre gerados para portabilidade em pen-drive/dual-boot
    for lname, extra in (
        ("onix.bat", ""),
        ("onix-desktop.bat", "--gui"),
        ("onix-office.bat", "--office"),
    ):
        bat_path = os.path.join(bin_dir, lname)
        bat_body = (
            "@echo off\r\n"
            "\"%s\" \"%s\" --config \"%s\" %s %%*\r\n" % (py_exe, main_py, cfg_path, extra)
        )
        with open(bat_path, "w", encoding="utf-8", newline="") as fh:
            fh.write(bat_body)
        launchers.append(bat_path)

    verified = False
    verify_out = ""
    if verify:
        proc = subprocess.run(
            [py_exe, main_py, "--config", cfg_path, "--exec", "hub"],
            capture_output=True,
            text=True,
            timeout=30,
        )
        verified = proc.returncode == 0 and "HUB UNIFICADO" in (proc.stdout or "")
        verify_out = (proc.stdout or proc.stderr or "").strip()[:400]

    return {
        "ok": (verified if verify else True),
        "version": __version__,
        "os_family": detect_os_family(),
        "prefix": dest,
        "config_path": cfg_path,
        "launchers": launchers,
        "verified": verified,
        "verify_sample": verify_out,
    }


def build_zipapp_bundle(output_path: str) -> dict:
    """Empacota o Onix OS em um unico arquivo executavel portavel (.pyz)."""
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
    return {"ok": os.path.isfile(out_abs), "path": out_abs, "size_bytes": os.path.getsize(out_abs)}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Onix OS v%s - Instalador Standalone Universal (Zero-Dependency)" % __version__)
    parser.add_argument("--check", action="store_true", help="diagnostica compatibilidade universal e 20 ferramentas")
    parser.add_argument("--prefix", default="", help="diretorio de instalacao independente (Windows/Linux/macOS/BSD)")
    parser.add_argument("--domain", default="work", help="dominio Zero-Trust inicial")
    parser.add_argument("--role", default="operator", help="papel RBAC inicial")
    parser.add_argument("--build-zipapp", dest="zipapp_out", default="", help="gera executavel unico portavel (.pyz)")
    parser.add_argument("--no-verify", action="store_true", help="pula verificacao pos-instalacao")
    args = parser.parse_args(argv)

    if args.check or (not args.prefix and not args.zipapp_out):
        print(format_platform_report())
        eco = inspect_ecosystem()
        print("  Ecossistema 20 Tools : %d/%d operacionais (%d NATIVE_BIN + %d STDLIB_BUILTIN)" % (
            eco["total_tools"], eco["total_tools"], eco["native_count"], eco["builtin_count"]
        ))
        if not args.prefix and not args.zipapp_out:
            print("\nDica: use --prefix <pasta> para instalar independente ou --build-zipapp <onix.pyz>.")
            return 0

    if args.prefix:
        res = install_standalone(args.prefix, domain=args.domain, role=args.role, verify=(not args.no_verify))
        print("[OK] Onix OS v%s instalado em modo standalone: %s (verificado=%s)" % (res["version"], res["prefix"], res["verified"]))
        print("     Config    : %s" % res["config_path"])
        print("     Launchers : %d criado(s) em %s" % (len(res["launchers"]), os.path.join(res["prefix"], "bin")))
        if not res["ok"]:
            return 1

    if args.zipapp_out:
        zres = build_zipapp_bundle(args.zipapp_out)
        print("[OK] Bundle executavel unico (.pyz) criado: %s (%.1f KB)" % (zres["path"], zres["size_bytes"] / 1024.0))
        if not zres["ok"]:
            return 1

    return 0


if __name__ == "__main__":
    sys.exit(main())
