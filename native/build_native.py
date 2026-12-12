#!/usr/bin/env python3
"""Compila modulos nativos poliglotas do Onix OS (Rust, C11, C#/.NET).

Detecta automaticamente os compiladores presentes na maquina e compila
cada modulo disponivel sem falhar caso um toolchain opcional nao exista.
"""

import os
import shutil
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def build_rust() -> tuple:
    cargo = shutil.which("cargo")
    crate_dir = os.path.join(HERE, "onix-guard-rs")
    if not cargo:
        return False, "cargo/rustc nao encontrado (fallback Python ativo)"
    try:
        subprocess.check_call([cargo, "build", "--release"], cwd=crate_dir)
        return True, "onix_guard (Rust) compilado em %s" % os.path.join(crate_dir, "target", "release")
    except Exception as exc:
        return False, "falha ao compilar Rust: %s" % exc


def build_c() -> tuple:
    c_dir = os.path.join(HERE, "onix-sandbox-c")
    cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
    if not cc:
        return False, "compilador C (cc/gcc/clang) nao encontrado (fallback Python ativo)"
    try:
        if sys.platform.startswith("win"):
            out = os.path.join(c_dir, "onix_sandbox.dll")
            subprocess.check_call([cc, "-O2", "-std=c11", "-shared", "-o", out, "onix_sandbox.c"], cwd=c_dir)
        elif sys.platform == "darwin":
            out = os.path.join(c_dir, "libonix_sandbox.dylib")
            subprocess.check_call([cc, "-O2", "-std=c11", "-dynamiclib", "-fPIC", "-o", out, "onix_sandbox.c"], cwd=c_dir)
        else:
            out = os.path.join(c_dir, "libonix_sandbox.so")
            subprocess.check_call(
                [cc, "-O2", "-std=c11", "-fPIC", "-shared", "-Wl,-z,relro,-z,now", "-o", out, "onix_sandbox.c"],
                cwd=c_dir,
            )
        return True, "onix_sandbox (C11) compilado: %s" % out
    except Exception as exc:
        return False, "falha ao compilar C11: %s" % exc


def build_csharp() -> tuple:
    if not sys.platform.startswith("win"):
        return False, "C# WinGuard e especifico para Windows"
    cs_dir = os.path.join(HERE, "onix-win-guard-cs")
    csc = shutil.which("csc") or r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
    if not os.path.isfile(csc):
        return False, "csc.exe nao encontrado"
    out = os.path.join(cs_dir, "onix-win-guard.exe")
    src = os.path.join(cs_dir, "OnixWinGuard.cs")
    try:
        subprocess.check_call(
            [csc, "/nologo", "/optimize+", "/platform:x64", "/out:" + out, src],
            cwd=cs_dir,
        )
        return True, "onix-win-guard (C#/.NET x64) compilado: %s" % out
    except Exception as exc:
        return False, "falha ao compilar C#: %s" % exc


def main() -> int:
    print("=== Onix OS - Build de Modulos Nativos Poliglotas ===")
    for label, fn in (("Rust (onix_guard)", build_rust), ("C11 (onix_sandbox)", build_c), ("C# (onix-win-guard)", build_csharp)):
        ok, msg = fn()
        tag = "[OK]" if ok else "[INFO]"
        print("  %s %-22s -> %s" % (tag, label, msg))
    return 0


if __name__ == "__main__":
    sys.exit(main())
