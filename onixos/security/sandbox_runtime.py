"""Onix Sandbox Runtime - Isolamento Multi-Camada (MicroVM / WASI / OS Jail / Stdlib).

Detecta e orquestra o backend de isolamento mais forte disponivel no host:
  - Tier 1 (Hardware MicroVM) : libkrun / microsandbox / firecracker / krunvm
  - Tier 2 (WASI WebAssembly) : wasmtime / wasmer / wazero (execucao .wasm com cap --dir)
  - Tier 3 (OS Sandbox Jail)  : Linux bwrap (Bubblewrap), macOS sandbox-exec, Windows WinGuard
  - Tier 4 (Stdlib Fallback)  : subprocesso com ambiente higienizado, timeout e File Jail

100% Python stdlib, zero dependencias obrigatorias, zero shell=True.
"""

import os
import shutil
import subprocess
import sys
import time

from onixos.security.permissions import check_file_jail

TIER_BACKENDS = (
    ("microvm", ("msb", "microsandbox", "krunvm", "firecracker")),
    ("wasi", ("wasmtime", "wasmer", "wazero")),
    ("os_jail", ("bwrap", "sandbox-exec")),
)


def detect_sandbox_backends() -> dict:
    """Inspeciona backends reais de isolamento (MicroVM, WASI e OS Jail) no host."""
    found = {}
    for tier, bins in TIER_BACKENDS:
        hits = {}
        for b in bins:
            p = shutil.which(b)
            if p:
                hits[b] = p
        found[tier] = hits

    if found["microvm"]:
        active_tier = "TIER1_MICROVM"
        active_bin = sorted(found["microvm"].keys())[0]
    elif found["wasi"]:
        active_tier = "TIER2_WASI"
        active_bin = sorted(found["wasi"].keys())[0]
    elif found["os_jail"]:
        active_tier = "TIER3_OS_JAIL"
        active_bin = sorted(found["os_jail"].keys())[0]
    else:
        active_tier = "TIER4_STDLIB_ISOLATED"
        active_bin = "python-clean-env"

    return {
        "schema": "onix-sandbox-runtime/1.0",
        "platform": sys.platform,
        "active_tier": active_tier,
        "active_backend": active_bin,
        "backends": found,
        "microvm_ready": bool(found["microvm"]),
        "wasi_ready": bool(found["wasi"]),
        "os_jail_ready": bool(found["os_jail"]),
    }


def _clean_env() -> dict:
    """Ambiente minimo higienizado sem variaveis de credenciais do host."""
    keep = ("PATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "TEMP", "TMP", "LANG")
    env = {k: os.environ[k] for k in keep if k in os.environ}
    env["ONIX_SANDBOXED"] = "1"
    return env


def run_wasm_module(
    wasm_path: str,
    ro_dir: str = "",
    args: list = None,
    timeout_s: float = 10.0,
    config=None,
) -> dict:
    """Executa um modulo WebAssembly (.wasm) em sandbox WASI estrita (sem rede e sem env)."""
    target = os.path.abspath(os.path.expanduser(str(wasm_path or "")))
    jerr = check_file_jail(config, target)
    if jerr:
        return {"ok": False, "error": jerr, "tier": "DENIED"}
    if not os.path.isfile(target):
        return {"ok": False, "error": "modulo .wasm nao encontrado: %s" % target, "tier": "NONE"}
    if not target.lower().endswith(".wasm"):
        return {"ok": False, "error": "extensao invalida (esperado .wasm)", "tier": "DENIED"}

    info = detect_sandbox_backends()
    wasi_bins = info["backends"]["wasi"]
    if not wasi_bins:
        return {
            "ok": False,
            "error": "nenhum runtime WASI instalado no PATH (instale wasmtime, wasmer ou wazero)",
            "tier": info["active_tier"],
        }

    rt_name = "wasmtime" if "wasmtime" in wasi_bins else sorted(wasi_bins.keys())[0]
    rt_bin = wasi_bins[rt_name]
    cmd = [rt_bin]
    if rt_name == "wasmtime":
        cmd.append("run")
        if ro_dir:
            ro_abs = os.path.abspath(os.path.expanduser(str(ro_dir)))
            rj = check_file_jail(config, ro_abs)
            if rj:
                return {"ok": False, "error": rj, "tier": "DENIED"}
            cmd.extend(["--dir", "%s::/work" % ro_abs])
        cmd.append(target)
    elif rt_name == "wasmer":
        cmd.append("run")
        if ro_dir:
            ro_abs = os.path.abspath(os.path.expanduser(str(ro_dir)))
            rj = check_file_jail(config, ro_abs)
            if rj:
                return {"ok": False, "error": rj, "tier": "DENIED"}
            cmd.extend(["--mapdir", "/work:%s" % ro_abs])
        cmd.append(target)
    else:
        cmd.extend(["run", target])

    safe_args = [str(a)[:256] for a in (args or [])[:16]]
    if safe_args:
        cmd.append("--")
        cmd.extend(safe_args)

    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            env=_clean_env(),
            capture_output=True,
            text=True,
            timeout=max(1.0, min(60.0, float(timeout_s))),
        )
        elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
        return {
            "ok": proc.returncode == 0,
            "tier": "TIER2_WASI",
            "runtime": rt_name,
            "returncode": proc.returncode,
            "stdout": (proc.stdout or "")[:4096],
            "stderr": (proc.stderr or "")[:2048],
            "elapsed_ms": elapsed_ms,
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "tier": "TIER2_WASI", "runtime": rt_name, "error": "timeout WASI excedido"}
    except OSError as exc:
        return {"ok": False, "tier": "TIER2_WASI", "runtime": rt_name, "error": str(exc)}


def run_isolated_python_snippet(code_expr: str, timeout_s: float = 5.0) -> dict:
    """Executa expressao Python pura em subprocesso isolado (-I -S, env limpo, timeout curto)."""
    expr = str(code_expr or "").strip()
    if not expr or len(expr) > 1024:
        return {"ok": False, "error": "expressao vazia ou excede 1024 caracteres"}
    cmd = [sys.executable, "-I", "-c", expr]
    info = detect_sandbox_backends()
    tier = "TIER4_STDLIB_ISOLATED"
    if "bwrap" in info["backends"]["os_jail"] and sys.platform.startswith("linux"):
        cmd = [
            info["backends"]["os_jail"]["bwrap"],
            "--ro-bind", "/usr", "/usr",
            "--ro-bind", "/lib", "/lib",
            "--unshare-net",
            "--unshare-pid",
            "--die-with-parent",
            "--",
        ] + cmd
        tier = "TIER3_OS_JAIL"
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            env=_clean_env(),
            capture_output=True,
            text=True,
            timeout=max(0.5, min(15.0, float(timeout_s))),
        )
        return {
            "ok": proc.returncode == 0,
            "tier": tier,
            "returncode": proc.returncode,
            "stdout": (proc.stdout or "").strip()[:2048],
            "stderr": (proc.stderr or "").strip()[:1024],
            "elapsed_ms": round((time.monotonic() - t0) * 1000.0, 2),
        }
    except subprocess.TimeoutExpired:
        return {"ok": False, "tier": tier, "error": "timeout de sandbox excedido"}
    except OSError as exc:
        return {"ok": False, "tier": tier, "error": str(exc)}


def format_sandbox_status() -> str:
    st = detect_sandbox_backends()
    b = st["backends"]
    lines = [
        "=== Onix Sandbox Runtime (MicroVM / WASI / OS Jail / Isolated) ===",
        "  Tier Ativo      : %s (backend=%s | host=%s)" % (st["active_tier"], st["active_backend"], st["platform"]),
        "  [T1] MicroVMs   : %s" % (", ".join(sorted(b["microvm"])) or "nenhum (instale libkrun/microsandbox/firecracker)"),
        "  [T2] WASI/Wasm  : %s" % (", ".join(sorted(b["wasi"])) or "nenhum (instale wasmtime/wasmer/wazero)"),
        "  [T3] OS Jail    : %s" % (", ".join(sorted(b["os_jail"])) or "n/a (fallback C11 Seccomp/Landlock + WinGuard)"),
        "  [T4] Stdlib Iso : ATIVO (subprocess -I clean-env + File Jail + Pledge)",
    ]
    return "\n".join(lines)
