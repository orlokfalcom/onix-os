"""NativeBridge - ponte FFI poliglota (Rust + C11 + C#/.NET) com fallback Python stdlib.

Carrega automaticamente aceleradores nativos compilados em `native/`:
  - Rust (`onix_guard`)     : SHA-256, entropia de Shannon, constant-time eq, Trojan Source scan
  - C11  (`onix_sandbox`)   : PR_SET_NO_NEW_PRIVS, RLIMIT_CORE=0, secure_zero
  - C#   (`onix-win-guard`) : postura nativa Windows (UAC, Firewall, Defender, Authenticode)

Se algum modulo nativo nao estiver compilado no host, o sistema opera de forma
transparente usando Python stdlib sem perder funcionalidade.
"""

import ctypes
import hashlib
import hmac
import json
import math
import os
import subprocess
import sys

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
NATIVE_DIR = os.path.join(PROJECT_ROOT, "native")

BIDI_CHARS = {
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",
    "\u2066", "\u2067", "\u2068", "\u2069",
}
ZW_CHARS = {"\u200b", "\u200c", "\u200d", "\ufeff"}


def _candidate_lib_paths(subpath: str, base_name: str) -> list:
    if sys.platform.startswith("win"):
        names = [base_name + ".dll"]
    elif sys.platform == "darwin":
        names = ["lib" + base_name + ".dylib"]
    else:
        names = ["lib" + base_name + ".so"]
    out = []
    for n in names:
        out.append(os.path.join(NATIVE_DIR, subpath, n))
        out.append(os.path.join(NATIVE_DIR, subpath, "target", "release", n))
    return out


class NativeBridge:
    """Fachada unificada para aceleradores nativos Rust, C11 e C#."""

    def __init__(self):
        self._rust = None
        self._rust_version = ""
        self._c_sandbox = None
        self._c_version = ""
        self._c_hardened_flags = 0
        self._win_guard_exe = ""
        self._load_rust()
        self._load_c_sandbox()
        self._load_win_guard()

    def _load_rust(self) -> None:
        for path in _candidate_lib_paths("onix-guard-rs", "onix_guard"):
            if not os.path.isfile(path):
                continue
            try:
                lib = ctypes.CDLL(path)
                lib.onix_guard_version.restype = ctypes.c_char_p
                lib.onix_const_time_eq.argtypes = [
                    ctypes.c_char_p, ctypes.c_size_t,
                    ctypes.c_char_p, ctypes.c_size_t,
                ]
                lib.onix_const_time_eq.restype = ctypes.c_int
                lib.onix_shannon_entropy.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
                lib.onix_shannon_entropy.restype = ctypes.c_double
                lib.onix_scan_trojan_source.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
                lib.onix_scan_trojan_source.restype = ctypes.c_uint32
                lib.onix_sha256_hex.argtypes = [
                    ctypes.c_char_p, ctypes.c_size_t,
                    ctypes.c_char_p, ctypes.c_size_t,
                ]
                lib.onix_sha256_hex.restype = ctypes.c_int
                self._rust = lib
                self._rust_version = lib.onix_guard_version().decode("utf-8", errors="replace")
                return
            except Exception:
                continue

    def _load_c_sandbox(self) -> None:
        for path in _candidate_lib_paths("onix-sandbox-c", "onix_sandbox"):
            if not os.path.isfile(path):
                continue
            try:
                lib = ctypes.CDLL(path)
                lib.onix_sandbox_version.restype = ctypes.c_char_p
                lib.onix_harden_process.restype = ctypes.c_int
                lib.onix_process_security_flags.restype = ctypes.c_uint32
                if hasattr(lib, "onix_apply_seccomp_guard"):
                    lib.onix_apply_seccomp_guard.restype = ctypes.c_int
                if hasattr(lib, "onix_apply_landlock"):
                    lib.onix_apply_landlock.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
                    lib.onix_apply_landlock.restype = ctypes.c_int
                if hasattr(lib, "onix_describe_flags"):
                    lib.onix_describe_flags.argtypes = [ctypes.c_uint32, ctypes.c_char_p, ctypes.c_size_t]
                    lib.onix_describe_flags.restype = ctypes.c_int
                self._c_sandbox = lib
                self._c_version = lib.onix_sandbox_version().decode("utf-8", errors="replace")
                self._c_hardened_flags = int(lib.onix_harden_process())
                return
            except Exception:
                continue

    def _load_win_guard(self) -> None:
        if not sys.platform.startswith("win"):
            return
        exe = os.path.join(NATIVE_DIR, "onix-win-guard-cs", "onix-win-guard.exe")
        if os.path.isfile(exe):
            self._win_guard_exe = exe

    def describe_sandbox_flags(self, flags=None) -> str:
        val = self._c_hardened_flags if flags is None else int(flags)
        if self._c_sandbox is not None and hasattr(self._c_sandbox, "onix_describe_flags"):
            buf = ctypes.create_string_buffer(256)
            self._c_sandbox.onix_describe_flags(val, buf, 256)
            return buf.value.decode("ascii", errors="replace")
        mapping = [
            (1 << 0, "NO_NEW_PRIVS"),
            (1 << 1, "NO_COREDUMP"),
            (1 << 2, "NON_DUMPABLE"),
            (1 << 3, "WIN_DEP"),
            (1 << 4, "WIN_MITIGATIONS"),
            (1 << 5, "SECCOMP_BPF"),
            (1 << 6, "LANDLOCK_LSM"),
            (1 << 7, "MLOCK"),
        ]
        names = [label for bit, label in mapping if val & bit]
        return ",".join(names) if names else "NONE"

    def apply_landlock(self, ro_paths=None, rw_paths=None) -> int:
        """Aplica confinamento Landlock LSM (Linux 5.13+) se modulo C11 estiver ativo."""
        if self._c_sandbox is None or not hasattr(self._c_sandbox, "onix_apply_landlock"):
            return 0
        ro = ":".join(ro_paths or []).encode("utf-8")
        rw = ":".join(rw_paths or []).encode("utf-8")
        rc = int(self._c_sandbox.onix_apply_landlock(ro, rw))
        if rc == 1:
            self._c_hardened_flags = int(self._c_sandbox.onix_process_security_flags())
        return rc

    def status(self) -> dict:
        return {
            "rust_guard": self._rust_version or "fallback:python-stdlib (fonte em native/onix-guard-rs)",
            "c_sandbox": self._c_version or "fallback:python-stdlib (fonte em native/onix-sandbox-c)",
            "c_sandbox_flags": self._c_hardened_flags,
            "c_sandbox_flags_text": self.describe_sandbox_flags(self._c_hardened_flags),
            "csharp_win_guard": (
                "ativo (%s)" % os.path.basename(self._win_guard_exe)
                if self._win_guard_exe
                else ("disponivel apenas no Windows" if not sys.platform.startswith("win") else "nao compilado")
            ),
            "rust_active": self._rust is not None,
            "c_active": self._c_sandbox is not None,
            "csharp_active": bool(self._win_guard_exe),
        }

    def shannon_entropy(self, data: bytes) -> float:
        if not data:
            return 0.0
        if self._rust is not None:
            return float(self._rust.onix_shannon_entropy(data, len(data)))
        counts = [0] * 256
        for b in data:
            counts[b] += 1
        length = len(data)
        entropy = 0.0
        for c in counts:
            if c:
                p = c / length
                entropy -= p * math.log2(p)
        return entropy

    def sha256_bytes(self, data: bytes) -> str:
        if self._rust is not None:
            buf = ctypes.create_string_buffer(65)
            rc = self._rust.onix_sha256_hex(data, len(data), buf, 65)
            if rc == 0:
                return buf.value.decode("ascii")
        return hashlib.sha256(data).hexdigest()

    def const_time_eq(self, a: bytes, b: bytes) -> bool:
        if self._rust is not None:
            return bool(self._rust.onix_const_time_eq(a, len(a), b, len(b)))
        return hmac.compare_digest(a, b)

    def scan_trojan_flags(self, text: str) -> int:
        raw = (text or "").encode("utf-8", errors="replace")
        if self._rust is not None:
            return int(self._rust.onix_scan_trojan_source(raw, len(raw)))
        flags = 0
        if any(ch in BIDI_CHARS for ch in text):
            flags |= 1 << 0
        if any(ch in ZW_CHARS for ch in text):
            flags |= 1 << 1
        if "\x00" in text:
            flags |= 1 << 2
        if "\x1b" in text:
            flags |= 1 << 3
        return flags

    def windows_posture(self):
        """Executa o binario C# nativo onix-win-guard.exe --posture (somente Windows)."""
        if not self._win_guard_exe:
            return None
        try:
            out = subprocess.check_output(
                [self._win_guard_exe, "--posture"],
                stderr=subprocess.DEVNULL,
                timeout=6,
            )
            return json.loads(out.decode("utf-8", errors="replace"))
        except Exception:
            return None

    def windows_verify_signature(self, path: str):
        """Executa verificacao Authenticode + SHA-256 via C#/.NET (somente Windows)."""
        if not self._win_guard_exe:
            return None
        try:
            proc = subprocess.run(
                [self._win_guard_exe, "--verify-sig", os.path.abspath(path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                timeout=6,
                check=False,
            )
            txt = proc.stdout.decode("utf-8", errors="replace").strip()
            return json.loads(txt) if txt else None
        except Exception:
            return None


_SINGLETON = None


def get_native_bridge() -> NativeBridge:
    global _SINGLETON
    if _SINGLETON is None:
        _SINGLETON = NativeBridge()
    return _SINGLETON
