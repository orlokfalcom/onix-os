"""Onix Signed Plugin SDK (Zero-Trust Third-Party Agent Registry, 100% stdlib).

Permite registrar extensoes/agentes adicionais (14o+ agente) somente quando:
  1. Possuem manifesto `onix-plugin/1.0` assinado criptograficamente em Ed25519;
  2. Nenhuma capability declarada colide com verbos destrutivos proibidos;
  3. As promessas `pledge` solicitadas permanecem dentro do teto permitido (ex.: stdio, rpath).
"""

import re
import time

from onixos.security.ed25519 import sign_manifest, verify_manifest
from onixos.security.permissions import PermissionPolicy
from onixos.security.unix_pledge import ALL_PROMISES

SAFE_PLUGIN_ID_RE = re.compile(r"^[a-z][a-z0-9_-]{1,31}$")
DEFAULT_ALLOWED_PLUGIN_PROMISES = frozenset({"stdio", "rpath", "office"})


def build_plugin_manifest(
    plugin_id: str,
    version: str,
    author: str,
    capabilities: list,
    promises: list = None,
    description: str = "",
) -> dict:
    pid = str(plugin_id or "").strip().lower()
    if not SAFE_PLUGIN_ID_RE.match(pid):
        raise ValueError("plugin_id invalido (use a-z, 0-9, -, _): %s" % plugin_id)
    caps = sorted({str(c).strip().lower() for c in (capabilities or []) if str(c).strip()})
    if not caps:
        raise ValueError("plugin deve declarar pelo menos 1 capability fechada")
    proms = sorted({str(p).strip().lower() for p in (promises or ["stdio"]) if str(p).strip()})
    unknown = set(proms) - ALL_PROMISES
    if unknown:
        raise ValueError("promessa pledge desconhecida no plugin: %s" % ", ".join(sorted(unknown)))
    return {
        "schema": "onix-plugin/1.0",
        "plugin_id": pid,
        "version": str(version or "1.0.0"),
        "author": str(author or "unknown"),
        "description": str(description or "")[:160],
        "capabilities": caps,
        "promises": proms,
        "created_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def sign_plugin_manifest(manifest: dict, private_key_hex: str) -> dict:
    return sign_manifest(manifest, private_key_hex)


class SignedPluginRegistry:
    """Registro Zero-Trust de plugins assinados em Ed25519 com verificacao estrita."""

    def __init__(self, trusted_pubkeys: set = None, max_promises: frozenset = None, require_trusted_key: bool = True):
        self.trusted_pubkeys = {str(k).strip().lower() for k in (trusted_pubkeys or set()) if str(k).strip()}
        self.max_promises = frozenset(max_promises) if max_promises is not None else DEFAULT_ALLOWED_PLUGIN_PROMISES
        self.require_trusted_key = bool(require_trusted_key)
        self._denied_verbs = PermissionPolicy().denied_verbs
        self._plugins = {}

    def trust_key(self, public_key_hex: str) -> None:
        self.trusted_pubkeys.add(str(public_key_hex or "").strip().lower())

    def verify_envelope(self, envelope: dict) -> tuple:
        ok, msg = verify_manifest(envelope)
        if not ok:
            return False, "assinatura Ed25519 invalida: %s" % msg
        pub = str(envelope.get("public_key", "")).strip().lower()
        if self.require_trusted_key and not self.trusted_pubkeys:
            return False, "nenhuma chave publica confiavel configurada (Zero-Trust fail-closed)"
        if self.trusted_pubkeys and pub not in self.trusted_pubkeys:
            return False, "chave publica '%s...' nao esta na lista de confianca" % pub[:16]
        payload = envelope.get("payload") or {}
        if payload.get("schema") != "onix-plugin/1.0":
            return False, "schema de plugin invalido"
        pid = str(payload.get("plugin_id", ""))
        if not SAFE_PLUGIN_ID_RE.match(pid):
            return False, "plugin_id invalido: %s" % pid
        raw_caps = payload.get("capabilities")
        if not isinstance(raw_caps, list) or not raw_caps or not all(isinstance(c, str) and c.strip() for c in raw_caps):
            return False, "plugin sem capabilities validas declaradas"
        caps = {c.strip().lower() for c in raw_caps}
        forbidden = caps.intersection(self._denied_verbs)
        if forbidden:
            return False, "plugin solicita verbos destrutivos proibidos: %s" % ", ".join(sorted(forbidden))
        proms = set(payload.get("promises") or ["stdio"])
        excess = proms - self.max_promises
        if excess:
            return False, "plugin excede promessas pledge autorizadas: %s" % ", ".join(sorted(excess))
        return True, "plugin '%s' verificado (Ed25519 + Zero-Trust)" % pid

    def register(self, envelope: dict, handler_fn=None) -> dict:
        ok, msg = self.verify_envelope(envelope)
        if not ok:
            raise PermissionError("[NEGADO] %s" % msg)
        payload = envelope["payload"]
        pid = payload["plugin_id"]
        rec = {
            "plugin_id": pid,
            "version": payload.get("version", "1.0.0"),
            "author": payload.get("author", "?"),
            "description": payload.get("description", ""),
            "capabilities": list(payload.get("capabilities") or []),
            "promises": list(payload.get("promises") or ["stdio"]),
            "public_key": envelope.get("public_key", ""),
            "handler": handler_fn,
            "registered_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        self._plugins[pid] = rec
        return {k: v for k, v in rec.items() if k != "handler"}

    def list_plugins(self) -> list:
        return [{k: v for k, v in rec.items() if k != "handler"} for rec in self._plugins.values()]

    def execute_plugin_wasm(self, plugin_id: str, wasm_path: str, ro_dir: str = "", args: list = None, config=None) -> dict:
        """Executa modulo WASI (.wasm) de um plugin ja verificado e registrado em sandbox estrita."""
        pid = str(plugin_id or "").strip().lower()
        if pid not in self._plugins:
            raise PermissionError("[NEGADO] plugin '%s' nao esta registrado ou nao foi verificado em Ed25519" % pid)
        from onixos.security.sandbox_runtime import run_wasm_module

        return run_wasm_module(wasm_path, ro_dir=ro_dir, args=args, config=config)

    def format_status(self) -> str:
        items = self.list_plugins()
        lines = [
            "=== Onix Signed Plugin SDK (Ed25519 + Pledge Ceiling) ===",
            "  Chaves confiaveis : %d | Teto Pledge: [%s] | Plugins ativos: %d"
            % (len(self.trusted_pubkeys), ",".join(sorted(self.max_promises)), len(items)),
        ]
        for p in items:
            lines.append(
                "  - %-16s v%-8s caps=[%s] pub=%s..."
                % (p["plugin_id"], p["version"], ",".join(p["capabilities"]), p["public_key"][:16])
            )
        if not items:
            lines.append("  [INFO] Nenhum plugin externo carregado (nucleo 100% fechado).")
        return "\n".join(lines)
