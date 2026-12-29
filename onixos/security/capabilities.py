"""Motor de Capabilities Delegaveis e Revogaveis (inspirado no microkernel seL4/seL4).

Caracteristicas (100% stdlib):
- Emissao de tokens de capability com escopo fechado (agent, verb, resource_prefix, ttl, max_uses).
- Assinatura criptografica HMAC-SHA256 contra forjamento.
- Delegacao com ATENUACAO ESTRITA: uma capability derivada so pode restringir
  (reduzir TTL, usos ou subcaminho), NUNCA ampliar privilegios.
- Revogacao instantanea em cascata (revogar pai revoga descendentes).
"""

import hashlib
import hmac
import json
import os
import threading
import time


def _normalize_cap_resource(value: str) -> str:
    raw = str(value or "").strip().replace("\\", "/")
    if not raw:
        return ""
    parts = []
    for seg in raw.split("/"):
        if not seg or seg == ".":
            continue
        if seg == "..":
            raise PermissionError("traversal '..' bloqueado em escopo de capability: %s" % value)
        parts.append(seg)
    leading = "/" if raw.startswith("/") else ""
    return leading + "/".join(parts)


def _prefix_allows(prefix: str, target: str) -> bool:
    if not prefix:
        return True
    try:
        npref = _normalize_cap_resource(prefix)
        ntarget = _normalize_cap_resource(target)
    except PermissionError:
        return False
    if not ntarget:
        return False
    if npref == "/":
        return ntarget.startswith("/")
    return ntarget == npref or ntarget.startswith(npref + "/")


class CapabilityBroker:
    """Gerenciador de capabilities nao-forjaveis com delegacao atenuada e revogacao."""

    def __init__(self, master_secret: bytes = None):
        self._secret = bytes(master_secret) if master_secret else os.urandom(32)
        self._lock = threading.RLock()
        self._caps = {}
        self._revoked = set()
        self._counter = 0

    def _sign_cap(self, cap: dict) -> str:
        body = {k: cap[k] for k in ("id", "parent_id", "agent", "verb", "resource_prefix", "expires_at", "max_uses")}
        raw = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return hmac.new(self._secret, raw, hashlib.sha256).hexdigest()

    def mint(
        self,
        agent: str,
        verb: str,
        resource_prefix: str = "",
        ttl_seconds: int = 300,
        max_uses: int = 10,
        parent_id: str = "",
    ) -> dict:
        with self._lock:
            self._counter += 1
            cid = "cap-%04d" % self._counter
            now = time.time()
            cap = {
                "id": cid,
                "parent_id": str(parent_id or ""),
                "agent": str(agent).strip().lower(),
                "verb": str(verb).strip().lower(),
                "resource_prefix": str(resource_prefix or "").strip(),
                "issued_at": now,
                "expires_at": now + max(1, int(ttl_seconds)),
                "max_uses": max(1, int(max_uses)),
                "uses": 0,
            }
            cap["mac"] = self._sign_cap(cap)
            self._caps[cid] = cap
            return dict(cap)

    def delegate(self, parent_cap_id: str, resource_prefix: str = "", ttl_seconds: int = 60, max_uses: int = 1) -> dict:
        """Deriva capability filha com atenuacao estrita (principio seL4)."""
        with self._lock:
            if parent_cap_id not in self._caps:
                raise KeyError("capability pai nao encontrada: %s" % parent_cap_id)
            if self.is_revoked(parent_cap_id):
                raise PermissionError("capability pai foi revogada")
            parent = self._caps[parent_cap_id]
            now = time.time()
            if now > parent["expires_at"]:
                raise PermissionError("capability pai expirada")

            # Atenuacao de recurso: filha deve permanecer dentro do limite de diretorio do pai
            p_pref = parent["resource_prefix"]
            c_pref = str(resource_prefix or p_pref).strip()
            if p_pref and not _prefix_allows(p_pref, c_pref):
                raise PermissionError("delegacao violaria atenuacao de recurso (%s fora de %s)" % (c_pref, p_pref))

            rem_ttl = max(1, int(parent["expires_at"] - now))
            eff_ttl = min(rem_ttl, max(1, int(ttl_seconds)))
            rem_uses = max(0, int(parent["max_uses"] - parent["uses"]))
            if rem_uses < 1:
                raise PermissionError("capability pai sem usos restantes")
            eff_uses = min(rem_uses, max(1, int(max_uses)))

            return self.mint(
                agent=parent["agent"],
                verb=parent["verb"],
                resource_prefix=c_pref,
                ttl_seconds=eff_ttl,
                max_uses=eff_uses,
                parent_id=parent_cap_id,
            )

    def revoke(self, cap_id: str) -> int:
        """Revoga uma capability e todos os seus descendentes delegados."""
        with self._lock:
            to_revoke = {cap_id}
            changed = True
            while changed:
                changed = False
                for cid, c in self._caps.items():
                    if c.get("parent_id") in to_revoke and cid not in to_revoke:
                        to_revoke.add(cid)
                        changed = True
            self._revoked.update(to_revoke)
            return len(to_revoke)

    def is_revoked(self, cap_id: str) -> bool:
        with self._lock:
            return cap_id in self._revoked

    def verify_and_consume(self, cap_token: dict, agent: str, verb: str, resource: str = "") -> tuple:
        """Valida MAC, revogacao, expiracao, escopo e consome 1 uso (atomico)."""
        if not isinstance(cap_token, dict) or "id" not in cap_token:
            return False, "token de capability invalido"
        with self._lock:
            cid = cap_token["id"]
            if cid not in self._caps:
                return False, "capability desconhecida"
            if self.is_revoked(cid):
                return False, "capability '%s' revogada" % cid
            stored = self._caps[cid]
            expected_mac = self._sign_cap(stored)
            if not hmac.compare_digest(expected_mac, str(cap_token.get("mac", ""))):
                return False, "assinatura HMAC da capability adulterada"
            if time.time() > stored["expires_at"]:
                return False, "capability '%s' expirada" % cid
            if stored["uses"] >= stored["max_uses"]:
                return False, "limite de usos da capability '%s' esgotado" % cid
            if stored["agent"] != str(agent).strip().lower() or stored["verb"] != str(verb).strip().lower():
                return False, "escopo agent/verb incompativel"
            if stored["resource_prefix"] and not _prefix_allows(stored["resource_prefix"], str(resource or "")):
                return False, "recurso '%s' fora do prefixo autorizado '%s'" % (resource, stored["resource_prefix"])
            stored["uses"] += 1
            return True, "capability '%s' valida (%d/%d usos)" % (cid, stored["uses"], stored["max_uses"])

    def summary(self) -> str:
        with self._lock:
            active = sum(1 for cid in self._caps if cid not in self._revoked)
            return "CapabilityBroker (estilo seL4): %d total | %d ativas | %d revogadas" % (
                len(self._caps), active, len(self._revoked)
            )
