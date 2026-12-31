"""Criptografia Avancada & Motor de Politicas Declarativas Zero-Trust (100% stdlib).

Inclui:
  1. Shamir's Secret Sharing (M-de-N) sobre GF(256) com polinomio irredutivel AES (0x11B)
     e checksum SHA-256 para recuperacao corporativa de chaves mestras sem SPOF;
  2. Arvore de Merkle SHA-256 + Ancora Ed25519 com provas de inclusao O(log n)
     para trilha AuditLog e Time-Travel Timeline;
  3. DeclarativePolicyEngine (estilo OPA/Rego-lite em JSON/DSL) com regras por horario,
     dominio, papel, agente, verbo, 2-person approval e requisito FIDO2.
"""

import base64
import binascii
import datetime as dt
import hashlib
import hmac
import json
import os
import secrets
import time

from onixos.security.ed25519 import generate_keypair, sign_manifest, verify_manifest

# =============================================================================
# 1. Shamir's Secret Sharing (M-de-N) sobre GF(256) - 100% Python stdlib
# =============================================================================


def _gf256_mul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return p


def _gf256_pow(a: int, exp: int) -> int:
    res = 1
    base = a & 0xFF
    e = int(exp)
    while e > 0:
        if e & 1:
            res = _gf256_mul(res, base)
        base = _gf256_mul(base, base)
        e >>= 1
    return res


def _gf256_inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError("inverso de 0 em GF(256)")
    return _gf256_pow(a, 254)


def _eval_poly(coeffs: list, x: int) -> int:
    y = 0
    for c in reversed(coeffs):
        y = _gf256_mul(y, x) ^ c
    return y


def _lagrange_interpolate_zero(points: list) -> int:
    secret = 0
    for i, (xi, yi) in enumerate(points):
        num = 1
        den = 1
        for j, (xj, _) in enumerate(points):
            if i == j:
                continue
            num = _gf256_mul(num, xj)
            den = _gf256_mul(den, xi ^ xj)
        lagrange = _gf256_mul(num, _gf256_inv(den))
        secret ^= _gf256_mul(yi, lagrange)
    return secret


def shamir_split_secret(secret: bytes, threshold: int = 3, shares: int = 5) -> list:
    """Divide `secret` em `shares` fragmentos onde quaisquer `threshold` reconstroem o segredo."""
    raw = secret.encode("utf-8") if isinstance(secret, str) else bytes(secret)
    k = int(threshold)
    n = int(shares)
    if not raw:
        raise ValueError("segredo nao pode ser vazio")
    if k < 2 or n < k or n > 255:
        raise ValueError("parametros Shamir invalidos (exige 2 <= threshold <= shares <= 255)")
    # Anexa checksum SHA-256 de 4 bytes para validar reconstrucao
    payload = raw + hashlib.sha256(raw).digest()[:4]
    out_bytes = [bytearray() for _ in range(n)]
    for b in payload:
        coeffs = [b] + [secrets.randbelow(256) for _ in range(k - 1)]
        for idx in range(n):
            out_bytes[idx].append(_eval_poly(coeffs, idx + 1))
    result = []
    for idx in range(n):
        b64 = base64.b64encode(bytes(out_bytes[idx])).decode("ascii")
        result.append("ONIX-SSS-V1:%d:%d:%d:%s" % (k, n, idx + 1, b64))
    return result


def shamir_recover_secret(share_tokens: list) -> bytes:
    """Reconstroi o segredo original a partir de >= threshold fragmentos Shamir validados."""
    if not share_tokens:
        raise ValueError("nenhum fragmento Shamir informado")
    parsed = []
    seen_x = set()
    req_k = None
    byte_len = None
    for tok in share_tokens:
        parts = str(tok or "").strip().split(":")
        if len(parts) != 5 or parts[0] != "ONIX-SSS-V1":
            raise ValueError("formato de fragmento Shamir invalido")
        k = int(parts[1])
        x = int(parts[3])
        if x < 1 or x > 255 or x in seen_x:
            raise ValueError("indice de fragmento invalido ou duplicado: %d" % x)
        seen_x.add(x)
        try:
            data = base64.b64decode(parts[4].encode("ascii"), validate=True)
        except (ValueError, binascii.Error) as exc:
            raise ValueError("fragmento Shamir com base64 corrompido: %s" % exc)
        if req_k is None:
            req_k = k
            byte_len = len(data)
        elif k != req_k or len(data) != byte_len:
            raise ValueError("fragmentos incompativeis entre si")
        parsed.append((x, data))
    if len(parsed) < req_k:
        raise ValueError("fragmentos insuficientes (%d/%d exigidos)" % (len(parsed), req_k))
    used = parsed[:req_k]
    recovered = bytearray()
    for pos in range(byte_len):
        pts = [(x, d[pos]) for x, d in used]
        recovered.append(_lagrange_interpolate_zero(pts))
    if len(recovered) < 5:
        raise ValueError("segredo reconstruido truncado")
    secret_bytes = bytes(recovered[:-4])
    checksum = bytes(recovered[-4:])
    if not hmac.compare_digest(hashlib.sha256(secret_bytes).digest()[:4], checksum):
        raise ValueError("checksum SHA-256 falhou (fragmentos corrompidos ou inconsistentes)")
    return secret_bytes


# =============================================================================
# 2. Arvore de Merkle SHA-256 + Provas O(log n) + Ancora Ed25519
# =============================================================================


def _h_leaf(data: bytes) -> str:
    return hashlib.sha256(b"\x00" + data).hexdigest()


def _h_node(left_hex: str, right_hex: str) -> str:
    return hashlib.sha256(b"\x01" + bytes.fromhex(left_hex) + bytes.fromhex(right_hex)).hexdigest()


class MerkleTree:
    """Arvore de Merkle SHA-256 deterministica com provas de inclusao O(log n)."""

    def __init__(self, items: list):
        self.leaves = [_h_leaf(x if isinstance(x, bytes) else str(x).encode("utf-8")) for x in (items or [])]
        self.levels = []
        self._build()

    def _build(self) -> None:
        if not self.leaves:
            self.levels = [[hashlib.sha256(b"ONIX_MERKLE_EMPTY").hexdigest()]]
            return
        cur = list(self.leaves)
        self.levels = [cur]
        while len(cur) > 1:
            nxt = []
            for i in range(0, len(cur), 2):
                left = cur[i]
                right = cur[i + 1] if (i + 1) < len(cur) else left
                nxt.append(_h_node(left, right))
            cur = nxt
            self.levels.append(cur)

    @property
    def root(self) -> str:
        return self.levels[-1][0]

    def get_proof(self, index: int) -> list:
        idx = int(index)
        if idx < 0 or idx >= len(self.leaves):
            raise IndexError("indice fora da arvore Merkle: %d" % idx)
        proof = []
        for level in self.levels[:-1]:
            is_right = (idx % 2) == 1
            sib_idx = idx - 1 if is_right else (idx + 1 if (idx + 1) < len(level) else idx)
            proof.append({"side": "L" if is_right else "R", "hash": level[sib_idx]})
            idx //= 2
        return proof


def verify_merkle_proof(item, proof: list, expected_root: str) -> bool:
    """Verifica criptograficamente que `item` pertence a arvore com raiz `expected_root`."""
    raw = item if isinstance(item, bytes) else str(item).encode("utf-8")
    cur = _h_leaf(raw)
    try:
        for step in (proof or []):
            if not isinstance(step, dict):
                return False
            sib = str(step.get("hash", "")).strip().lower()
            side = str(step.get("side", "R")).upper()
            if len(sib) != 64:
                return False
            cur = _h_node(sib, cur) if side == "L" else _h_node(cur, sib)
    except ValueError:
        return False
    return hmac.compare_digest(cur, str(expected_root or "").strip().lower())


def build_signed_merkle_anchor(items: list, source_name: str = "audit_log", private_key_hex: str = "") -> dict:
    """Constroi raiz Merkle de uma lista de registros e assina ancora com Ed25519."""
    tree = MerkleTree(items)
    if private_key_hex and len(private_key_hex.strip()) == 64:
        priv_hex = private_key_hex.strip()
        from onixos.security.ed25519 import public_key_from_seed

        pub_hex = public_key_from_seed(bytes.fromhex(priv_hex)).hex()
    else:
        priv_hex, pub_hex = generate_keypair()
    payload = {
        "schema": "onix-merkle-anchor/1.0",
        "source": str(source_name),
        "leaves_count": len(tree.leaves),
        "merkle_root": tree.root,
        "anchored_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    signed = sign_manifest(payload, priv_hex)
    ok, msg = verify_manifest(signed, expected_public_key_hex=pub_hex)
    return {"anchor": signed, "public_key_hex": pub_hex, "verified": ok, "message": msg, "tree": tree}


# =============================================================================
# 3. DeclarativePolicyEngine (OPA / Rego-lite em JSON/DSL)
# =============================================================================


class DeclarativePolicyEngine:
    """Motor declarativo de regras Zero-Trust (estilo OPA/Rego-lite, 100% stdlib).

    Cada regra e um dict:
      {
        "id": "no-night-writes",
        "effect": "deny" | "require_confirm" | "require_fido2" | "require_two_person" | "allow",
        "agents": ["files"] ou ["*"],
        "verbs": ["write", "move"] ou ["*"],
        "domains": ["work"] ou ["*"],
        "roles": ["operator"] ou ["*"],
        "hours_utc": [22, 6],   # opcional: janela de horas UTC [inicio, fim]
        "path_prefix": "/etc",  # opcional
        "reason": "escritas noturnas bloqueadas pela politica corporativa"
      }
    """

    def __init__(self, rules: list = None, policy_path: str = ""):
        self.policy_path = policy_path
        self.rules = list(rules or [])
        self.load_error = ""
        if policy_path and os.path.isfile(policy_path):
            try:
                self.load_file(policy_path)
            except (OSError, json.JSONDecodeError, ValueError) as exc:
                self.load_error = "%s: %s" % (type(exc).__name__, exc)

    def load_file(self, path: str) -> int:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        raw_rules = data.get("rules", []) if isinstance(data, dict) else (data if isinstance(data, list) else [])
        self.rules = [dict(r) for r in raw_rules if isinstance(r, dict)]
        self.policy_path = path
        return len(self.rules)

    def add_rule(self, rule: dict) -> dict:
        if not isinstance(rule, dict):
            raise ValueError("regra declarativa deve ser um dict")
        eff = str(rule.get("effect", "deny")).strip().lower()
        if eff not in ("deny", "require_confirm", "require_fido2", "require_two_person", "allow"):
            raise ValueError("efeito de politica invalido: %s" % eff)
        rec = dict(rule)
        rec["effect"] = eff
        rec.setdefault("id", "rule-%03d" % (len(self.rules) + 1))
        self.rules.append(rec)
        return rec

    @staticmethod
    def _match_list(allowed, value: str) -> bool:
        if not allowed:
            return True
        norm = [str(x).strip().lower() for x in allowed]
        return "*" in norm or str(value or "").strip().lower() in norm

    @staticmethod
    def _in_hour_window(window, hour_utc: int) -> bool:
        if not window or len(window) != 2:
            return True
        start_h, end_h = int(window[0]) % 24, int(window[1]) % 24
        if start_h <= end_h:
            return start_h <= hour_utc < end_h
        # Janela cruza meia-noite (ex.: [22, 6])
        return hour_utc >= start_h or hour_utc < end_h

    @staticmethod
    def _norm_policy_path(raw_path: str) -> str:
        s = str(raw_path or "").strip()
        if not s:
            return ""
        s = os.path.normpath(s).replace("\\", "/")
        if os.name == "nt":
            s = s.lower()
        return s

    @classmethod
    def _path_matches_prefix(cls, target_paths: list, prefix: str) -> bool:
        pref = cls._norm_policy_path(prefix)
        if not pref:
            return True
        pref_slash = pref if pref.endswith("/") else (pref + "/")
        for tp in target_paths:
            if tp == pref or tp.startswith(pref_slash):
                return True
        return False

    def evaluate(self, agent: str, verb: str, domain: str = "work", role: str = "operator", args: dict = None, now_hour_utc: int = None) -> dict:
        """Avalia regras declarativas em ordem (primeiro deny/gate tem precedencia)."""
        if not self.rules:
            return {"decision": "allow", "rule_id": "", "reason": "nenhuma regra declarativa restritiva"}
        hr = dt.datetime.now(dt.timezone.utc).hour if now_hour_utc is None else (int(now_hour_utc) % 24)
        a_args = args or {}
        target_paths = []
        for k in ("path", "dst", "src"):
            v = a_args.get(k)
            if v:
                np = self._norm_policy_path(str(v))
                if np:
                    target_paths.append(np)

        matched_allow = None
        for r in self.rules:
            if not self._match_list(r.get("agents"), agent):
                continue
            if not self._match_list(r.get("verbs"), verb):
                continue
            if not self._match_list(r.get("domains"), domain):
                continue
            if not self._match_list(r.get("roles"), role):
                continue
            if not self._in_hour_window(r.get("hours_utc"), hr):
                continue
            pref = str(r.get("path_prefix", "")).strip()
            if pref and not self._path_matches_prefix(target_paths, pref):
                continue
            eff = str(r.get("effect", "deny")).lower()
            reason = str(r.get("reason") or ("regra declarativa '%s' (%s)" % (r.get("id", "?"), eff)))
            if eff == "deny":
                return {"decision": "deny", "rule_id": r.get("id", "?"), "reason": reason}
            if eff in ("require_fido2", "require_two_person", "require_confirm"):
                return {"decision": eff, "rule_id": r.get("id", "?"), "reason": reason}
            if eff == "allow":
                matched_allow = {"decision": "allow", "rule_id": r.get("id", "?"), "reason": reason}

        if matched_allow is not None:
            return matched_allow
        return {"decision": "allow", "rule_id": "", "reason": "nenhuma restricao acionada"}

    def format_rules(self) -> str:
        lines = ["=== Motor de Politicas Declarativas (OPA/Rego-lite Zero-Trust) ==="]
        if not self.rules:
            lines.append("  [INFO] Nenhuma regra customizada ativa (operando sob PermissionPolicy padrao).")
            return "\n".join(lines)
        for r in self.rules:
            lines.append(
                "  - [%-18s] %-16s agents=%s verbs=%s dom=%s | %s"
                % (
                    r.get("effect", "?").upper(),
                    r.get("id", "?"),
                    ",".join(r.get("agents", ["*"])),
                    ",".join(r.get("verbs", ["*"])),
                    ",".join(r.get("domains", ["*"])),
                    r.get("reason", ""),
                )
            )
        return "\n".join(lines)
