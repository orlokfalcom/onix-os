"""Assinatura Digital Assimetrica Ed25519 (RFC 8032) em Python 100% stdlib.

Zero dependencias externas: usa aritmetica inteira arbitraria do Python sobre
a curva Edwards25519 (p = 2^255 - 19, d = -121665/121666 mod p) e SHA-512.
Usado para assinar releases, pacotes, politicas de frota e SBOMs do Onix OS.
"""

import hashlib
import json
import os

_Q = (1 << 255) - 19
_L = (1 << 252) + 27742317777372353535851937790883648493


def _inv(x: int) -> int:
    return pow(x, _Q - 2, _Q)


_D = (-121665 * _inv(121666)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(_D * y * y + 1) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = (4 * _inv(5)) % _Q
_BX = _xrecover(_BY)
_B = (_BX % _Q, _BY % _Q, 1, (_BX * _BY) % _Q)
_IDENT = (0, 1, 1, 0)


def _point_add(p1: tuple, p2: tuple) -> tuple:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    a = ((y1 - x1) * (y2 - x2)) % _Q
    b = ((y1 + x1) * (y2 + x2)) % _Q
    c = (2 * t1 * t2 * _D) % _Q
    d = (2 * z1 * z2) % _Q
    e = (b - a) % _Q
    f = (d - c) % _Q
    g = (d + c) % _Q
    h = (b + a) % _Q
    return ((e * f) % _Q, (g * h) % _Q, (f * g) % _Q, (e * h) % _Q)


def _point_mul(scalar: int, pt: tuple) -> tuple:
    res = _IDENT
    addend = pt
    k = scalar
    while k > 0:
        if k & 1:
            res = _point_add(res, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return res


def _point_equal(p1: tuple, p2: tuple) -> bool:
    x1, y1, z1, _ = p1
    x2, y2, z2, _ = p2
    if (x1 * z2 - x2 * z1) % _Q != 0:
        return False
    if (y1 * z2 - y2 * z1) % _Q != 0:
        return False
    return True


def _encode_point(pt: tuple) -> bytes:
    x, y, z, _ = pt
    zi = _inv(z)
    ax = (x * zi) % _Q
    ay = (y * zi) % _Q
    out = bytearray(ay.to_bytes(32, "little"))
    if ax & 1:
        out[31] |= 0x80
    return bytes(out)


def _decode_point(raw: bytes) -> tuple:
    if len(raw) != 32:
        raise ValueError("ponto Ed25519 deve ter 32 bytes")
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    if y >= _Q:
        raise ValueError("coordenada y fora do campo")
    sign = (raw[31] >> 7) & 1
    x = _xrecover(y)
    if (x * x * (_D * y * y + 1) - (y * y - 1)) % _Q != 0:
        raise ValueError("ponto fora da curva Edwards25519")
    if x == 0 and sign == 1:
        raise ValueError("codificacao nao canonica")
    if (x & 1) != sign:
        x = _Q - x
    return (x, y, 1, (x * y) % _Q)


def _sha512(data: bytes) -> bytes:
    return hashlib.sha512(data).digest()


def _clamp_scalar(h_lo: bytes) -> int:
    arr = bytearray(h_lo)
    arr[0] &= 248
    arr[31] &= 127
    arr[31] |= 64
    return int.from_bytes(arr, "little")


def public_key_from_seed(seed: bytes) -> bytes:
    """Deriva chave publica Ed25519 (32 bytes) a partir de semente privada (32 bytes)."""
    if len(seed) != 32:
        raise ValueError("semente privada Ed25519 deve ter 32 bytes")
    h = _sha512(seed)
    a = _clamp_scalar(h[:32])
    return _encode_point(_point_mul(a, _B))


def generate_keypair() -> tuple:
    """Gera par de chaves Ed25519 (private_seed_hex, public_key_hex)."""
    seed = os.urandom(32)
    pub = public_key_from_seed(seed)
    return seed.hex(), pub.hex()


def sign(seed: bytes, message: bytes) -> bytes:
    """Assina `message` com Ed25519 (RFC 8032). Retorna assinatura de 64 bytes."""
    if len(seed) != 32:
        raise ValueError("semente privada Ed25519 deve ter 32 bytes")
    h = _sha512(seed)
    a = _clamp_scalar(h[:32])
    prefix = h[32:]
    pub = _encode_point(_point_mul(a, _B))
    r = int.from_bytes(_sha512(prefix + message), "little") % _L
    r_enc = _encode_point(_point_mul(r, _B))
    k = int.from_bytes(_sha512(r_enc + pub + message), "little") % _L
    s = (r + k * a) % _L
    return r_enc + s.to_bytes(32, "little")


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verifica assinatura Ed25519 (64 bytes). Retorna True somente se criptograficamente valida."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    try:
        a_pt = _decode_point(public_key)
        r_pt = _decode_point(signature[:32])
    except ValueError:
        return False
    s = int.from_bytes(signature[32:], "little")
    if s >= _L:
        return False
    k = int.from_bytes(_sha512(signature[:32] + public_key + message), "little") % _L
    lhs = _point_mul(s, _B)
    rhs = _point_add(r_pt, _point_mul(k, a_pt))
    return _point_equal(lhs, rhs)


def sign_manifest(payload: dict, private_seed_hex: str) -> dict:
    """Assina um dicionario JSON canonico com Ed25519 e retorna envelope assinado."""
    seed = bytes.fromhex(private_seed_hex.strip())
    pub_hex = public_key_from_seed(seed).hex()
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    sig_hex = sign(seed, canonical).hex()
    return {
        "alg": "Ed25519",
        "public_key": pub_hex,
        "signature": sig_hex,
        "payload": payload,
    }


def verify_manifest(envelope: dict, expected_public_key_hex: str = "") -> tuple:
    """Verifica envelope JSON assinado com Ed25519. Retorna (ok, mensagem)."""
    if not isinstance(envelope, dict) or envelope.get("alg") != "Ed25519":
        return False, "envelope Ed25519 invalido"
    pub_hex = str(envelope.get("public_key", "")).strip().lower()
    sig_hex = str(envelope.get("signature", "")).strip().lower()
    if expected_public_key_hex and pub_hex != expected_public_key_hex.strip().lower():
        return False, "chave publica Ed25519 nao confiavel"
    try:
        pub = bytes.fromhex(pub_hex)
        sig = bytes.fromhex(sig_hex)
    except ValueError:
        return False, "hexadecimal Ed25519 malformado"
    canonical = json.dumps(envelope.get("payload", {}), sort_keys=True, separators=(",", ":")).encode("utf-8")
    if not verify(pub, canonical, sig):
        return False, "assinatura Ed25519 invalida (conteudo adulterado)"
    return True, "assinatura Ed25519 valida (chave=%s)" % pub_hex[:16]
