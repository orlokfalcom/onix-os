"""Cofre Criptografico Local do Onix OS (100% Python stdlib, Encrypt-then-MAC).

Especificacao criptografica (sem dependencias externas):
- Derivacao de chave : PBKDF2-HMAC-SHA256 (310.000 iteracoes, salt aleatorio 128 bits)
- Separacao de chaves: subchave de cifragem (enc_key) e autenticacao (mac_key) via HMAC
- Cifragem           : Stream CTR-SHA256 com nonce aleatorio de 128 bits
- Autenticacao       : Encrypt-then-MAC (HMAC-SHA256 sobre versao + salt + nonce + ciphertext)
- Verificacao        : tempo constante (hmac.compare_digest) contra ataques de timing/adulteracao
- Persistencia       : escrita atomica (mkstemp + fsync + os.replace) com chmod 0600 em POSIX
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import tempfile
import threading
import time

from onixos.core.file_lock import InterProcessFileLock

VAULT_FORMAT = "onix-vault/1.0"
DEFAULT_ITERATIONS = 310000
MIN_ITERATIONS = 10000
MAX_ITERATIONS = 5000000
MAX_FAILED_ATTEMPTS = 5
LOCKOUT_BASE_SECONDS = 30.0


def _derive_subkeys(passphrase: str, salt: bytes, iterations: int = DEFAULT_ITERATIONS) -> tuple:
    master = hashlib.pbkdf2_hmac(
        "sha256",
        passphrase.encode("utf-8"),
        salt,
        int(iterations),
        dklen=64,
    )
    enc_key = hmac.new(master[:32], b"onix-vault-enc-v1", hashlib.sha256).digest()
    mac_key = hmac.new(master[32:], b"onix-vault-mac-v1", hashlib.sha256).digest()
    return enc_key, mac_key


def _keystream(enc_key: bytes, nonce: bytes, length: int) -> bytes:
    out = bytearray()
    counter = 0
    while len(out) < length:
        block = hmac.new(enc_key, nonce + struct.pack(">Q", counter), hashlib.sha256).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:length])


def encrypt_secret(plaintext: str, passphrase: str, iterations: int = DEFAULT_ITERATIONS) -> dict:
    """Cifra segredo com PBKDF2 + CTR-SHA256 + Encrypt-then-MAC (HMAC-SHA256)."""
    if not passphrase:
        raise ValueError("passphrase obrigatoria para selar segredo")
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(16)
    enc_key, mac_key = _derive_subkeys(passphrase, salt, iterations)
    raw = plaintext.encode("utf-8")
    stream = _keystream(enc_key, nonce, len(raw))
    ct = bytes(a ^ b for a, b in zip(raw, stream))
    aad = ("%s:%d:" % (VAULT_FORMAT, int(iterations))).encode("ascii")
    tag = hmac.new(mac_key, aad + salt + nonce + ct, hashlib.sha256).digest()
    return {
        "alg": "PBKDF2-SHA256+CTR-HMAC-SHA256",
        "iter": int(iterations),
        "salt": base64.b64encode(salt).decode("ascii"),
        "nonce": base64.b64encode(nonce).decode("ascii"),
        "ct": base64.b64encode(ct).decode("ascii"),
        "mac": base64.b64encode(tag).decode("ascii"),
        "updated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def decrypt_secret(blob: dict, passphrase: str) -> str:
    """Autentica MAC em tempo constante e decifra segredo (com protecao anti-downgrade PBKDF2)."""
    if not isinstance(blob, dict):
        raise ValueError("registro do cofre invalido")
    iterations = int(blob.get("iter", DEFAULT_ITERATIONS))
    if iterations < MIN_ITERATIONS:
        raise ValueError("iteracoes PBKDF2 abaixo do minimo seguro (%d < %d)" % (iterations, MIN_ITERATIONS))
    if iterations > MAX_ITERATIONS:
        raise ValueError("iteracoes PBKDF2 acima do limite seguro anti-DoS (%d > %d)" % (iterations, MAX_ITERATIONS))
    salt = base64.b64decode(blob["salt"])
    nonce = base64.b64decode(blob["nonce"])
    ct = base64.b64decode(blob["ct"])
    expected_mac = base64.b64decode(blob["mac"])
    enc_key, mac_key = _derive_subkeys(passphrase, salt, iterations)
    aad = ("%s:%d:" % (VAULT_FORMAT, iterations)).encode("ascii")
    calc_mac = hmac.new(mac_key, aad + salt + nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(calc_mac, expected_mac):
        raise ValueError("falha de autenticacao HMAC (senha incorreta ou cofre adulterado)")
    stream = _keystream(enc_key, nonce, len(ct))
    raw = bytes(a ^ b for a, b in zip(ct, stream))
    return raw.decode("utf-8")


class SecretVault:
    """Gerenciador persistente de segredos criptografados com escrita atomica."""

    def __init__(self, path: str = ".onix_vault.json", iterations: int = DEFAULT_ITERATIONS):
        self.path = os.path.abspath(os.path.expanduser(path))
        self.iterations = max(MIN_ITERATIONS, int(iterations))
        self._bf_lock = threading.Lock()
        self._failed_attempts = {}
        self._lockout_until = {}

    def _load(self) -> dict:
        if not os.path.isfile(self.path):
            return {"format": VAULT_FORMAT, "entries": {}}
        with open(self.path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if not isinstance(data, dict) or not isinstance(data.get("entries"), dict):
            raise ValueError("arquivo do cofre corrompido")
        return data

    def _save_unlocked(self, payload: dict) -> None:
        parent = os.path.dirname(self.path) or "."
        os.makedirs(parent, exist_ok=True)
        fd, tmp_path = tempfile.mkstemp(prefix=".onix_vault_", dir=parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(payload, fh, indent=2, sort_keys=True)
                fh.write("\n")
                fh.flush()
                try:
                    os.fsync(fh.fileno())
                except OSError:
                    pass
            os.replace(tmp_path, self.path)
            if os.name == "posix":
                try:
                    os.chmod(self.path, 0o600)
                except OSError:
                    pass
        except Exception:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise

    def _save(self, payload: dict) -> None:
        with InterProcessFileLock(self.path):
            self._save_unlocked(payload)

    def seal(self, name: str, secret_value: str, passphrase: str, ttl_seconds: int = 0) -> dict:
        key = str(name or "").strip()
        if not key:
            raise ValueError("nome do segredo obrigatorio")
        ttl_val = int(ttl_seconds or 0)
        if ttl_val < 0:
            raise ValueError("ttl_seconds nao pode ser negativo")
        sealed_entry = encrypt_secret(secret_value, passphrase, self.iterations)
        if ttl_val > 0:
            sealed_entry["expires_epoch"] = int(time.time()) + ttl_val
        with InterProcessFileLock(self.path):
            data = self._load()
            data["format"] = VAULT_FORMAT
            data["entries"][key] = sealed_entry
            self._save_unlocked(data)
            count = len(data["entries"])
        return {"key": key, "path": self.path, "count": count, "ttl_seconds": ttl_val}

    def unseal(self, name: str, passphrase: str) -> str:
        key = str(name or "").strip()
        now = time.monotonic()
        with self._bf_lock:
            until = self._lockout_until.get(key, 0.0)
            if now < until:
                rem = max(1, int(round(until - now)))
                raise PermissionError(
                    "bloqueio anti-brute-force ativo para '%s' (aguarde %ds)" % (key, rem)
                )
        data = self._load()
        if key not in data["entries"]:
            raise KeyError("segredo nao encontrado: %s" % key)
        blob = data["entries"][key]
        exp_ts = blob.get("expires_epoch")
        if exp_ts is not None and time.time() > float(exp_ts):
            self.purge_expired()
            raise KeyError("segredo efemero '%s' expirado (TTL excedido)" % key)
        try:
            plain = decrypt_secret(blob, passphrase)
        except ValueError:
            with self._bf_lock:
                fails = self._failed_attempts.get(key, 0) + 1
                self._failed_attempts[key] = fails
                if fails >= MAX_FAILED_ATTEMPTS:
                    mult = min(8, 2 ** (fails - MAX_FAILED_ATTEMPTS))
                    self._lockout_until[key] = time.monotonic() + (LOCKOUT_BASE_SECONDS * mult)
            raise
        with self._bf_lock:
            self._failed_attempts.pop(key, None)
            self._lockout_until.pop(key, None)
        return plain

    def purge_expired(self) -> int:
        """Remove atomicamente todos os segredos efemeros com TTL vencido."""
        if not os.path.isfile(self.path):
            return 0
        now_ep = time.time()
        removed = 0
        with InterProcessFileLock(self.path):
            data = self._load()
            keep = {}
            for k, blob in data["entries"].items():
                exp_ts = blob.get("expires_epoch")
                if exp_ts is not None and now_ep > float(exp_ts):
                    removed += 1
                else:
                    keep[k] = blob
            if removed > 0:
                data["entries"] = keep
                self._save_unlocked(data)
        return removed

    @staticmethod
    def split_master_passphrase(passphrase: str, threshold: int = 3, shares: int = 5) -> list:
        """Divide a passphrase mestra do cofre em fragmentos Shamir (M-de-N)."""
        from onixos.security.crypto_advanced import shamir_split_secret

        return shamir_split_secret(str(passphrase).encode("utf-8"), threshold=threshold, shares=shares)

    @staticmethod
    def recover_master_passphrase(share_tokens: list) -> str:
        """Reconstroi a passphrase mestra a partir de >= threshold fragmentos Shamir."""
        from onixos.security.crypto_advanced import shamir_recover_secret

        return shamir_recover_secret(share_tokens).decode("utf-8")

    def list_keys(self) -> list:
        data = self._load()
        now_ep = time.time()
        return sorted(
            k for k, blob in data["entries"].items()
            if blob.get("expires_epoch") is None or now_ep <= float(blob["expires_epoch"])
        )

    def rotate_passphrase(self, old_passphrase: str, new_passphrase: str) -> int:
        """Rotaciona chave mestra recifrando atomicamente todos os segredos ativos e preservando TTLs."""
        if not new_passphrase:
            raise ValueError("nova passphrase obrigatoria")
        now_ep = time.time()
        with InterProcessFileLock(self.path):
            data = self._load()
            re_sealed = {}
            for k, blob in data["entries"].items():
                exp_ts = blob.get("expires_epoch")
                if exp_ts is not None and now_ep > float(exp_ts):
                    continue
                plain = decrypt_secret(blob, old_passphrase)
                new_blob = encrypt_secret(plain, new_passphrase, self.iterations)
                if exp_ts is not None:
                    new_blob["expires_epoch"] = exp_ts
                re_sealed[k] = new_blob
            data["entries"] = re_sealed
            self._save_unlocked(data)
            return len(re_sealed)

    def verify_structure(self) -> tuple:
        if not os.path.isfile(self.path):
            return True, 0, "cofre ainda nao inicializado"
        try:
            data = self._load()
            for k, blob in data["entries"].items():
                for req in ("salt", "nonce", "ct", "mac"):
                    if req not in blob:
                        return False, len(data["entries"]), "registro '%s' incompleto" % k
            return True, len(data["entries"]), "estrutura valida (%d segredo(s))" % len(data["entries"])
        except Exception as exc:
            return False, 0, "erro no cofre: %s" % exc
