"""Onix P2P LAN Sync Daemon & Client (Zero-Server E2EE + Ed25519 + SAS, 100% stdlib).

Sincronizacao peer-to-peer direta entre dispositivos Onix OS sem servidor central:
  1. Handshake mutuo com chave publica Ed25519 + codigo SAS verificavel (generate_sas_code);
  2. Autenticacao por challenge-response Ed25519 com nonce anti-replay;
  3. Transferencia de pacotes .onixsync.enc (E2EE Encrypt-then-MAC) com validacao SHA-256.
"""

import hashlib
import hmac
import http.server
import json
import os
import secrets
import threading
import time
import urllib.error
import urllib.request

from onixos.security.ed25519 import generate_keypair, public_key_from_seed, sign, verify
from onixos.security.sync_bundle import generate_sas_code


class P2PSyncPeer:
    """No P2P E2EE Zero-Trust com servidor HTTP local/LAN e cliente autenticado."""

    def __init__(
        self,
        bundle_path: str,
        private_key_hex: str = "",
        trusted_peers: set = None,
        host: str = "127.0.0.1",
        port: int = 0,
    ):
        self.bundle_path = os.path.abspath(os.path.expanduser(str(bundle_path)))
        if private_key_hex and len(private_key_hex.strip()) == 64:
            self._priv_hex = private_key_hex.strip().lower()
            self._pub_hex = public_key_from_seed(bytes.fromhex(self._priv_hex)).hex()
        else:
            self._priv_hex, self._pub_hex = generate_keypair()
        self.trusted_peers = {str(p).strip().lower() for p in (trusted_peers or set()) if str(p).strip()}
        self.host = str(host or "127.0.0.1")
        self.port = int(port)
        self._nonces = {}
        self._lock = threading.Lock()
        self._httpd = None
        self._thread = None

    @property
    def public_key_hex(self) -> str:
        return self._pub_hex

    def trust_peer(self, peer_pub_hex: str) -> str:
        clean = str(peer_pub_hex or "").strip().lower()
        if len(clean) != 64:
            raise ValueError("chave publica Ed25519 do peer invalida (esperado 64 hex)")
        self.trusted_peers.add(clean)
        return generate_sas_code(self._pub_hex, clean)

    def _issue_nonce(self) -> str:
        now = time.monotonic()
        with self._lock:
            self._nonces = {k: v for k, v in self._nonces.items() if now - v < 60.0}
            nonce = secrets.token_hex(16)
            self._nonces[nonce] = now
            return nonce

    def _consume_nonce(self, nonce: str) -> bool:
        now = time.monotonic()
        with self._lock:
            ts = self._nonces.pop(str(nonce or ""), None)
            return ts is not None and (now - ts) < 60.0

    def start(self) -> tuple:
        """Inicia o daemon P2P em thread daemon e retorna (host, port)."""
        peer = self

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                return

            def _send(self, code: int, obj: dict):
                raw = json.dumps(obj, sort_keys=True).encode("utf-8")
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def do_GET(self):
                if self.path == "/p2p/hello":
                    nonce = peer._issue_nonce()
                    self._send(200, {
                        "protocol": "onix-p2p-sync/2.0",
                        "public_key": peer._pub_hex,
                        "nonce": nonce,
                        "has_bundle": os.path.isfile(peer.bundle_path),
                    })
                    return
                self._send(404, {"ok": False, "error": "rota p2p desconhecida"})

            def do_POST(self):
                if self.path != "/p2p/pull":
                    self._send(404, {"ok": False, "error": "rota p2p desconhecida"})
                    return
                try:
                    length = min(65536, int(self.headers.get("Content-Length", "0")))
                    body = json.loads(self.rfile.read(length).decode("utf-8"))
                except Exception:
                    self._send(400, {"ok": False, "error": "JSON invalido"})
                    return
                req_pub = str(body.get("peer_public_key", "")).strip().lower()
                nonce = str(body.get("nonce", "")).strip()
                sig_hex = str(body.get("sig_hex", "")).strip().lower()
                if not peer.trusted_peers or req_pub not in peer.trusted_peers:
                    self._send(403, {"ok": False, "error": "peer nao confiavel (fail-closed)"})
                    return
                if not peer._consume_nonce(nonce):
                    self._send(403, {"ok": False, "error": "nonce invalido ou expirado (anti-replay)"})
                    return
                msg = ("ONIX-P2P-PULL:%s:%s" % (nonce, peer._pub_hex)).encode("ascii")
                try:
                    ok_sig = verify(bytes.fromhex(req_pub), msg, bytes.fromhex(sig_hex))
                except ValueError:
                    ok_sig = False
                if not ok_sig:
                    self._send(403, {"ok": False, "error": "assinatura Ed25519 do peer invalida"})
                    return
                if not os.path.isfile(peer.bundle_path):
                    self._send(404, {"ok": False, "error": "bundle E2EE ausente neste peer"})
                    return
                with open(peer.bundle_path, "r", encoding="utf-8") as fh:
                    raw_txt = fh.read()
                sha = hashlib.sha256(raw_txt.encode("utf-8")).hexdigest()
                sas = generate_sas_code(peer._pub_hex, req_pub)
                self._send(200, {
                    "ok": True,
                    "sas_code": sas,
                    "bundle_sha256": sha,
                    "bundle_json": raw_txt,
                })

        self._httpd = http.server.ThreadingHTTPServer((self.host, self.port), _Handler)
        actual_host, actual_port = self._httpd.server_address
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return actual_host, int(actual_port)

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
            self._httpd = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None

    def pull_from(self, remote_url: str, expected_peer_pub_hex: str, dst_path: str, timeout_s: float = 5.0) -> dict:
        """Executa handshake Ed25519 + SAS e baixa bundle E2EE verificado de outro peer."""
        base = str(remote_url or "").rstrip("/")
        exp_pub = str(expected_peer_pub_hex or "").strip().lower()
        with urllib.request.urlopen(base + "/p2p/hello", timeout=timeout_s) as resp:
            hello = json.loads(resp.read(65536).decode("utf-8"))
        remote_pub = str(hello.get("public_key", "")).strip().lower()
        if exp_pub and not hmac.compare_digest(remote_pub, exp_pub):
            raise PermissionError("chave publica do peer remoto diverge do esperado (possivel MITM)")
        nonce = str(hello.get("nonce", ""))
        msg = ("ONIX-P2P-PULL:%s:%s" % (nonce, remote_pub)).encode("ascii")
        sig_hex = sign(bytes.fromhex(self._priv_hex), msg).hex()
        payload = json.dumps({
            "peer_public_key": self._pub_hex,
            "nonce": nonce,
            "sig_hex": sig_hex,
        }).encode("utf-8")
        req = urllib.request.Request(
            base + "/p2p/pull",
            data=payload,
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp2:
                res = json.loads(resp2.read(2 * 1024 * 1024).decode("utf-8"))
        except urllib.error.HTTPError as exc:
            err_body = ""
            try:
                err_body = exc.read(4096).decode("utf-8", errors="replace")
            finally:
                exc.close()
            raise PermissionError("P2P HTTP %d: %s" % (exc.code, err_body))
        if not res.get("ok"):
            raise PermissionError(res.get("error", "falha no pull P2P"))
        raw_txt = str(res["bundle_json"])
        calc_sha = hashlib.sha256(raw_txt.encode("utf-8")).hexdigest()
        if not hmac.compare_digest(calc_sha, str(res.get("bundle_sha256", ""))):
            raise ValueError("integridade SHA-256 do bundle P2P violada em transito")
        sas_local = generate_sas_code(self._pub_hex, remote_pub)
        if sas_local != res.get("sas_code"):
            raise PermissionError("codigo SAS divergente entre peers")
        dst_abs = os.path.abspath(os.path.expanduser(str(dst_path)))
        parent = os.path.dirname(dst_abs) or "."
        os.makedirs(parent, exist_ok=True)
        with open(dst_abs, "w", encoding="utf-8") as fh:
            fh.write(raw_txt)
        return {"ok": True, "sas_code": sas_local, "bundle_sha256": calc_sha, "saved_to": dst_abs}
