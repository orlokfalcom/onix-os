"""Onix Amnesic Session Controller (inspirado no Tails OS - RAM-Only & Zero-Trace Wipe).

Cria um espaco de execucao efemero (preferindo /dev/shm tmpfs no Linux) para audit_log,
vault, time_travel e memoria semantica, com zeragem multi-passo (0x00 + aleatorio + 0x00)
e remocao segura de todos os vestigios ao encerrar a sessao.
"""

import os
import shutil
import tempfile

from onixos.core.platform_compat import safe_chmod


def _choose_ephemeral_parent() -> str:
    if os.name == "posix" and os.path.isdir("/dev/shm") and os.access("/dev/shm", os.W_OK):
        return "/dev/shm"
    return tempfile.gettempdir()


def secure_wipe_file(path: str) -> bool:
    """Sobrescreve arquivo com zeros, bytes aleatorios e zeros antes de remover (anti-forense)."""
    if not os.path.isfile(path):
        return False
    try:
        sz = os.path.getsize(path)
        if sz > 0:
            with open(path, "r+b") as fh:
                for pattern in (b"\x00", None, b"\x00"):
                    fh.seek(0)
                    rem = sz
                    while rem > 0:
                        chunk_sz = min(65536, rem)
                        data = os.urandom(chunk_sz) if pattern is None else (pattern * chunk_sz)
                        fh.write(data)
                        rem -= chunk_sz
                    fh.flush()
                    try:
                        os.fsync(fh.fileno())
                    except OSError:
                        pass
        os.unlink(path)
        return True
    except OSError:
        try:
            os.unlink(path)
        except OSError:
            pass
        return False


class AmnesicSession:
    """Sessao efemera estilo Tails OS (zero persistencia em disco apos wipe)."""

    def __init__(self, prefix: str = "onix_amnesic_"):
        self.parent = _choose_ephemeral_parent()
        self.ram_backed = self.parent == "/dev/shm"
        self.root_dir = tempfile.mkdtemp(prefix=prefix, dir=self.parent)
        safe_chmod(self.root_dir, 0o700)
        self.wiped = False

    def build_config(self, base_config=None):
        """Retorna Config redirecionando todo o estado mutavel para o diretorio efemero."""
        from onixos.config import Config

        cfg = Config(
            workdir=self.root_dir,
            audit_log_path=os.path.join(self.root_dir, "audit.jsonl"),
            fim_baseline_path=os.path.join(self.root_dir, "fim.json"),
            canary_db_path=os.path.join(self.root_dir, "canaries.json"),
            vault_path=os.path.join(self.root_dir, "vault.json"),
            tcc_policy_path=os.path.join(self.root_dir, "tcc.json"),
            firewall_l7_path=os.path.join(self.root_dir, "fwl7.json"),
            generations_dir=os.path.join(self.root_dir, "generations"),
            file_jail_roots=[self.root_dir],
            security_domain=getattr(base_config, "security_domain", "untrusted") if base_config else "untrusted",
            role=getattr(base_config, "role", "operator") if base_config else "operator",
        )
        return cfg

    def wipe(self) -> dict:
        """Executa zeragem segura de todos os arquivos da sessao e remove a arvore efemera."""
        files_wiped = 0
        if os.path.isdir(self.root_dir):
            for dp, _, fn in os.walk(self.root_dir, topdown=False):
                for f in fn:
                    if secure_wipe_file(os.path.join(dp, f)):
                        files_wiped += 1
            shutil.rmtree(self.root_dir, ignore_errors=True)
        self.wiped = True
        return {
            "ok": not os.path.exists(self.root_dir),
            "files_wiped": files_wiped,
            "ram_backed": self.ram_backed,
            "root_dir": self.root_dir,
        }


def format_amnesic_status() -> str:
    parent = _choose_ephemeral_parent()
    ram = parent == "/dev/shm"
    return "\n".join([
        "=== Onix Amnesic Session Mode (Tails-Style Zero-Trace) ===",
        "  Armazenamento Efemero : %s (%s)" % (parent, "RAM tmpfs (/dev/shm)" if ram else "diretorio temporario com wipe 3-passos"),
        "  Politica de Encerrar  : sobrescrita 3-passos (0x00 -> CSPRNG -> 0x00) + unlink",
        "  Uso via CLI           : python main.py --amnesic [--exec <cmd>]",
    ])
