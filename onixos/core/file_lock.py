"""FileLock multi-SO (POSIX fcntl.flock + Windows msvcrt.locking + threading.RLock).

Protege arquivos criticos de estado (como AuditLog SHA-256) contra race conditions
entre multiplas threads e multiplos processos simultaneos (CLI, Desktop GUI e Web HUD).
100% Python stdlib, sem vazamento de file descriptors.
"""

import os
import threading
import time

_THREAD_LOCKS_GUARD = threading.Lock()
_THREAD_LOCKS = {}


def _get_thread_lock(lock_path: str) -> threading.RLock:
    key = os.path.abspath(lock_path)
    with _THREAD_LOCKS_GUARD:
        lk = _THREAD_LOCKS.get(key)
        if lk is None:
            lk = threading.RLock()
            _THREAD_LOCKS[key] = lk
        return lk


class InterProcessFileLock:
    """Context manager de lock exclusivo multi-thread e multi-processo."""

    def __init__(self, target_path: str, timeout_s: float = 5.0):
        self.lock_path = os.path.abspath(str(target_path)) + ".lock"
        self.timeout_s = max(0.5, float(timeout_s))
        self._tlock = _get_thread_lock(self.lock_path)
        self._fh = None

    def _acquire_os_lock(self, fh) -> None:
        deadline = time.monotonic() + self.timeout_s
        if os.name == "posix":
            import fcntl

            while True:
                try:
                    fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                    return
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("timeout ao adquirir file lock POSIX: %s" % self.lock_path)
                    time.sleep(0.01)
        elif os.name == "nt":
            import msvcrt

            fh.seek(0)
            while True:
                try:
                    msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
                    return
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("timeout ao adquirir file lock Windows: %s" % self.lock_path)
                    time.sleep(0.01)

    def _release_os_lock(self, fh) -> None:
        if os.name == "posix":
            import fcntl

            try:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
            except OSError:
                pass
        elif os.name == "nt":
            import msvcrt

            try:
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            except OSError:
                pass

    def __enter__(self):
        self._tlock.acquire()
        try:
            parent = os.path.dirname(self.lock_path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            fh = open(self.lock_path, "a+b")
            try:
                if os.path.getsize(self.lock_path) == 0:
                    fh.write(b"0")
                    fh.flush()
                self._acquire_os_lock(fh)
            except Exception:
                fh.close()
                raise
            self._fh = fh
            return self
        except Exception:
            self._tlock.release()
            raise

    def __exit__(self, exc_type, exc_val, exc_tb):
        fh = self._fh
        self._fh = None
        try:
            if fh is not None:
                try:
                    self._release_os_lock(fh)
                finally:
                    fh.close()
        finally:
            self._tlock.release()
        return False
