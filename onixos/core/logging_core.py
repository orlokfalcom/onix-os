"""Logger Estruturado Zero-Trust do Onix OS v4.1 (100% stdlib).

Substitui blocos silenciosos `except Exception: pass` por registro estruturado
em ring-buffer (com redacao automatica de segredos, tokens e chaves privadas).
"""

import re
import threading
import time

REDACT_PATTERNS = (
    (re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"), "[REDACTED_PRIVATE_KEY]"),
    (re.compile(r"\bONIX-AGE-V1:[A-Za-z0-9+/=]{12,}"), "ONIX-AGE-V1:[REDACTED]"),
    (re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16})\b"), "[REDACTED_TOKEN]"),
    (
        re.compile(r"(?i)\b(password|passwd|passphrase|api[_-]?key|secret[_-]?key|token)\s*[:=]\s*['\"]?([^\s,'\"]{4,})['\"]?"),
        r"\1=[REDACTED]",
    ),
)


def redact_secrets(text: str) -> str:
    """Redige credenciais, chaves e tokens antes de qualquer registro de log."""
    out = str(text or "")
    for rx, repl in REDACT_PATTERNS:
        out = rx.sub(repl, out)
    return out


class OnixStructuredLogger:
    """Ring-buffer thread-safe de eventos estruturados com redacao automatica."""

    def __init__(self, max_entries: int = 300):
        self.max_entries = max(50, int(max_entries))
        self._lock = threading.Lock()
        self._entries = []

    def log(self, level: str, component: str, message: str, exc=None) -> dict:
        detail = redact_secrets(message)
        if exc is not None:
            detail = "%s (%s: %s)" % (detail, type(exc).__name__, redact_secrets(str(exc)))
        entry = {
            "ts_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "level": str(level or "INFO").upper(),
            "component": str(component or "onix"),
            "message": detail[:320],
        }
        with self._lock:
            self._entries.append(entry)
            if len(self._entries) > self.max_entries:
                self._entries.pop(0)
        return entry

    def recent(self, limit: int = 20) -> list:
        with self._lock:
            return list(self._entries[-max(1, int(limit)) :])

    def count(self) -> int:
        with self._lock:
            return len(self._entries)


_GLOBAL_LOGGER = OnixStructuredLogger()


def get_logger() -> OnixStructuredLogger:
    return _GLOBAL_LOGGER


def log_recoverable(component: str, message: str, exc=None) -> dict:
    """Registra excecao recuperavel com redacao sem interromper o fluxo critico."""
    return _GLOBAL_LOGGER.log("WARN", component, message, exc=exc)
