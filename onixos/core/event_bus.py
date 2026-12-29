"""EventBus - barramento de eventos desacoplado estilo microkernel.

Permite telemetria estruturada em tempo real entre Router, Supervisor
e Console sem acoplamento direto, mantendo ring-buffer em memoria.
"""

from collections import deque
import threading
import time

from onixos.core.logging_core import log_recoverable


class EventBus:
    def __init__(self, max_events: int = 200):
        self._lock = threading.Lock()
        self._subscribers = {}
        self._history = deque(maxlen=max(10, int(max_events)))

    def subscribe(self, topic: str, callback) -> None:
        with self._lock:
            self._subscribers.setdefault(topic, []).append(callback)

    def publish(self, topic: str, payload=None) -> dict:
        event = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "topic": str(topic),
            "payload": dict(payload) if isinstance(payload, dict) else {"value": payload},
        }
        with self._lock:
            self._history.append(event)
            callbacks = list(self._subscribers.get(topic, [])) + list(self._subscribers.get("*", []))
        for cb in callbacks:
            try:
                cb(event)
            except Exception as exc:
                log_recoverable("event_bus", "falha em subscriber do topico %s" % topic, exc)
        return event

    def recent(self, limit: int = 10) -> list:
        with self._lock:
            items = list(self._history)
        return items[-max(1, int(limit)):]
