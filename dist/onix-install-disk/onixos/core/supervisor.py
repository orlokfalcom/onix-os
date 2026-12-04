"""Supervisor - supervisao de agentes e Circuit Breaker (padrao microkernel/OTP).

Monitora chamadas, latencia e falhas consecutivas por agente. Se um agente
falhar repetidamente, o disjuntor abre (OPEN) para isolar falhas em cascata.
"""

import threading
import time


class AgentSupervisor:
    def __init__(self, failure_threshold: int = 3, recovery_seconds: float = 30.0, event_bus=None):
        self.failure_threshold = max(1, int(failure_threshold))
        self.recovery_seconds = float(recovery_seconds)
        self.event_bus = event_bus
        self._lock = threading.Lock()
        self._stats = {}

    def _entry(self, agent_name: str) -> dict:
        if agent_name not in self._stats:
            self._stats[agent_name] = {
                "calls": 0,
                "errors": 0,
                "consecutive_errors": 0,
                "total_ms": 0.0,
                "state": "HEALTHY",
                "opened_at": 0.0,
                "last_error": "",
            }
        return self._stats[agent_name]

    def can_execute(self, agent_name: str):
        """Retorna (permitido, motivo) conforme estado do circuit breaker."""
        with self._lock:
            st = self._entry(agent_name)
            if st["state"] == "OPEN":
                elapsed = time.monotonic() - st["opened_at"]
                if elapsed >= self.recovery_seconds:
                    st["state"] = "HALF_OPEN"
                    return True, "meio-aberto para recuperacao"
                wait_left = max(1, int(self.recovery_seconds - elapsed))
                return False, "disjuntor aberto para '%s' (aguarde %ds ou /reset %s)" % (
                    agent_name,
                    wait_left,
                    agent_name,
                )
            return True, "ok"

    def record_success(self, agent_name: str, duration_ms: float) -> None:
        with self._lock:
            st = self._entry(agent_name)
            st["calls"] += 1
            st["consecutive_errors"] = 0
            st["total_ms"] += max(0.0, float(duration_ms))
            st["state"] = "HEALTHY"
            st["last_error"] = ""

    def record_failure(self, agent_name: str, duration_ms: float, error_msg: str) -> None:
        tripped = False
        with self._lock:
            st = self._entry(agent_name)
            st["calls"] += 1
            st["errors"] += 1
            st["consecutive_errors"] += 1
            st["total_ms"] += max(0.0, float(duration_ms))
            st["last_error"] = str(error_msg)[:120]
            if st["consecutive_errors"] >= self.failure_threshold:
                st["state"] = "OPEN"
                st["opened_at"] = time.monotonic()
                tripped = True
            else:
                st["state"] = "DEGRADED"
        if tripped and self.event_bus is not None:
            self.event_bus.publish(
                "supervisor.circuit_open",
                {"agent": agent_name, "error": error_msg},
            )

    def reset(self, agent_name: str = "") -> str:
        with self._lock:
            if agent_name:
                st = self._entry(agent_name)
                st["consecutive_errors"] = 0
                st["state"] = "HEALTHY"
                st["opened_at"] = 0.0
                return "Disjuntor reiniciado para agente '%s'." % agent_name
            for st in self._stats.values():
                st["consecutive_errors"] = 0
                st["state"] = "HEALTHY"
                st["opened_at"] = 0.0
            return "Todos os disjuntores reiniciados."

    def report(self, agent_names=None) -> str:
        with self._lock:
            names = sorted(set(self._stats.keys()) | set(agent_names or []))
            lines = ["Saude dos agentes (Supervisor / Circuit Breaker):"]
            for name in names:
                st = self._entry(name)
                avg_ms = (st["total_ms"] / st["calls"]) if st["calls"] else 0.0
                lines.append(
                    "  %-8s [%-9s] chamadas=%d erros=%d media=%.1fms"
                    % (name, st["state"], st["calls"], st["errors"], avg_ms)
                )
        return "\n".join(lines)
