"""Sondas Dinamicas & Quantize Log2 (inspirado no DTrace do illumos/FreeBSD).

Registra eventos de sonda no formato canonico DTrace `provider:module:func:name`
e gera agregacoes de latencia (count, min, avg, max) com histograma log2
(`quantize()`) em ASCII puro e zero dependencias.
"""

import math
import time
from collections import defaultdict


class DTraceProbeEngine:
    """Motor leve de sondas dinamicas estilo DTrace."""

    def __init__(self, max_events: int = 500):
        self.max_events = max(50, int(max_events))
        self._events = []
        self._latencies = defaultdict(list)

    def fire(self, probe: str, latency_ms: float = 0.0, detail: str = "") -> None:
        p_name = str(probe or "onix:core:unknown:tick")
        lat = max(0.0, float(latency_ms))
        self._events.append({
            "ts": time.strftime("%H:%M:%S"),
            "probe": p_name,
            "latency_ms": round(lat, 3),
            "detail": str(detail or "")[:80],
        })
        if len(self._events) > self.max_events:
            self._events.pop(0)
        self._latencies[p_name].append(lat)
        if len(self._latencies[p_name]) > self.max_events:
            self._latencies[p_name].pop(0)

    def quantize_buckets(self, values: list) -> list:
        """Agrupa latencias (ms) em faixas de potencia de 2 estilo DTrace quantize()."""
        buckets = defaultdict(int)
        for v in values:
            if v < 1.0:
                b = 0
            else:
                b = 1 << int(math.floor(math.log2(v)))
            buckets[b] += 1
        return sorted(buckets.items())

    def stats(self) -> dict:
        out = {}
        for probe, vals in self._latencies.items():
            if not vals:
                continue
            s_vals = sorted(vals)
            p95_idx = min(len(s_vals) - 1, int(len(s_vals) * 0.95))
            out[probe] = {
                "count": len(vals),
                "min_ms": round(s_vals[0], 2),
                "avg_ms": round(sum(vals) / float(len(vals)), 2),
                "p95_ms": round(s_vals[p95_idx], 2),
                "max_ms": round(s_vals[-1], 2),
            }
        return out

    def format_report(self) -> str:
        st = self.stats()
        lines = [
            "=== DTrace Dynamic Probes & Quantize() (estilo illumos / FreeBSD) ===",
            "  Sondas registradas : %d | Eventos capturados: %d" % (len(st), len(self._events)),
        ]
        if not st:
            lines.append("  [INFO] Nenhuma sonda disparada ainda nesta sessao.")
            return "\n".join(lines)
        lines.append("  %-34s %6s %8s %8s %8s" % ("PROBE (prov:mod:fn:name)", "COUNT", "AVG ms", "P95 ms", "MAX ms"))
        lines.append("  " + "-" * 70)
        all_vals = []
        for p_name, m in sorted(st.items()):
            lines.append("  %-34s %6d %8.2f %8.2f %8.2f" % (p_name[:34], m["count"], m["avg_ms"], m["p95_ms"], m["max_ms"]))
            all_vals.extend(self._latencies[p_name])
        lines.append("  Histograma Log2 quantize(ms):")
        buckets = self.quantize_buckets(all_vals)
        max_c = max((c for _, c in buckets), default=1)
        for b, cnt in buckets:
            bar_len = max(1, int((cnt / float(max_c)) * 20))
            lbl = "<1ms" if b == 0 else ">=%dms" % b
            lines.append("    %-8s | %-20s (%d)" % (lbl, "@" * bar_len, cnt))
        return "\n".join(lines)


_GLOBAL_DTRACE = DTraceProbeEngine()


def get_dtrace_engine() -> DTraceProbeEngine:
    return _GLOBAL_DTRACE
