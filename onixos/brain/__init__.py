"""Pacote Cerebral Onix IA v6.0 integrado ao Onix OS (100% Python stdlib).

Unifica:
- Connectome16D (512 camadas, 16 dimensoes D0..D15, estado neural real do Onix IA)
- SemanticIntentRouter (roteamento vetorial IDF-cosseno -> Actions Zero-Trust)
- OfflineCortex (matematica AST, sequencias logicas, falacias, resumo TF-IDF,
  Memoria Semantica SQLite, Enciclopedia FTS5 e Ciber-Imunidade D8)
"""

import os
import re

from onixos.brain.connectome_16d import Connectome16D
from onixos.brain.offline_cortex import (
    LocalEncyclopediaStore,
    SemanticMemoryStore,
    detect_fallacies,
    safe_eval_math,
    scan_d8_cyber_immunity,
    solve_logic_sequence,
    summarize_extractive,
)
from onixos.brain.semantic_router import SemanticIntentRouter

MATH_EXTRACT_RE = re.compile(r"([0-9\s\+\-\*/\(\)\.\^]+|(?:sqrt|log|log10|sin|cos|tan|mean|median|abs|round)\s*\([^\)]+\))")


class OnixBrain:
    """Facade cerebral principal do Onix IA operando nativamente dentro do Onix OS."""

    def __init__(self, state_path: str = "", semantic_db: str = "", wiki_db: str = ""):
        self.connectome = Connectome16D(state_path=state_path)
        self.router = SemanticIntentRouter()
        self.memory = SemanticMemoryStore(db_path=semantic_db)
        self.wiki = LocalEncyclopediaStore(db_path=wiki_db)

    def status(self) -> dict:
        prop = self.connectome.propagate("status cerebro onix ia 16d")
        return {
            "engine": "Onix IA v6.0 Brain (16D / 512 camadas)",
            "total_layers": prop["total_layers"],
            "dimensions_count": prop["dimensions_count"],
            "state_loaded": prop["state_loaded"],
            "total_passes": prop["total_passes"],
            "consolidation_cycles": prop["consolidation_cycles"],
            "immune_vigilance": prop["immune_vigilance"],
            "coherence": prop["coherence"],
            "pfit_integration": prop["pfit_integration"],
            "neuromodulators": prop["neuromodulators"],
            "semantic_memories": self.memory.count(),
            "encyclopedia_articles": self.wiki.count(),
            "zero_external_deps": True,
        }

    def format_status(self) -> str:
        st = self.status()
        nm = st["neuromodulators"]
        return "\n".join([
            "=== Cerebro Onix IA v6.0 (Integrado ao Onix OS Zero-Trust) ===",
            "  Arquitetura        : Connectoma %dD / %d camadas (Hiper-Tesseracto 4D)" % (st["dimensions_count"], st["total_layers"]),
            "  Estado Neural Real : %s (passes=%d | consolidacoes=%d)" % (
                "CARREGADO" if st["state_loaded"] else "PADRAO", st["total_passes"], st["consolidation_cycles"]
            ),
            "  Coerencia / P-FIT  : %.3f | P-FIT=%.3f | Vigilancia D8=%.3f" % (
                st["coherence"], st["pfit_integration"], st["immune_vigilance"]
            ),
            "  Neuromoduladores   : DA=%.3f | ACh=%.3f | NE=%.3f" % (nm["DA"], nm["ACh"], nm["NE"]),
            "  Memoria Semantica  : %d memoria(s) SQLite | Enciclopedia FTS5: %d artigo(s)" % (
                st["semantic_memories"], st["encyclopedia_articles"]
            ),
            "  Regra Zero-Trust   : Cerebro DECIDE (Intent/Action); Agentes EXECUTAM sob PermissionPolicy + Pledge + s/N",
        ])

    def remember(self, fact: str, tags: str = "onix-os") -> str:
        text = str(fact or "").strip()
        if not text:
            return "[ERRO] informe um fato para memorizar."
        row_id = self.memory.add(text, tags=tags, source="onix-os")
        return "[OK] Memoria semantica #%d gravada no hipocampo D10 (%d caracteres)." % (row_id, len(text))

    def recall(self, query: str, top_k: int = 3) -> str:
        hits = self.memory.search(query, top_k=top_k)
        if not hits:
            return "[INFO] Nenhuma memoria semantica correspondente a '%s'." % query
        lines = ["=== Memoria Semantica Onix IA (Hipocampo D10) ==="]
        for h in hits:
            lines.append("  [#%s | score=%.2f | tags=%s] %s" % (h["id"], h["score"], h["tags"] or "-", str(h["content"])[:160]))
        return "\n".join(lines)

    def _try_math(self, text: str):
        low = str(text or "").strip()
        has_math_hint = any(k in low.lower() for k in ("calcule", "quanto e", "quanto da", "sqrt(", "log(", "sin(", "cos(", "mean(", "median("))
        has_op = bool(re.search(r"\d\s*[\+\-\*/\^]\s*\d", low))
        if not (has_math_hint or has_op):
            return None
        # Tenta primeiro a string inteira limpa, depois subexpressao
        candidates = [low]
        for m in re.finditer(r"(?:(?:sqrt|log|log10|sin|cos|tan|mean|median|abs|round)\s*\([^\)]+\)|[\d\.\(\)\s\+\-\*/\^]+)", low):
            seg = m.group(0).strip()
            if len(seg) >= 3 and (any(c in seg for c in "+-*/^") or "(" in seg):
                candidates.append(seg)
        for cand in candidates:
            try:
                val = safe_eval_math(cand)
                return cand, val
            except Exception:
                continue
        return None

    def think(self, query: str) -> dict:
        """Processa consulta no Connectoma 16D + D8 + Logica + Matematica + RAG Local."""
        q = str(query or "").strip()
        prop = self.connectome.propagate(q)
        d8 = scan_d8_cyber_immunity(q, immune_vigilance=prop["immune_vigilance"])
        dom = self.router.classify_domain(q)
        fallacies = detect_fallacies(q)

        parts = []
        if d8["threats_count"] > 0:
            parts.append(
                "[D8 CIBER-IMUNIDADE: %s] Padrao suspeito detectado (%s). Entrada contida sob Zero-Trust sem execucao privilegiada."
                % (d8["risk_level"], ", ".join(d8["threats"]))
            )

        seq = solve_logic_sequence(q)
        if seq is not None:
            parts.append(
                "[Raciocinio D1 - %s] Proximo termo: %s (%s)." % (seq["type"], seq["next"], seq["rule"])
            )
        else:
            mres = self._try_math(q)
            if mres is not None:
                expr_used, val = mres
                fmt = str(int(round(val))) if abs(val - round(val)) < 1e-9 else ("%.4f" % val).rstrip("0").rstrip(".")
                parts.append("[Matematica AST Segura] %s = %s" % (expr_used, fmt))

        if fallacies:
            parts.append("[Alerta Logico D1] Possivel vies/falacia detectado: %s." % ", ".join(fallacies))

        wiki_hits = self.wiki.search(q, limit=2)
        if wiki_hits:
            for wh in wiki_hits:
                resumo = summarize_extractive(wh["summary"], max_sentences=2, query=q)
                parts.append("[Enciclopedia Onix IA - %s] %s" % (wh["title"], resumo))

        mem_hits = self.memory.search(q, top_k=2)
        if mem_hits:
            parts.append("[Memoria D10] " + " | ".join(str(m["content"])[:140] for m in mem_hits))

        if not parts:
            parts.append(
                "[Onix IA 16D | %s] Dominio '%s' analisado pelas 512 camadas (dimensao dominante: %s - %s). "
                "Use 'ajuda' para comandos do SO, 'pensar <pergunta>' para raciocinio ou 'memorizar <fato>' para gravar no hipocampo D10."
                % (prop["dominant_id"], dom["label"], prop["dominant_id"], prop["dominant_name"])
            )

        header = "[Onix IA 16D | %s:%s | D8=%s | %.2fms]" % (
            prop["dominant_id"], prop["dominant_key"], d8["risk_level"], prop["latency_ms"]
        )
        reply = header + "\n" + "\n".join(parts)
        return {
            "reply": reply,
            "connectome": prop,
            "d8": d8,
            "domain": dom,
            "wiki_hits": len(wiki_hits),
            "memory_hits": len(mem_hits),
        }


__all__ = ["OnixBrain", "Connectome16D", "SemanticIntentRouter"]
