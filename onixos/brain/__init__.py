"""Pacote Cerebral Onix IA v6.0+ integrado ao Onix OS v3.1 (100% Python stdlib).

Unifica:
- Connectome16D (512 camadas, 16 dimensoes D0..D15, plasticidade Hebbiana online)
- SemanticIntentRouter (NER local + roteamento vetorial IDF-cosseno -> Actions Zero-Trust)
- OfflineCortex (matematica AST composta, sequencias logicas, falacias, resumo TF-IDF,
  KB nativa Onix OS, Memoria Semantica SQLite D10, Enciclopedia BM25 e Ciber-Imunidade D8)
- Working Memory conversacional (ultimos 12 turnos da sessao)
"""

import os
import re
import time

from onixos.brain.cognitive_v7 import (
    ONIX_V7_VERSION,
    CryptographicProofLedger,
    QuantumEntanglement16D,
    compute_adaptive_budget,
    load_neuroplasticity_hub_summary,
    run_cognitive_v7,
    stream_cognitive_v7,
)
from onixos.brain.connectome_16d import Connectome16D
from onixos.brain.offline_cortex import (
    ONIX_OS_KB,
    LocalEncyclopediaStore,
    SemanticMemoryStore,
    detect_fallacies,
    extract_and_eval_math,
    scan_d8_cyber_immunity,
    search_onix_kb,
    solve_logic_sequence,
    summarize_extractive,
)
from onixos.brain.semantic_router import SemanticIntentRouter

SUMMARIZE_CMD_RE = re.compile(r"^\s*(?:resuma|resumir|resumo)\s*[:\-]\s*(.+)$", re.IGNORECASE | re.DOTALL)


class OnixBrain:
    """Facade cerebral principal do Onix IA v7.0 operando nativamente dentro do Onix OS."""

    def __init__(
        self,
        state_path: str = "",
        semantic_db: str = "",
        wiki_db: str = "",
        plasticity_path: str = "",
        ledger_db: str = "",
    ):
        self.connectome = Connectome16D(state_path=state_path, plasticity_path=plasticity_path)
        self.router = SemanticIntentRouter()
        self.memory = SemanticMemoryStore(db_path=semantic_db)
        self.wiki = LocalEncyclopediaStore(db_path=wiki_db)
        self.quantum_16d = QuantumEntanglement16D()
        self.ledger_db = ledger_db
        self._proof_ledger = None
        self.working_memory = []

    @property
    def proof_ledger(self) -> CryptographicProofLedger:
        if self._proof_ledger is None:
            self._proof_ledger = CryptographicProofLedger(db_path=self.ledger_db)
        return self._proof_ledger

    def compute_budget(self, prompt: str) -> dict:
        return compute_adaptive_budget(prompt)

    def think_v7(self, query: str) -> dict:
        """Executa pipeline cognitivo completo ONIX v7.0 com prova criptografica Merkle."""
        res = run_cognitive_v7(query, self, ledger=self.proof_ledger)
        self._record_turn(query, "D9", "v7_cognitive")
        return res

    def stream_v7(self, query: str):
        """Gerador de eventos SSE ONIX v7.0 em tempo real."""
        self._record_turn(query, "D9", "v7_stream")
        return stream_cognitive_v7(query, self, ledger=self.proof_ledger)

    def verify_reasoning_ledger(self) -> dict:
        """Verifica integridade matematica da cadeia Merkle Proof-of-Reasoning."""
        return self.proof_ledger.verify_chain()

    def consolidate_synapses(self) -> str:
        """Consolida plasticidade Hebbiana da sessao em disco (ciclo REM)."""
        res = self.connectome.consolidate()
        if res["saved"]:
            return "[OK] Consolidacao REM concluida (%d passes de sessao salvos em %s)." % (
                res["session_passes"], os.path.basename(res["path"])
            )
        return "[OK] Consolidacao REM em memoria (%d passes de sessao)." % res["session_passes"]

    def format_working_memory(self) -> str:
        if not self.working_memory:
            return "[INFO] Working Memory vazia nesta sessao."
        lines = ["=== Working Memory Conversacional (Ultimos %d turnos) ===" % len(self.working_memory)]
        for idx, t in enumerate(self.working_memory, 1):
            lines.append("  %2d. [%s | %s | %s] %s" % (idx, t["ts"], t["dim"], t["route"], t["query"]))
        return "\n".join(lines)

    def _record_turn(self, query: str, dominant_id: str, route: str) -> None:
        self.working_memory.append({
            "ts": time.strftime("%H:%M:%S"),
            "query": str(query or "")[:100],
            "dim": dominant_id,
            "route": route,
        })
        if len(self.working_memory) > 12:
            self.working_memory.pop(0)

    def status(self) -> dict:
        prop = self.connectome.propagate("status cerebro onix ia 16d", update_plasticity=False)
        q_st = self.quantum_16d.entangle([float(prop["dominant_energy"])] * 16)
        nh_st = load_neuroplasticity_hub_summary()
        return {
            "engine": "Onix IA v%s Brain (16D / 512 camadas + SU(2) + System 1/2 + Merkle Proof)" % ONIX_V7_VERSION,
            "v7_version": ONIX_V7_VERSION,
            "total_layers": prop["total_layers"],
            "dimensions_count": prop["dimensions_count"],
            "state_loaded": prop["state_loaded"],
            "total_passes": prop["total_passes"],
            "session_passes": prop["session_passes"],
            "consolidation_cycles": prop["consolidation_cycles"],
            "immune_vigilance": prop["immune_vigilance"],
            "coherence": prop["coherence"],
            "pfit_integration": prop["pfit_integration"],
            "neuromodulators": prop["neuromodulators"],
            "quantum_16d": q_st,
            "neuroplasticity_hub": nh_st,
            "semantic_memories": self.memory.count(),
            "encyclopedia_articles": self.wiki.count(),
            "onix_kb_topics": len(ONIX_OS_KB),
            "working_memory_turns": len(self.working_memory),
            "zero_external_deps": True,
        }

    def format_status(self) -> str:
        st = self.status()
        nm = st["neuromodulators"]
        q = st["quantum_16d"]
        nh = st["neuroplasticity_hub"]
        return "\n".join([
            "=== Cerebro Onix IA v%s (Integrado ao Onix OS Zero-Trust) ===" % ONIX_V7_VERSION,
            "  Arquitetura        : Connectoma %dD / %d camadas (Hiper-Tesseracto 4D + Hebbiano + SU(2))" % (st["dimensions_count"], st["total_layers"]),
            "  Estado Neural Real : %s (passes=%d | sessao=%d | consolidacoes=%d)" % (
                "CARREGADO" if st["state_loaded"] else "PADRAO", st["total_passes"], st["session_passes"], st["consolidation_cycles"]
            ),
            "  Coerencia / P-FIT  : %.3f | P-FIT=%.3f | Vigilancia D8=%.3f" % (
                st["coherence"], st["pfit_integration"], st["immune_vigilance"]
            ),
            "  Quantico 16D SU(2) : fase=%.3f | Bell=%.3f | ganho=%.3fx | drift=%.2e" % (
                q["phase_coherence"], q["mean_bell_coherence"], q["quantum_reasoning_gain"], q["su2_unitarity_drift_max"]
            ),
            "  NeuroplasticityHub : %d/%d estruturas saudaveis (integracao=%.1f%%)" % (
                nh["structures_healthy"], nh["structures_linked"], nh["integration_pct"]
            ),
            "  Neuromoduladores   : DA=%.3f | ACh=%.3f | NE=%.3f" % (nm["DA"], nm["ACh"], nm["NE"]),
            "  Conhecimento Local : %d memoria(s) D10 | %d artigo(s) FTS5 | %d topicos KB Onix OS" % (
                st["semantic_memories"], st["encyclopedia_articles"], st["onix_kb_topics"]
            ),
            "  Motor ONIX v7.0    : System 1<->2 Adaptativo | SAT/Bhaskara | Debate 4 Papeis | Merkle Proof Ledger",
            "  Working Memory     : %d turno(s) em contexto ativo" % st["working_memory_turns"],
            "  Regra Zero-Trust   : Cerebro DECIDE (Intent/Action); Agentes EXECUTAM sob PermissionPolicy + Pledge + s/N",
        ])

    def remember(self, fact: str, tags: str = "onix-os") -> str:
        text = str(fact or "").strip()
        if not text:
            return "[ERRO] informe um fato para memorizar."
        row_id = self.memory.add(text, tags=tags, source="onix-os")
        self._record_turn(text, "D10", "remember")
        return "[OK] Memoria semantica #%d gravada no hipocampo D10 (%d caracteres)." % (row_id, len(text))

    def recall(self, query: str, top_k: int = 3) -> str:
        hits = self.memory.search(query, top_k=top_k, min_score=0.08)
        self._record_turn(query, "D10", "recall")
        if not hits:
            return "[INFO] Nenhuma memoria semantica correspondente a '%s'." % query
        lines = ["=== Memoria Semantica Onix IA (Hipocampo D10) ==="]
        for h in hits:
            lines.append("  [#%s | score=%.2f | tags=%s] %s" % (h["id"], h["score"], h["tags"] or "-", str(h["content"])[:160]))
        return "\n".join(lines)

    def think(self, query: str, explain: bool = False) -> dict:
        """Processa consulta no Connectoma 16D + D8 + Follow-up Contextual + Resumo + Logica + Matematica + KB/RAG."""
        q = str(query or "").strip()
        q_low = q.lower()
        # Resolucao de contexto multi-turno via Working Memory
        if any(k in q_low for k in ("historico cerebral", "ultimas perguntas", "working memory", "contexto atual")):
            rep = self.format_working_memory()
            prop = self.connectome.propagate(q, update_plasticity=False)
            return {
                "reply": "[Onix IA 16D | D10:memoria_episodica | D8=BAIXO]\n" + rep,
                "connectome": prop,
                "d8": {"risk_level": "BAIXO", "threats_count": 0},
                "domain": {"domain": "memoria", "label": "Working Memory"},
                "wiki_hits": 0,
                "kb_hits": 0,
                "memory_hits": len(self.working_memory),
                "route": "working_memory",
            }
        if self.working_memory and re.match(r"^\s*(?:explique\s+melhor|aprofunde|mais\s+detalhes|continue|sobre\s+isso)\b", q_low):
            prev_q = self.working_memory[-1]["query"]
            q = "%s %s" % (prev_q, q)

        prop = self.connectome.propagate(q, update_plasticity=True)
        d8 = scan_d8_cyber_immunity(q, immune_vigilance=prop["immune_vigilance"])
        dom = self.router.classify_domain(q)
        fallacies = detect_fallacies(q)

        parts = []
        solved_exact = False
        route_tag = "cortex"

        if d8["threats_count"] > 0:
            parts.append(
                "[D8 CIBER-IMUNIDADE: %s] Padrao suspeito detectado (%s). Entrada contida sob Zero-Trust sem execucao privilegiada."
                % (d8["risk_level"], ", ".join(d8["threats"]))
            )
            solved_exact = True
            route_tag = "d8_block"

        if not solved_exact:
            m_sum = SUMMARIZE_CMD_RE.match(q)
            if m_sum:
                body = m_sum.group(1).strip()
                parts.append("[Resumo Extrativo TF-IDF (Onix IA D0)] " + summarize_extractive(body, max_sentences=2))
                solved_exact = True
                route_tag = "summarize"

        if not solved_exact:
            seq = solve_logic_sequence(q)
            if seq is not None:
                parts.append(
                    "[Raciocinio D1 - %s] Proximo termo: %s (%s)." % (seq["type"], seq["next"], seq["rule"])
                )
                solved_exact = True
                route_tag = "logic_seq"

        if not solved_exact:
            mres = extract_and_eval_math(q)
            if mres is not None:
                expr_used, val = mres
                fmt = str(int(round(val))) if abs(val - round(val)) < 1e-9 else ("%.4f" % val).rstrip("0").rstrip(".")
                parts.append("[Matematica AST Segura] %s = %s" % (expr_used, fmt))
                solved_exact = True
                route_tag = "math_ast"

        if fallacies:
            parts.append("[Alerta Logico D1] Possivel vies/falacia detectado: %s." % ", ".join(fallacies))

        wiki_hits = []
        mem_hits = []
        kb_hits = []
        if not solved_exact:
            kb_hits = search_onix_kb(q, limit=1)
            for kb in kb_hits:
                parts.append("[Conhecimento Onix OS - %s] %s" % (kb["title"], kb["summary"]))

            wiki_hits = self.wiki.search(q, limit=2)
            for wh in wiki_hits:
                resumo = summarize_extractive(wh["summary"], max_sentences=2, query=q)
                parts.append("[Enciclopedia Onix IA - %s] %s" % (wh["title"], resumo))

            mem_hits = self.memory.search(q, top_k=2, min_score=0.18)
            if mem_hits:
                parts.append("[Memoria D10] " + " | ".join(str(m["content"])[:140] for m in mem_hits))
            if kb_hits or wiki_hits or mem_hits:
                route_tag = "rag_local"

        if not parts:
            parts.append(
                "[Onix IA 16D | %s] Dominio '%s' analisado pelas 512 camadas (dimensao dominante: %s - %s). "
                "Use 'ajuda' para comandos do SO, 'pensar <pergunta>' para raciocinio ou 'memorizar <fato>' para gravar no hipocampo D10."
                % (prop["dominant_id"], dom["label"], prop["dominant_id"], prop["dominant_name"])
            )

        self._record_turn(q, prop["dominant_id"], route_tag)
        header = "[Onix IA 16D | %s:%s | D8=%s | %.2fms]" % (
            prop["dominant_id"], prop["dominant_key"], d8["risk_level"], prop["latency_ms"]
        )
        explanation = None
        if explain:
            top_dims = prop.get("top_dimensions") or [(prop["dominant_id"], prop["dominant_name"], prop["coherence"])]
            conf = round(min(0.99, 0.55 + 0.15 * bool(solved_exact) + 0.1 * bool(kb_hits or wiki_hits) + 0.2 * float(prop["coherence"])), 3)
            explanation = {
                "route": route_tag,
                "confidence": conf,
                "dominant_dimension": "%s (%s)" % (prop["dominant_id"], prop["dominant_name"]),
                "top_dimensions": top_dims[:3],
                "sources": {"kb": len(kb_hits), "wiki": len(wiki_hits), "memory_d10": len(mem_hits)},
                "d8_risk": d8["risk_level"],
                "coherence": prop["coherence"],
            }
            parts.append(
                "[Explicabilidade 16D] rota=%s | confianca=%.2f | coerencia=%.3f | fontes(KB=%d, Wiki=%d, D10=%d)"
                % (route_tag, conf, prop["coherence"], len(kb_hits), len(wiki_hits), len(mem_hits))
            )
        return {
            "reply": header + "\n" + "\n".join(parts),
            "connectome": prop,
            "d8": d8,
            "domain": dom,
            "wiki_hits": len(wiki_hits),
            "kb_hits": len(kb_hits),
            "memory_hits": len(mem_hits),
            "route": route_tag,
            "explanation": explanation,
        }


__all__ = ["OnixBrain", "Connectome16D", "SemanticIntentRouter"]
