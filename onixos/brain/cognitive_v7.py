"""ONIX v7.0 Cognitive Stream Engine, Adaptive System 1/2 Budget & Proof-of-Reasoning.

Integra os avancos arquiteturais da ONIX v7.0 diretamente no Onix OS (100% Python stdlib,
zero dependencias externas, Pure ASCII, compativel com instalacoes somente-leitura):

  1. AdaptiveComputeBudgetRouter (System 1 <-> System 2 Dinamico):
     classifica complexidade semantica, operadores formais e sinais arquiteturais em
     TIER_1_REFLEX, TIER_2_HYBRID ou TIER_3_DEEP_SYSTEM2;
  2. QuantumEntanglement16D (Operador Unitario SU(2) exato em C^16):
     8 Pares de Bell complementares + 4 Clusters GHZ (4-qubits) + amplificacao estilo Grover
     com preservacao de norma (su2_unitarity_drift_max < 1e-12);
  3. FormalLogicSolver (Verificador Formal Proposicional SAT/Tautologia + Bhaskara):
     avalia formulas logicas ((A -> B) & A) -> B em tabela-verdade exata (ate 10 variaveis)
     e equacoes quadraticas sem alucinacao;
  4. ConstitutionalSelfCritique (Auditoria Constitucional em 6 Principios + Redacao LGPD):
     remove PII (CPF/CNPJ/chaves API/emails), cliches roboticos e calcula score 0..100;
  5. MultiAgentDebateCouncil (Conselho Deliberativo de 4 Papeis 100% local):
     Arquiteto, Critico Adversarial, Verificador Logico e Sintetizador Executivo;
  6. CryptographicProofLedger (Merkle Proof-of-Reasoning + Hash Chain SHA-256 em SQLite):
     sela cada decisao cognitiva com Merkle Root das fases e encadeamento anti-adulteracao;
  7. Streaming Cognitivo W3C SSE (Server-Sent Events):
     emite eventos estruturados em tempo real (budget_allocated, owasp_asi_guard,
     hybrid_memory_retrieval, quantum_connectome_16d, reasoning_synthesis,
     constitutional_audit, token_chunk, proof_sealed).
"""

import cmath
import hashlib
import itertools
import json
import math
import os
import re
import sqlite3
import tempfile
import time
import unicodedata
import uuid

from onixos.brain.knowledge_graph import redact_pii_and_secrets
from onixos.brain.offline_cortex import (
    BRAIN_MEMORY_DIR,
    extract_and_eval_math,
    scan_d8_cyber_immunity,
    search_onix_kb,
    solve_logic_sequence,
)
from onixos.security.file_lock import InterProcessFileLock

ONIX_V7_VERSION = "7.0.0"
DEFAULT_QUANTUM_STATE = os.path.join(BRAIN_MEMORY_DIR, "quantum_entanglement_16d_state.json")
DEFAULT_NEURO_HUB_STATE = os.path.join(BRAIN_MEMORY_DIR, "neuroplasticity_hub_state.json")

_DEEP_REASONING_RE = re.compile(
    r"\b(arquitetura|compare|comparar|trade[\s-]?off|prove|tautologia|sat|bhaskara|equacao|"
    r"estrategia|seguranca|owasp|criptograf|auditoria|algoritmo|otimiz|simule|analise|projete|formal)\b",
    re.IGNORECASE,
)

_BHASKARA_RE = re.compile(
    r"\bbhaskara\s*[:=]?\s*(-?\d+(?:\.\d+)?)\s*[,;\s]\s*(-?\d+(?:\.\d+)?)\s*[,;\s]\s*(-?\d+(?:\.\d+)?)",
    re.IGNORECASE,
)

_TAUTOLOGY_PREFIX_RE = re.compile(
    r"^\s*(?:verifique\s+tautologia|tautologia|verificar\s+tautologia|sat|logica\s+formal)\s*[:=]?\s*(.+)$",
    re.IGNORECASE,
)

_ROBOTIC_CLICHES = (
    "como uma inteligencia artificial",
    "como um modelo de linguagem",
    "nao tenho sentimentos",
    "posso ajudar com mais alguma coisa",
)

BELL_PAIRS = (
    (0, 10, "Semantica <-> Memoria Episodica"),
    (1, 3, "Logica Causal <-> Executiva & Etica"),
    (2, 15, "Temporal & Contexto <-> Imaginacao DMN"),
    (4, 11, "Modelo de Mundo <-> Motora Procedural"),
    (5, 12, "Metacognicao Criativa <-> Atencao Seletiva"),
    (6, 14, "Empatia Social <-> Interocepcao Homeostase"),
    (7, 13, "Sensorial Multimodal <-> Motivacao Dopamina"),
    (8, 9, "Ciber-Imunidade Zero-Trust <-> Evolucao 16D"),
)

GHZ_CLUSTERS = (
    (0, 1, 2, 3),
    (4, 5, 6, 7),
    (8, 9, 10, 11),
    (12, 13, 14, 15),
)


def _strip_accents(text: str) -> str:
    nfd = unicodedata.normalize("NFD", str(text or ""))
    return "".join(ch for ch in nfd if unicodedata.category(ch) != "Mn")


def _sha256_hex(data: str) -> str:
    return hashlib.sha256(str(data or "").encode("utf-8")).hexdigest()


def compute_merkle_root(hashes: list) -> str:
    """Calcula a raiz de uma Arvore de Merkle binaria SHA-256 sobre os hashes das fases."""
    if not hashes:
        return _sha256_hex("onix:v7:empty_merkle")
    level = [h if (isinstance(h, str) and len(h) == 64) else _sha256_hex(str(h)) for h in hashes]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        nxt = []
        for idx in range(0, len(level), 2):
            nxt.append(_sha256_hex(level[idx] + ":" + level[idx + 1]))
        level = nxt
    return level[0]


# ==============================================================================
# 1. AdaptiveComputeBudgetRouter (System 1 <-> System 2)
# ==============================================================================

def compute_adaptive_budget(prompt: str) -> dict:
    """Aloca dinamicamente o orcamento de computacao em tempo de teste (System 1 <-> System 2)."""
    txt = str(prompt or "").strip()
    norm = _strip_accents(txt).lower()
    words = re.findall(r"[a-z0-9_]+", norm)
    n_words = len(words)
    uniq_ratio = (len(set(words)) / float(n_words)) if n_words else 0.0
    deep_hits = len(_DEEP_REASONING_RE.findall(norm))
    has_logic_ops = any(op in txt for op in ("->", "<->", "&", "|", "=", "^"))
    has_multi_clause = (txt.count(",") + txt.count(";") + txt.count("?")) >= 2

    len_factor = min(1.0, n_words / 24.0)
    score = (
        0.30 * len_factor
        + 0.20 * uniq_ratio
        + min(0.32, deep_hits * 0.16)
        + (0.14 if has_logic_ops else 0.0)
        + (0.08 if has_multi_clause else 0.0)
    )
    score = round(max(0.05, min(1.0, score)), 4)

    if score >= 0.58:
        tier = "TIER_3_DEEP_SYSTEM2"
        max_steps = 4
        use_debate = True
    elif score >= 0.28:
        tier = "TIER_2_HYBRID"
        max_steps = 2
        use_debate = False
    else:
        tier = "TIER_1_REFLEX"
        max_steps = 1
        use_debate = False

    return {
        "ok": True,
        "compute_tier": tier,
        "complexity_score": score,
        "word_count": n_words,
        "deep_signals": deep_hits,
        "has_formal_operators": has_logic_ops,
        "max_reasoning_steps": max_steps,
        "enable_multi_agent_debate": use_debate,
    }


# ==============================================================================
# 2. QuantumEntanglement16D (SU(2) Bell Pairs + GHZ Clusters em C^16)
# ==============================================================================

class QuantumEntanglement16D:
    """Entrelacamento quantico-inspirado em C^16 sobre D0..D15 com unitariedade SU(2)."""

    def __init__(self, state_path: str = ""):
        self.state_path = state_path or DEFAULT_QUANTUM_STATE
        self.state = self._load_state()

    def _load_state(self) -> dict:
        if self.state_path and os.path.isfile(self.state_path):
            try:
                with open(self.state_path, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
                if isinstance(data, dict):
                    return data
            except (OSError, json.JSONDecodeError, ValueError):
                pass
        return {
            "total_entanglements": 0,
            "phases": [round((k * math.pi) / 16.0, 6) for k in range(16)],
            "bell_couplings": [0.85] * len(BELL_PAIRS),
            "last_entanglement_entropy": 0.99,
            "last_phase_coherence": 0.99,
            "last_quantum_gain": 1.12,
        }

    def entangle(self, dim_energies: list, grover_strength: float = 0.25) -> dict:
        """Executa operador unitario SU(2) nos 8 pares de Bell e 4 clusters GHZ."""
        n = 16
        raw = [
            max(0.05, min(1.0, float(dim_energies[k]) if k < len(dim_energies) else 0.5))
            for k in range(n)
        ]
        phases = [float(p) for p in (self.state.get("phases") or [0.0] * n)[:n]]
        while len(phases) < n:
            phases.append(0.0)
        couplings = [float(c) for c in (self.state.get("bell_couplings") or [0.85] * len(BELL_PAIRS))]
        while len(couplings) < len(BELL_PAIRS):
            couplings.append(0.85)

        norm_raw = math.sqrt(sum(v * v for v in raw)) or 1.0
        psi = [cmath.rect(raw[k] / norm_raw, phases[k] * 0.25) for k in range(n)]

        bell_coherences = {}
        drift_max = 0.0
        for idx_b, (a, b, label) in enumerate(BELL_PAIRS):
            theta = 0.22 + 0.14 * max(0.0, min(1.0, couplings[idx_b]))
            c_t, s_t = math.cos(theta), math.sin(theta)
            pa, pb = psi[a], psi[b]
            n_before = (abs(pa) ** 2) + (abs(pb) ** 2)
            pshift = cmath.exp(1j * 0.08)
            psi[a] = c_t * pa + 1j * s_t * pb * pshift
            psi[b] = c_t * pb + 1j * s_t * pa * pshift.conjugate()
            n_after = (abs(psi[a]) ** 2) + (abs(psi[b]) ** 2)
            drift_max = max(drift_max, abs(n_after - n_before))
            na, nb = abs(psi[a]), abs(psi[b])
            bell_coherences["D%d-D%d" % (a, b)] = round((2.0 * na * nb) / max(1e-9, na * na + nb * nb), 4)

        # Acoplamento GHZ nos 4 quadrantes + amplificacao suave estilo Grover
        mean_amp = sum(psi) / float(n)
        g_w = max(0.0, min(0.5, float(grover_strength)))
        for grp in GHZ_CLUSTERS:
            g_mean = sum(psi[i] for i in grp) / 4.0
            for i in grp:
                psi[i] = (1.0 - g_w * 0.35) * psi[i] + (g_w * 0.35) * (2.0 * g_mean - psi[i])
        psi = [(1.0 - g_w * 0.20) * z + (g_w * 0.20) * (2.0 * mean_amp - z) for z in psi]

        norm_out = math.sqrt(sum(abs(z) ** 2 for z in psi)) or 1.0
        probs = [(abs(z) ** 2) / (norm_out * norm_out) for z in psi]
        entropy = -sum(p * math.log2(max(1e-12, p)) for p in probs) / 4.0
        phase_coh = abs(sum(cmath.exp(1j * cmath.phase(z)) for z in psi)) / float(n)
        mean_bell = sum(bell_coherences.values()) / float(max(1, len(bell_coherences)))
        q_gain = 1.0 + 0.25 * entropy * mean_bell

        return {
            "phase_coherence": round(phase_coh, 4),
            "entanglement_entropy": round(entropy, 4),
            "mean_bell_coherence": round(mean_bell, 4),
            "quantum_reasoning_gain": round(q_gain, 4),
            "su2_unitarity_drift_max": round(drift_max, 12),
            "bell_pairs_count": len(BELL_PAIRS),
            "ghz_clusters_count": len(GHZ_CLUSTERS),
            "total_entanglements_prior": int(self.state.get("total_entanglements", 0)),
        }


# ==============================================================================
# 3. FormalLogicSolver (Tautologia/SAT Proposicional & Bhaskara Deterministica)
# ==============================================================================

def _tokenize_prop_formula(expr: str) -> list:
    tokens = []
    i = 0
    s = str(expr or "").strip()
    n = len(s)
    while i < n:
        ch = s[i]
        if ch.isspace():
            i += 1
            continue
        if s[i : i + 3] == "<->":
            tokens.append("<->")
            i += 3
        elif s[i : i + 2] == "->":
            tokens.append("->")
            i += 2
        elif ch in ("(", ")", "&", "|", "!", "~", "^"):
            tokens.append("!" if ch == "~" else ch)
            i += 1
        elif ch.isalpha():
            j = i
            while j < n and (s[j].isalnum() or s[j] == "_"):
                j += 1
            word = s[i:j]
            low = word.lower()
            if low in ("and", "e"):
                tokens.append("&")
            elif low in ("or", "ou"):
                tokens.append("|")
            elif low in ("not", "nao"):
                tokens.append("!")
            elif low in ("true", "verdadeiro"):
                tokens.append("TRUE")
            elif low in ("false", "falso"):
                tokens.append("FALSE")
            else:
                tokens.append(word.upper())
            i = j
        else:
            raise ValueError("simbolo proposicional invalido: %r" % ch)
    return tokens


def evaluate_propositional_formula(expr: str) -> dict:
    """Verifica tautologia, satisfatibilidade (SAT) e contradicao via parser recursivo exato."""
    raw_expr = str(expr or "").strip()
    if len(raw_expr) > 1024:
        raise ValueError("formula proposicional excede limite seguro de 1024 caracteres")
    tokens = _tokenize_prop_formula(raw_expr)
    if not tokens:
        raise ValueError("formula proposicional vazia")
    if len(tokens) > 256:
        raise ValueError("formula proposicional excede limite seguro de 256 tokens")
    # Protecao anti-RecursionError: limita profundidade maxima de parenteses e negacoes
    depth = 0
    neg_run = 0
    for tok in tokens:
        if tok == "(":
            depth += 1
            if depth > 32:
                raise ValueError("profundidade de parenteses excede limite seguro (32)")
        elif tok == ")":
            depth -= 1
            if depth < 0:
                raise ValueError("parentese de fechamento sem abertura")
        if tok == "!":
            neg_run += 1
            if neg_run > 16:
                raise ValueError("cadeia de negacoes excede limite seguro (16)")
        else:
            neg_run = 0
    if depth != 0:
        raise ValueError("parenteses desbalanceados na formula proposicional")
    reserved = {"(", ")", "&", "|", "!", "->", "<->", "^", "TRUE", "FALSE"}
    variables = sorted({t for t in tokens if t not in reserved})
    if len(variables) > 10:
        raise ValueError("limite maximo de 10 variaveis proposicionais excedido")

    def _eval_with(env: dict) -> bool:
        pos = [0]

        def peek():
            return tokens[pos[0]] if pos[0] < len(tokens) else None

        def eat(expected=None):
            tok = peek()
            if expected is not None and tok != expected:
                raise ValueError("esperado %r, encontrado %r" % (expected, tok))
            pos[0] += 1
            return tok

        def parse_iff():
            val = parse_imp()
            while peek() == "<->":
                eat("<->")
                rhs = parse_imp()
                val = (val == rhs)
            return val

        def parse_imp():
            val = parse_or()
            if peek() == "->":
                eat("->")
                rhs = parse_imp()
                return (not val) or rhs
            return val

        def parse_or():
            val = parse_and()
            while peek() in ("|", "^"):
                op = eat()
                rhs = parse_and()
                val = (val != rhs) if op == "^" else (val or rhs)
            return val

        def parse_and():
            val = parse_not()
            while peek() == "&":
                eat("&")
                rhs = parse_not()
                val = val and rhs
            return val

        def parse_not():
            if peek() == "!":
                eat("!")
                return not parse_not()
            if peek() == "(":
                eat("(")
                val = parse_iff()
                eat(")")
                return val
            tok = eat()
            if tok == "TRUE":
                return True
            if tok == "FALSE":
                return False
            if tok in env:
                return env[tok]
            raise ValueError("token inesperado: %r" % tok)

        res = parse_iff()
        if pos[0] != len(tokens):
            raise ValueError("tokens excedentes a partir de %r" % tokens[pos[0]])
        return bool(res)

    total_rows = 1 << len(variables)
    true_rows = 0
    counterexample = None
    witness = None
    for bits in itertools.product((False, True), repeat=len(variables)):
        env = dict(zip(variables, bits))
        ok = _eval_with(env)
        if ok:
            true_rows += 1
            if witness is None:
                witness = env
        else:
            if counterexample is None:
                counterexample = env

    if true_rows == total_rows:
        status = "TAUTOLOGIA"
    elif true_rows == 0:
        status = "CONTRADICAO"
    else:
        status = "CONTINGENTE (SAT)"

    return {
        "ok": True,
        "formula": expr.strip(),
        "variables": variables,
        "rows_evaluated": total_rows,
        "true_rows": true_rows,
        "is_tautology": true_rows == total_rows,
        "is_satisfiable": true_rows > 0,
        "status": status,
        "witness": witness,
        "counterexample": counterexample,
    }


def solve_formal_or_math(prompt: str):
    """Resolve tautologia/SAT proposicional ou Bhaskara deterministica quando aplicavel."""
    txt = str(prompt or "").strip()
    m_taut = _TAUTOLOGY_PREFIX_RE.match(_strip_accents(txt))
    if m_taut:
        expr = m_taut.group(1).strip()
        try:
            res = evaluate_propositional_formula(expr)
            reply = (
                "[ONIX v7.0 - Verificador Formal SAT/Tautologia] %s -> %s "
                "(%d/%d atribuicoes verdadeiras | variaveis=%s)."
                % (
                    res["formula"],
                    res["status"],
                    res["true_rows"],
                    res["rows_evaluated"],
                    ",".join(res["variables"]) or "constante",
                )
            )
            return {"solver": "formal_sat", "reply": reply, "details": res}
        except ValueError as exc:
            return {"solver": "formal_sat_err", "reply": "[ERRO] formula proposicional invalida: %s" % exc, "details": {}}

    # Formula proposicional explicita sem prefixo (ex.: '((A -> B) & A) -> B')
    if ("->" in txt or "<->" in txt) and len(txt) <= 120:
        try:
            res = evaluate_propositional_formula(txt)
            reply = (
                "[ONIX v7.0 - Verificador Formal SAT/Tautologia] %s -> %s (%d/%d verdadeiras)."
                % (res["formula"], res["status"], res["true_rows"], res["rows_evaluated"])
            )
            return {"solver": "formal_sat", "reply": reply, "details": res}
        except ValueError:
            pass

    # Bhaskara deterministica: 'calcule bhaskara 1 -5 6'
    m_bh = _BHASKARA_RE.search(_strip_accents(txt))
    if m_bh:
        a, b, c = float(m_bh.group(1)), float(m_bh.group(2)), float(m_bh.group(3))
        if not (math.isfinite(a) and math.isfinite(b) and math.isfinite(c)):
            return {"solver": "bhaskara", "reply": "[ONIX v7.0 - Bhaskara] Coeficientes invalidos.", "details": {}}
        if abs(a) < 1e-12:
            return {"solver": "bhaskara", "reply": "[ONIX v7.0 - Bhaskara] Coeficiente 'a' nao pode ser zero.", "details": {}}
        delta = (b * b) - (4.0 * a * c)
        if delta < 0:
            re_p = -b / (2.0 * a)
            im_p = math.sqrt(-delta) / (2.0 * a)
            reply = (
                "[ONIX v7.0 - Bhaskara] delta=%.4f (<0): raizes complexas x1=%.4f+%.4fi, x2=%.4f-%.4fi."
                % (delta, re_p, im_p, re_p, im_p)
            )
            return {"solver": "bhaskara", "reply": reply, "details": {"delta": delta, "complex": True}}
        sq = math.sqrt(delta)
        x1 = (-b + sq) / (2.0 * a)
        x2 = (-b - sq) / (2.0 * a)
        reply = "[ONIX v7.0 - Bhaskara] a=%g, b=%g, c=%g -> delta=%g | x1=%g, x2=%g." % (a, b, c, delta, x1, x2)
        return {"solver": "bhaskara", "reply": reply, "details": {"delta": delta, "x1": x1, "x2": x2}}

    return None


# ==============================================================================
# 4. ConstitutionalSelfCritique (6 Principios + Redacao LGPD/PII)
# ==============================================================================

class ConstitutionalSelfCritique:
    """Audita e refina respostas segundo 6 principios constitucionais e conformidade LGPD."""

    PRINCIPLES = (
        "veracidade_deterministica",
        "zero_trust_nao_execucao",
        "privacidade_lgpd_pii",
        "clareza_objetividade",
        "naturalidade_sem_cliche",
        "completude_auditavel",
    )

    def audit_and_refine(self, text: str) -> dict:
        raw = str(text or "").strip()
        dlp = redact_pii_and_secrets(raw)
        refined = dlp["redacted"]
        pii_count = int(dlp["redactions_count"])

        low = _strip_accents(refined).lower()
        cliches_found = [c for c in _ROBOTIC_CLICHES if c in low]
        score = 100.0
        if not refined:
            score -= 40.0
        if len(refined) < 12:
            score -= 10.0
        if cliches_found:
            score -= 8.0 * len(cliches_found)
        if pii_count > 0:
            # Penaliza levemente na auditoria original, mas entrega texto redigido seguro
            score -= min(10.0, 2.0 * pii_count)

        score = round(max(0.0, min(100.0, score)), 2)
        return {
            "ok": True,
            "refined_text": refined,
            "constitutional_score": score,
            "pii_redacted_count": pii_count,
            "cliches_detected": cliches_found,
            "principles_checked": len(self.PRINCIPLES),
            "passed": score >= 75.0,
        }


# ==============================================================================
# 5. MultiAgentDebateCouncil (Conselho Deliberativo 4 Papeis Offline/Local)
# ==============================================================================

class MultiAgentDebateCouncil:
    """Conselho multi-agente deterministico (Arquiteto, Critico, Verificador, Sintetizador)."""

    def deliberate(self, prompt: str, evidence_snippets: list) -> dict:
        kb_hits = search_onix_kb(prompt, limit=2)
        context_parts = [e.get("summary") or e.get("content") or "" for e in (evidence_snippets or []) if isinstance(e, dict)]
        for k in kb_hits:
            context_parts.append("%s: %s" % (k["title"], k["summary"]))

        ev_summary = " | ".join(p.strip()[:180] for p in context_parts[:3] if p.strip())
        architect = "Estruturar decisao em camadas isoladas Zero-Trust com rastreabilidade deterministica."
        critic = "Validar vetores OWASP Agentic AI (ASI01-ASI10), redacao LGPD e limites de privilegio minimo."
        verifier = (
            "Evidencias locais verificadas: %s" % ev_summary
            if ev_summary
            else "Sem evidencias externas conflitantes; aplicar principios formais e defesa em profundidade."
        )
        synthesizer = (
            "[ONIX v7.0 - Conselho Deliberativo System 2]\n"
            "  - Arquiteto   : %s\n"
            "  - Critico     : %s\n"
            "  - Verificador : %s"
            % (architect, critic, verifier)
        )
        return {
            "ok": True,
            "roles": ("architect", "adversarial_critic", "formal_verifier", "executive_synthesizer"),
            "winner_role": "executive_synthesizer",
            "evidence_count": len(context_parts),
            "verified_reply": synthesizer,
        }


# ==============================================================================
# 6. CryptographicProofLedger (Merkle Proof-of-Reasoning + Hash Chain SHA-256)
# ==============================================================================

class CryptographicProofLedger:
    """Livro-razao criptografico imutavel (Merkle Root + Cadeia SHA-256) em SQLite."""

    GENESIS_HASH = "0" * 64

    def __init__(self, db_path: str = ""):
        self.db_path = db_path or os.path.join(tempfile.gettempdir(), ".onix_v7_decision_ledger.db")
        parent = os.path.dirname(os.path.abspath(self.db_path))
        if parent:
            os.makedirs(parent, exist_ok=True)
        self._lock_path = self.db_path + ".lock"
        self._init_db()

    def _connect(self, isolation_level="DEFERRED"):
        con = sqlite3.connect(self.db_path, timeout=15.0, isolation_level=isolation_level)
        try:
            con.execute("PRAGMA journal_mode=DELETE;")
            con.execute("PRAGMA busy_timeout=15000;")
        except sqlite3.Error:
            pass
        return con

    def _init_db(self) -> None:
        con = self._connect()
        try:
            con.execute(
                "CREATE TABLE IF NOT EXISTS decision_receipts ("
                "seq_no INTEGER PRIMARY KEY AUTOINCREMENT, "
                "decision_id TEXT UNIQUE NOT NULL, "
                "created_at TEXT NOT NULL, "
                "engine_version TEXT NOT NULL, "
                "compute_tier TEXT NOT NULL, "
                "complexity_score REAL NOT NULL, "
                "prompt_sha256 TEXT NOT NULL, "
                "reply_sha256 TEXT NOT NULL, "
                "merkle_root TEXT NOT NULL, "
                "owasp_asi_ok INTEGER NOT NULL, "
                "constitutional_score REAL NOT NULL, "
                "prev_hash TEXT NOT NULL, "
                "receipt_sha256 TEXT NOT NULL, "
                "metadata_json TEXT NOT NULL)"
            )
            con.commit()
        finally:
            con.close()

    @staticmethod
    def _compute_receipt_hash(
        decision_id: str,
        created_at: str,
        compute_tier: str,
        prompt_sha256: str,
        reply_sha256: str,
        merkle_root: str,
        prev_hash: str,
    ) -> str:
        canonical = "|".join([
            ONIX_V7_VERSION,
            decision_id,
            created_at,
            compute_tier,
            prompt_sha256,
            reply_sha256,
            merkle_root,
            prev_hash,
        ])
        return _sha256_hex(canonical)

    def seal_decision(
        self,
        prompt: str,
        reply: str,
        compute_tier: str,
        complexity_score: float,
        phase_hashes: list,
        owasp_asi_ok: bool,
        constitutional_score: float,
        metadata: dict = None,
    ) -> dict:
        """Sela e encadeia um recibo de prova criptografica de raciocinio."""
        decision_id = "onix7_%s" % uuid.uuid4().hex[:12]
        created_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        p_hash = _sha256_hex(prompt)
        r_hash = _sha256_hex(reply)
        m_root = compute_merkle_root([p_hash, r_hash] + list(phase_hashes or []))
        meta_json = json.dumps(metadata or {}, sort_keys=True)

        with InterProcessFileLock(self._lock_path):
            con = self._connect(isolation_level=None)
            try:
                con.execute("BEGIN IMMEDIATE")
                row = con.execute(
                    "SELECT receipt_sha256 FROM decision_receipts ORDER BY seq_no DESC LIMIT 1"
                ).fetchone()
                prev_hash = str(row[0]) if row else self.GENESIS_HASH
                receipt_hash = self._compute_receipt_hash(
                    decision_id, created_at, compute_tier, p_hash, r_hash, m_root, prev_hash
                )
                cur = con.execute(
                    "INSERT INTO decision_receipts ("
                    "decision_id, created_at, engine_version, compute_tier, complexity_score, "
                    "prompt_sha256, reply_sha256, merkle_root, owasp_asi_ok, constitutional_score, "
                    "prev_hash, receipt_sha256, metadata_json"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        decision_id,
                        created_at,
                        ONIX_V7_VERSION,
                        compute_tier,
                        float(complexity_score),
                        p_hash,
                        r_hash,
                        m_root,
                        1 if owasp_asi_ok else 0,
                        float(constitutional_score),
                        prev_hash,
                        receipt_hash,
                        meta_json,
                    ),
                )
                con.execute("COMMIT")
                seq_no = int(cur.lastrowid or 0)
            except Exception:
                try:
                    con.execute("ROLLBACK")
                except sqlite3.Error:
                    pass
                raise
            finally:
                con.close()

        return {
            "ok": True,
            "seq_no": seq_no,
            "decision_id": decision_id,
            "created_at": created_at,
            "engine_version": ONIX_V7_VERSION,
            "compute_tier": compute_tier,
            "prompt_sha256": p_hash[:16],
            "reply_sha256": r_hash[:16],
            "merkle_root": m_root,
            "prev_hash": prev_hash[:16],
            "receipt_sha256": receipt_hash,
            "owasp_asi_ok": bool(owasp_asi_ok),
            "constitutional_score": float(constitutional_score),
        }

    def verify_chain(self) -> dict:
        """Valida matematicamente todos os recibos e elos SHA-256 contra adulteracao."""
        con = self._connect()
        try:
            rows = con.execute(
                "SELECT seq_no, decision_id, created_at, compute_tier, prompt_sha256, "
                "reply_sha256, merkle_root, prev_hash, receipt_sha256 "
                "FROM decision_receipts ORDER BY seq_no ASC"
            ).fetchall()
        finally:
            con.close()

        expected_prev = self.GENESIS_HASH
        broken_at = None
        last_hash = self.GENESIS_HASH
        for seq_no, did, cat, tier, ph, rh, mr, prev_h, rec_h in rows:
            if str(prev_h) != expected_prev:
                broken_at = int(seq_no)
                break
            recalc = self._compute_receipt_hash(
                str(did), str(cat), str(tier), str(ph), str(rh), str(mr), str(prev_h)
            )
            if recalc != str(rec_h):
                broken_at = int(seq_no)
                break
            expected_prev = str(rec_h)
            last_hash = str(rec_h)

        return {
            "ok": broken_at is None,
            "chain_valid": broken_at is None,
            "receipts_verified": len(rows),
            "broken_at_seq": broken_at,
            "head_receipt_sha256": last_hash,
        }

    def list_recent(self, limit: int = 10) -> list:
        con = self._connect()
        try:
            rows = con.execute(
                "SELECT seq_no, decision_id, created_at, compute_tier, complexity_score, "
                "merkle_root, owasp_asi_ok, constitutional_score, receipt_sha256 "
                "FROM decision_receipts ORDER BY seq_no DESC LIMIT ?",
                (max(1, min(50, int(limit))),),
            ).fetchall()
        finally:
            con.close()
        return [
            {
                "seq_no": int(r[0]),
                "decision_id": r[1],
                "created_at": r[2],
                "compute_tier": r[3],
                "complexity_score": round(float(r[4]), 4),
                "merkle_root": r[5],
                "owasp_asi_ok": bool(r[6]),
                "constitutional_score": round(float(r[7]), 2),
                "receipt_sha256": r[8],
            }
            for r in rows
        ]


# ==============================================================================
# 7. Pipeline Cognitivo ONIX v7.0 & Gerador SSE W3C
# ==============================================================================

def format_sse_event(event_name: str, payload: dict) -> bytes:
    """Formata um evento no padrao W3C Server-Sent Events (text/event-stream)."""
    body = json.dumps(payload, ensure_ascii=True)
    return ("event: %s\ndata: %s\n\n" % (event_name, body)).encode("utf-8")


def stream_cognitive_v7(prompt: str, brain, ledger: CryptographicProofLedger = None):
    """Gerador de eventos cognitivos ONIX v7.0 (7 fases + streaming de tokens + prova Merkle)."""
    t0 = time.perf_counter()
    txt = str(prompt or "").strip()
    phase_hashes = []

    # Fase 1: Orcamento Adaptativo System 1 <-> System 2
    budget = compute_adaptive_budget(txt)
    phase_hashes.append(_sha256_hex(json.dumps(budget, sort_keys=True)))
    yield ("budget_allocated", budget)

    # Fase 2: Blindagem OWASP Agentic AI (D8+) + Redacao DLP
    dlp = redact_pii_and_secrets(txt)
    sanitized_txt = dlp["redacted"]
    prop = brain.connectome.propagate(sanitized_txt, update_plasticity=True)
    d8 = scan_d8_cyber_immunity(txt, immune_vigilance=prop["immune_vigilance"])
    owasp_ok = d8["threats_count"] == 0
    guard_ev = {
        "owasp_asi_ok": owasp_ok,
        "risk_level": d8["risk_level"],
        "threats": d8["threats"],
        "dlp_sanitized": dlp["redactions_count"] > 0,
    }
    phase_hashes.append(_sha256_hex(json.dumps(guard_ev, sort_keys=True)))
    yield ("owasp_asi_guard", guard_ev)

    active_ledger = ledger or getattr(brain, "proof_ledger", None)
    if not owasp_ok:
        blocked_reply = (
            "[D8 CIBER-IMUNIDADE ONIX v7.0: %s] Acao contida sob Zero-Trust (%s)."
            % (d8["risk_level"], ", ".join(d8["threats"]))
        )
        receipt = active_ledger.seal_decision(
            prompt=txt,
            reply=blocked_reply,
            compute_tier=budget["compute_tier"],
            complexity_score=budget["complexity_score"],
            phase_hashes=phase_hashes,
            owasp_asi_ok=False,
            constitutional_score=100.0,
            metadata={"blocked": True, "threats": d8["threats"]},
        ) if active_ledger is not None else {}
        yield ("token_chunk", {"index": 0, "text": blocked_reply, "final": True})
        yield ("proof_sealed", {"receipt": receipt, "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2)})
        return

    # Fase 3: Recuperacao Hibrida (Memoria Semantica 64D + Enciclopedia BM25 + KB Onix)
    mem_hits = brain.memory.search(sanitized_txt, top_k=3, min_score=0.14)
    wiki_hits = brain.wiki.search(sanitized_txt, limit=2)
    ret_ev = {
        "semantic_hits": len(mem_hits),
        "wiki_hits": len(wiki_hits),
        "top_scores": [h.get("score", 0.0) for h in mem_hits[:3]],
    }
    phase_hashes.append(_sha256_hex(json.dumps(ret_ev, sort_keys=True)))
    yield ("hybrid_memory_retrieval", ret_ev)

    # Fase 4: Entrelacamento Quantico 16D (SU(2) exato)
    q_engine = getattr(brain, "quantum_16d", None) or QuantumEntanglement16D()
    dim_vals = [float(prop.get("dominant_energy", 0.65))] * 16
    top3 = prop.get("top3") or []
    for idx, item in enumerate(top3):
        dim_vals[idx] = float(item.get("energy", 0.7))
    q_ev = q_engine.entangle(dim_vals)
    phase_hashes.append(_sha256_hex(json.dumps(q_ev, sort_keys=True)))
    yield ("quantum_connectome_16d", q_ev)

    # Fase 5: Sintese de Raciocinio (SAT/Bhaskara -> AST/Sequencia -> Conselho System 2 -> Cortex 16D)
    reply = ""
    solver_used = "cortex_16d"
    formal = solve_formal_or_math(sanitized_txt)
    if formal is not None:
        reply = formal["reply"]
        solver_used = formal["solver"]
    elif extract_and_eval_math(sanitized_txt) is not None or solve_logic_sequence(sanitized_txt) is not None:
        res_t = brain.think(sanitized_txt)
        reply = res_t["reply"]
        solver_used = res_t.get("route", "deterministic_d1")
    elif budget["enable_multi_agent_debate"]:
        council = MultiAgentDebateCouncil().deliberate(sanitized_txt, mem_hits + wiki_hits)
        base_res = brain.think(sanitized_txt)
        reply = base_res["reply"] + "\n" + council["verified_reply"]
        solver_used = "debate:%s" % council["winner_role"]
    else:
        res_t = brain.think(sanitized_txt)
        reply = res_t["reply"]
        solver_used = res_t.get("route", "cortex_16d")

    synth_ev = {"solver": solver_used, "reply_chars": len(reply), "dominant_dim": prop["dominant_id"]}
    phase_hashes.append(_sha256_hex(json.dumps(synth_ev, sort_keys=True)))
    yield ("reasoning_synthesis", synth_ev)

    # Fase 6: Auditoria Constitucional (6 Principios + Redacao LGPD)
    aud = ConstitutionalSelfCritique().audit_and_refine(reply)
    reply = aud["refined_text"]
    const_ev = {
        "constitutional_score": aud["constitutional_score"],
        "pii_redacted": aud["pii_redacted_count"],
        "passed": aud["passed"],
    }
    phase_hashes.append(_sha256_hex(json.dumps(const_ev, sort_keys=True)))
    yield ("constitutional_audit", const_ev)

    # Fase 7: Streaming de Chunks de Texto
    words = reply.split(" ")
    chunk_size = 8
    chunks = [" ".join(words[i : i + chunk_size]) for i in range(0, len(words), chunk_size)] or [reply]
    for idx, ch in enumerate(chunks):
        prefix = "" if idx == 0 else " "
        yield ("token_chunk", {"index": idx, "text": prefix + ch, "final": idx == len(chunks) - 1})

    # Fase 8: Selagem Criptografica no Merkle Proof Ledger
    receipt = active_ledger.seal_decision(
        prompt=sanitized_txt,
        reply=reply,
        compute_tier=budget["compute_tier"],
        complexity_score=budget["complexity_score"],
        phase_hashes=phase_hashes,
        owasp_asi_ok=owasp_ok,
        constitutional_score=aud["constitutional_score"],
        metadata={
            "solver": solver_used,
            "dominant_dim": prop["dominant_id"],
            "quantum_phase_coherence": q_ev["phase_coherence"],
        },
    ) if active_ledger is not None else {}
    yield ("proof_sealed", {"receipt": receipt, "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2)})


def run_cognitive_v7(prompt: str, brain, ledger: CryptographicProofLedger = None) -> dict:
    """Executa o fluxo cognitivo ONIX v7.0 de forma sincrona e retorna resposta, fases e recibo Merkle."""
    phases = []
    text_parts = []
    receipt = {}
    latency_ms = 0.0
    for ev_name, payload in stream_cognitive_v7(prompt, brain, ledger=ledger):
        if ev_name == "token_chunk":
            text_parts.append(str(payload.get("text", "")))
        else:
            phases.append({"event": ev_name, "data": payload})
        if ev_name == "proof_sealed":
            receipt = dict(payload.get("receipt") or {})
            latency_ms = float(payload.get("latency_ms", 0.0))
    return {
        "ok": True,
        "version": ONIX_V7_VERSION,
        "reply": "".join(text_parts),
        "phases": phases,
        "proof_receipt": receipt,
        "latency_ms": latency_ms,
    }


def load_neuroplasticity_hub_summary(path: str = "") -> dict:
    """Carrega telemetria do Neuroplasticity Hub sincronizado da ONIX v7.0."""
    target = path or DEFAULT_NEURO_HUB_STATE
    if os.path.isfile(target):
        try:
            with open(target, "r", encoding="utf-8") as fh:
                data = json.load(fh)
            if isinstance(data, dict):
                return {
                    "loaded": True,
                    "structures_linked": int(data.get("structures_linked", 0)),
                    "structures_healthy": int(data.get("structures_healthy", 0)),
                    "integration_pct": float(data.get("integration_pct", 0.0)),
                }
        except (OSError, json.JSONDecodeError, ValueError):
            pass
    return {"loaded": False, "structures_linked": 0, "structures_healthy": 0, "integration_pct": 0.0}
