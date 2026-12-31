"""OnixCore - Cerebro Oficial Onix IA v6.0 integrado ao Onix OS (Zero-Trust).

Carregado automaticamente no boot por `onixos/core_loader.py` (`origin = 'onix'`).
Arquitetura:
- Comandos explicitos do Onix OS sao preservados com 100% de fidelidade via StubCore;
- Comandos cerebrais dedicados: `cerebro`, `pensar <q>`, `calcular <expr>`,
  `memorizar <fato>` e `lembrar <consulta>`;
- Linguagem natural livre passa por:
    1. Varredura de Ciber-Imunidade D8 (contencao contra prompt injection/SQLi/XSS/SSRF);
    2. Roteador Semantico Vetorial (IDF-cosseno) -> produz Intent/Action para os 13 agentes;
    3. Cortex Cognitivo Offline 16D (Connectoma 512 camadas, Raciocinio D1, Matematica AST,
       Enciclopedia FTS5 e Memoria Semantica D10 SQLite).

Regra de ouro Zero-Trust:
    O OnixCore apenas DECIDE (produz Intent/Action).
    Quem EXECUTA sao os 13 agentes fechados sob PermissionPolicy, Pledge, s/N e AuditLog.
"""

import os
import shutil
import stat
import tempfile

from onixos.brain import OnixBrain
from onixos.brain.offline_cortex import DEFAULT_SEMANTIC_DB, extract_and_eval_math, safe_eval_math, scan_d8_cyber_immunity
from onixos.core.ai_core import AICore
from onixos.core.intent import Action, Intent
from onixos.core.logging_core import log_recoverable
from onixos.core.stub_core import StubCore


def _ensure_owner_writable(path: str) -> None:
    """Garante permissao de escrita no arquivo destino (evita herdar 0444 de /opt/onixos)."""
    try:
        if os.name == "nt":
            os.chmod(path, stat.S_IREAD | stat.S_IWRITE)
        else:
            os.chmod(path, 0o600)
    except OSError:
        pass


def _resolve_writable_semantic_db(config) -> str:
    """Isola escritas no diretorio de estado/usuario usando semantic_memory.db importado como semente imutavel."""
    audit_path = getattr(config, "audit_log_path", "") if config else ""
    candidates = []
    if audit_path:
        candidates.append(os.path.dirname(os.path.abspath(audit_path)))
    home_dir = os.path.expanduser("~")
    if home_dir:
        candidates.append(home_dir)
    candidates.append(tempfile.gettempdir())

    base_dir = tempfile.gettempdir()
    for cand in candidates:
        if not cand:
            continue
        if not os.path.isdir(cand):
            try:
                os.makedirs(cand, exist_ok=True)
            except OSError:
                continue
        if os.access(cand, os.W_OK):
            base_dir = cand
            break

    target = os.path.join(base_dir, ".onix_semantic_memory.db")
    if not os.path.isfile(target) and os.path.isfile(DEFAULT_SEMANTIC_DB):
        try:
            # copyfile (nao copy2) evita copiar bits 0444 de instalacoes somente-leitura (/opt/onixos)
            shutil.copyfile(DEFAULT_SEMANTIC_DB, target)
            _ensure_owner_writable(target)
        except OSError:
            pass
    elif os.path.isfile(target) and not os.access(target, os.W_OK):
        _ensure_owner_writable(target)
    return target


class OnixCore(AICore):
    name = "onix"

    def __init__(self, config=None):
        self.config = config
        self._stub = StubCore()
        self.brain = None

    def startup(self) -> None:
        sem_db = _resolve_writable_semantic_db(self.config)
        base_dir = os.path.dirname(sem_db)
        plast_path = os.path.join(base_dir, ".onix_brain_plasticity.json")
        ledger_path = os.path.join(base_dir, ".onix_v7_decision_ledger.db")
        self.brain = OnixBrain(semantic_db=sem_db, plasticity_path=plast_path, ledger_db=ledger_path)

    def _ensure_brain(self) -> OnixBrain:
        if self.brain is None:
            self.startup()
        return self.brain

    def interpret(self, user_input: str) -> Intent:
        text = (user_input or "").strip()
        if not text:
            return self._stub.interpret("")

        parts = text.split(None, 1)
        cmd = parts[0].lower()
        rest = parts[1].strip() if len(parts) > 1 else ""
        brain = self._ensure_brain()

        # 1) Comandos cerebrais dedicados do Onix IA
        if cmd in ("cerebro", "brain", "onix-ia", "onixia", "connectoma", "16d"):
            return Intent(
                raw_input=user_input,
                reply="Consultando Onix IA (16D / 512 camadas)...",
                actions=[Action("system", "brain_status", {}, description="status do Onix IA 16D")],
            )
        if cmd in ("pensar", "think", "ia") and rest:
            res = brain.think(rest)
            return Intent(raw_input=user_input, reply=res["reply"], actions=[])
        if cmd in ("pensar-v7", "raciocinio", "v7-think") and rest:
            res7 = brain.think_v7(rest)
            rec = res7.get("proof_receipt") or {}
            footer = "\n[ONIX v7.0 Proof | tier=%s | merkle=%s | receipt=%s | %.1fms]" % (
                rec.get("compute_tier", "?"),
                str(rec.get("merkle_root", ""))[:16],
                str(rec.get("receipt_sha256", ""))[:16],
                float(res7.get("latency_ms", 0.0)),
            )
            return Intent(raw_input=user_input, reply=res7["reply"] + footer, actions=[])
        if cmd in ("tautologia", "sat", "bhaskara") and rest:
            q_full = ("%s %s" % (cmd, rest)).strip()
            res7 = brain.think_v7(q_full)
            return Intent(raw_input=user_input, reply=res7["reply"], actions=[])
        if cmd in ("orcamento", "budget") and rest:
            b = brain.compute_budget(rest)
            rep = (
                "[ONIX v7.0 System 1<->2 Budget] tier=%s | complexity=%.4f | steps=%d | debate=%s | formal_ops=%s"
                % (b["compute_tier"], b["complexity_score"], b["max_reasoning_steps"], b["enable_multi_agent_debate"], b["has_formal_operators"])
            )
            return Intent(raw_input=user_input, reply=rep, actions=[])
        if cmd in ("provas", "ledger"):
            ver = brain.verify_reasoning_ledger()
            rep = (
                "=== ONIX v7.0 Merkle Proof-of-Reasoning Ledger ===\n"
                "  Integridade : %s | recibos=%d | broken_seq=%s\n"
                "  Head SHA256 : %s"
                % ("INTEGRA" if ver["chain_valid"] else "ADULTERADA", ver["receipts_verified"], ver["broken_at_seq"], ver["head_receipt_sha256"][:32])
            )
            return Intent(raw_input=user_input, reply=rep, actions=[])
        if cmd in ("quantico", "su2"):
            q = brain.quantum_16d.entangle([0.75 + 0.01 * (i % 5) for i in range(16)])
            rep = (
                "[ONIX v7.0 Quantico 16D SU(2)] fase=%.4f | entropia=%.4f | Bell=%.4f | ganho=%.4fx | drift=%.2e"
                % (q["phase_coherence"], q["entanglement_entropy"], q["mean_bell_coherence"], q["quantum_reasoning_gain"], q["su2_unitarity_drift_max"])
            )
            return Intent(raw_input=user_input, reply=rep, actions=[])
        if cmd in ("calcular", "math") and rest:
            try:
                val = safe_eval_math(rest)
                fmt = str(int(round(val))) if abs(val - round(val)) < 1e-9 else ("%.4f" % val).rstrip("0").rstrip(".")
                return Intent(raw_input=user_input, reply="[Onix IA - Matematica AST Segura] %s = %s" % (rest, fmt))
            except Exception as exc:
                return Intent(raw_input=user_input, reply="[ERRO] expressao matematica invalida: %s" % exc)
        if cmd in ("memorizar", "remember") and rest:
            return Intent(raw_input=user_input, reply=brain.remember(rest))
        if cmd in ("lembrar", "recall") and rest:
            return Intent(raw_input=user_input, reply=brain.recall(rest))
        if cmd in ("consolidar", "rem"):
            return Intent(raw_input=user_input, reply=brain.consolidate_synapses())
        if cmd in ("contexto", "working-memory"):
            return Intent(raw_input=user_input, reply=brain.format_working_memory())
        if cmd.rstrip(":") in ("resuma", "resumir", "resumo") and rest:
            res = brain.think(text)
            return Intent(raw_input=user_input, reply=res["reply"], actions=[])

        # 1b) Frases naturais com entidades (ex.: 'listar arquivos da pasta docs', 'abra o bloco de notas')
        ner_hit = brain.router.extract_entity_action(text)
        if ner_hit is not None:
            prop = brain.connectome.propagate(text)
            d8 = scan_d8_cyber_immunity(text, immune_vigilance=prop["immune_vigilance"])
            if d8["threats_count"] > 0:
                res = brain.think(text)
                return Intent(raw_input=user_input, reply=res["reply"], actions=[])
            act = ner_hit["action"]
            brain._record_turn(text, prop["dominant_id"], ner_hit["intent_id"])
            return Intent(
                raw_input=user_input,
                reply="[Onix IA 16D | %s | NER=%.2f] Executando %s.%s (%s)..."
                % (prop["dominant_id"], ner_hit["score"], act.agent, act.verb, act.description),
                actions=[act],
            )

        # 2) Comandos deterministicos explicitos do Onix OS (100% compatibilidade)
        stub_intent = self._stub.interpret(text)
        if stub_intent.actions or not stub_intent.reply.startswith("Nao entendi "):
            return stub_intent

        # 3) Linguagem natural livre -> Ciber-Imunidade D8 + Matematica/Sequencia + Roteamento Semantico -> Cortex 16D
        prop = brain.connectome.propagate(text)
        d8 = scan_d8_cyber_immunity(text, immune_vigilance=prop["immune_vigilance"])
        if d8["threats_count"] > 0:
            res = brain.think(text)
            return Intent(raw_input=user_input, reply=res["reply"], actions=[])

        if extract_and_eval_math(text) is not None:
            res = brain.think(text)
            return Intent(raw_input=user_input, reply=res["reply"], actions=[])

        routed = brain.router.route_to_action(text)
        if routed["matched"] and routed["action"] is not None:
            act = routed["action"]
            brain._record_turn(text, prop["dominant_id"], routed["intent_id"])
            return Intent(
                raw_input=user_input,
                reply="[Onix IA 16D | %s | score=%.2f] Executando %s.%s (%s)..."
                % (prop["dominant_id"], routed["score"], act.agent, act.verb, act.description),
                actions=[act],
            )

        res = brain.think(text)
        return Intent(raw_input=user_input, reply=res["reply"], actions=[])

    def shutdown(self) -> None:
        if self.brain is not None and getattr(self.brain.connectome, "session_passes", 0) > 0:
            try:
                self.brain.connectome.consolidate()
            except Exception as exc:
                log_recoverable("onix_core.shutdown", "falha no auto-save REM", exc)
