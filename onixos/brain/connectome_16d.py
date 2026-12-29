"""Connectoma Neural 16D / 512 Camadas (importado do Onix IA v6.0).

Carrega o estado neural treinado de `onixos/brain/memory/neural_100_state.json`
(512 camadas em geometria Hiper-Tesseracto 4D 4x4x4x8, 16 dimensoes cerebrais
D0..D15, neuromoduladores DA/ACh/NE, vigilancia imunologica D8 e mielinizacao P-FIT).
100% Python stdlib, zero dependencias externas.
"""

import json
import os
import time
import unicodedata

TOTAL_LAYERS = 512
VEC_DIM = 96

BRAIN_MEMORY_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "memory")
DEFAULT_STATE_FILE = os.path.join(BRAIN_MEMORY_DIR, "neural_100_state.json")

FLOW_DIMENSIONS = (
    {"id": "D0", "key": "semantica", "name": "Semantica & Conceitual", "triggers": ("o que e", "significa", "defina", "conceito", "wikipedia", "enciclopedia", "resuma")},
    {"id": "D1", "key": "logica_causal", "name": "Logica & Causal", "triggers": ("logica", "causa", "efeito", "equacao", "calcule", "matematica", "sequencia", "proximo", "algoritmo")},
    {"id": "D2", "key": "temporal_contexto", "name": "Temporal & Contexto", "triggers": ("historia", "temporal", "contexto", "futuro", "passado", "evolucao", "cronologia")},
    {"id": "D3", "key": "executiva_etica", "name": "Executiva & Etica", "triggers": ("etica", "privacidade", "executar", "organizar", "decisao", "plano", "estrategia", "governanca")},
    {"id": "D4", "key": "modelo_mundo", "name": "Modelo de Mundo & Espaco", "triggers": ("fisica", "espaco", "gravidade", "planeta", "energia", "biologia", "sistema operacional", "kernel")},
    {"id": "D5", "key": "metacognitiva", "name": "Metacognicao & Criativa", "triggers": ("crie", "imagine", "analogia", "compare", "hipotese", "metacognicao", "reflexao")},
    {"id": "D6", "key": "emocional_social", "name": "Emocional, Empatia & Social", "triggers": ("sentimento", "emocao", "empatia", "humano", "conversa", "apoio", "ola", "oi")},
    {"id": "D7", "key": "sensorial_vocal", "name": "Sensorial, Voz & Multimodal", "triggers": ("voz", "audio", "som", "visual", "imagem", "multimodal")},
    {"id": "D8", "key": "ciber_imunidade", "name": "Ciber-Imunidade & Zero-Trust", "triggers": ("seguranca", "owasp", "cve", "ataque", "vulnerabilidade", "firewall", "zero-trust", "imunidade", "criptografia", "kali", "pledge", "veriexec")},
    {"id": "D9", "key": "evolucao_quantica", "name": "Evolucao Autonoma & Sintese 16D", "triggers": ("quantica", "16d", "neuroplasticidade", "conectoma", "sinapse", "cerebro", "onix ia")},
    {"id": "D10", "key": "memoria_episodica", "name": "Memoria Episodica (Hipocampo)", "triggers": ("lembre", "lembrar", "memoria", "hipocampo", "recordar", "memorizar", "historico")},
    {"id": "D11", "key": "motora_procedural", "name": "Motora & Acao Procedural (Cerebelo)", "triggers": ("abrir", "listar", "executar", "instalar", "copiar", "mover", "rodar", "ferramenta", "comando")},
    {"id": "D12", "key": "atencao_saliencia", "name": "Atencao & Saliencia (Talamo)", "triggers": ("atencao", "foco", "urgente", "prioridade", "alerta", "monitor", "memoria ram", "disco")},
    {"id": "D13", "key": "motivacao_recompensa", "name": "Motivacao & Curiosidade (Dopamina)", "triggers": ("curiosidade", "aprender", "meta", "objetivo", "melhorar", "aprimorar")},
    {"id": "D14", "key": "interocepcao_homeostase", "name": "Interocepcao & Homeostase (Insula)", "triggers": ("saude", "doctor", "homeostase", "smf", "reincarnator", "status", "temperatura", "energia")},
    {"id": "D15", "key": "imaginacao_dmn", "name": "Imaginacao & DMN (Simulacao)", "triggers": ("simular", "cenario", "sonho", "futuro", "prototipo", "conceito")},
)


def _norm(text: str) -> str:
    nfd = unicodedata.normalize("NFD", str(text or "").lower())
    return "".join(c for c in nfd if unicodedata.category(c) != "Mn")


class Connectome16D:
    """Nucleo neural 16D / 512 camadas alimentado pelo estado real do Onix IA."""

    def __init__(self, state_path: str = ""):
        self.state_path = state_path or DEFAULT_STATE_FILE
        self.state = self._load_state()

    def _load_state(self) -> dict:
        if os.path.isfile(self.state_path):
            try:
                with open(self.state_path, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
                if isinstance(data, dict):
                    return data
            except Exception:
                pass
        return {
            "total_passes": 0,
            "consolidation_cycles": 0,
            "immune_vigilance": 0.85,
            "last_coherence": 0.92,
            "last_pfit_integration": 0.88,
            "neuromodulators": {"dopamine": 0.65, "acetylcholine": 0.72, "norepinephrine": 0.55},
            "last_dimension_energies": {},
        }

    def propagate(self, text: str) -> dict:
        """Executa passagem rapida 16D e identifica dimensoes cerebrais dominantes."""
        t0 = time.perf_counter()
        low = _norm(text)
        base_energies = self.state.get("last_dimension_energies") or {}
        energies = {}
        for dim in FLOW_DIMENSIONS:
            key = dim["key"]
            prior = float(base_energies.get(key, 0.25)) * 0.35
            hits = sum(1 for tr in dim["triggers"] if tr in low)
            score = min(1.0, prior + (hits * 0.32) + (0.08 if low else 0.0))
            energies[key] = round(score, 4)

        ranked = sorted(
            ((dim["id"], dim["key"], dim["name"], energies[dim["key"]]) for dim in FLOW_DIMENSIONS),
            key=lambda x: x[3],
            reverse=True,
        )
        dom = ranked[0] if ranked else ("D0", "semantica", "Semantica", 0.25)
        nm = self.state.get("neuromodulators") or {}
        return {
            "total_layers": TOTAL_LAYERS,
            "vec_dim": VEC_DIM,
            "dimensions_count": len(FLOW_DIMENSIONS),
            "dominant_id": dom[0],
            "dominant_key": dom[1],
            "dominant_name": dom[2],
            "dominant_energy": dom[3],
            "top3": [{"id": r[0], "key": r[1], "name": r[2], "energy": r[3]} for r in ranked[:3]],
            "immune_vigilance": round(float(self.state.get("immune_vigilance", 0.85)), 3),
            "coherence": round(float(self.state.get("last_coherence", 0.90)), 3),
            "pfit_integration": round(float(self.state.get("last_pfit_integration", 0.88)), 3),
            "total_passes": int(self.state.get("total_passes", 0)),
            "consolidation_cycles": int(self.state.get("consolidation_cycles", 0)),
            "neuromodulators": {
                "DA": round(float(nm.get("dopamine", 0.65)), 3),
                "ACh": round(float(nm.get("acetylcholine", 0.72)), 3),
                "NE": round(float(nm.get("norepinephrine", 0.55)), 3),
            },
            "state_loaded": os.path.isfile(self.state_path),
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
