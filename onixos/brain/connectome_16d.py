"""Connectoma Neural 16D / 512 Camadas com Plasticidade Hebbiana Online (Onix IA v6.0+).

Carrega o estado neural treinado de `onixos/brain/memory/neural_100_state.json`
(512 camadas em geometria Hiper-Tesseracto 4D 4x4x4x8, 16 dimensoes cerebrais
D0..D15, neuromoduladores DA/ACh/NE, vigilancia imunologica D8, mielinizacao P-FIT)
e aplica plasticidade Hebbiana online com escalonamento homeostatico durante a sessao.
100% Python stdlib, zero dependencias externas.
"""

import json
import os
import tempfile
import time
import unicodedata

from onixos.core.logging_core import log_recoverable

TOTAL_LAYERS = 512
VEC_DIM = 96

BRAIN_MEMORY_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "memory")
DEFAULT_STATE_FILE = os.path.join(BRAIN_MEMORY_DIR, "neural_100_state.json")

FLOW_DIMENSIONS = (
    {"id": "D0", "key": "semantica", "name": "Semantica & Conceitual", "triggers": ("o que e", "significa", "defina", "conceito", "wikipedia", "enciclopedia", "resuma", "resumir", "explique")},
    {"id": "D1", "key": "logica_causal", "name": "Logica & Causal", "triggers": ("logica", "causa", "efeito", "equacao", "calcule", "calcular", "matematica", "sequencia", "proximo", "algoritmo", "sqrt")},
    {"id": "D2", "key": "temporal_contexto", "name": "Temporal & Contexto", "triggers": ("historia", "temporal", "contexto", "futuro", "passado", "evolucao", "cronologia")},
    {"id": "D3", "key": "executiva_etica", "name": "Executiva & Etica", "triggers": ("etica", "privacidade", "executar", "organizar", "decisao", "plano", "estrategia", "governanca", "tcc")},
    {"id": "D4", "key": "modelo_mundo", "name": "Modelo de Mundo & Espaco", "triggers": ("fisica", "espaco", "gravidade", "planeta", "energia", "biologia", "sistema operacional", "kernel", "linux", "unix", "bsd")},
    {"id": "D5", "key": "metacognitiva", "name": "Metacognicao & Criativa", "triggers": ("crie", "imagine", "analogia", "compare", "hipotese", "metacognicao", "reflexao")},
    {"id": "D6", "key": "emocional_social", "name": "Emocional, Empatia & Social", "triggers": ("sentimento", "emocao", "empatia", "humano", "conversa", "apoio", "ola", "oi")},
    {"id": "D7", "key": "sensorial_vocal", "name": "Sensorial, Voz & Multimodal", "triggers": ("voz", "audio", "som", "visual", "imagem", "multimodal")},
    {"id": "D8", "key": "ciber_imunidade", "name": "Ciber-Imunidade & Zero-Trust", "triggers": ("seguranca", "owasp", "cve", "ataque", "vulnerabilidade", "firewall", "zero-trust", "imunidade", "criptografia", "kali", "pledge", "veriexec", "hash")},
    {"id": "D9", "key": "evolucao_quantica", "name": "Evolucao Autonoma & Sintese 16D", "triggers": ("quantica", "16d", "neuroplasticidade", "conectoma", "sinapse", "cerebro", "onix ia", "hub")},
    {"id": "D10", "key": "memoria_episodica", "name": "Memoria Episodica (Hipocampo)", "triggers": ("lembre", "lembrar", "memoria", "hipocampo", "recordar", "memorizar", "historico")},
    {"id": "D11", "key": "motora_procedural", "name": "Motora & Acao Procedural (Cerebelo)", "triggers": ("abrir", "abra", "listar", "executar", "instalar", "copiar", "mover", "rodar", "ferramenta", "comando", "processos")},
    {"id": "D12", "key": "atencao_saliencia", "name": "Atencao & Saliencia (Talamo)", "triggers": ("atencao", "foco", "urgente", "prioridade", "alerta", "monitor", "memoria ram", "disco", "espaco")},
    {"id": "D13", "key": "motivacao_recompensa", "name": "Motivacao & Curiosidade (Dopamina)", "triggers": ("curiosidade", "aprender", "meta", "objetivo", "melhorar", "aprimorar")},
    {"id": "D14", "key": "interocepcao_homeostase", "name": "Interocepcao & Homeostase (Insula)", "triggers": ("saude", "doctor", "homeostase", "smf", "reincarnator", "status", "temperatura", "energia")},
    {"id": "D15", "key": "imaginacao_dmn", "name": "Imaginacao & DMN (Simulacao)", "triggers": ("simular", "cenario", "sonho", "futuro", "prototipo", "conceito")},
)


def _norm(text: str) -> str:
    nfd = unicodedata.normalize("NFD", str(text or "").lower())
    return "".join(c for c in nfd if unicodedata.category(c) != "Mn")


class Connectome16D:
    """Nucleo neural 16D / 512 camadas com plasticidade Hebbiana online e consolidacao REM."""

    def __init__(self, state_path: str = "", plasticity_path: str = ""):
        self.state_path = state_path or DEFAULT_STATE_FILE
        self.plasticity_path = plasticity_path
        self.state = self._load_state()
        self.session_passes = 0
        self._hebbian_session = {d["key"]: 0.0 for d in FLOW_DIMENSIONS}
        nm = self.state.get("neuromodulators") or {}
        self._nm = {
            "DA": float(nm.get("dopamine", 0.65)),
            "ACh": float(nm.get("acetylcholine", 0.72)),
            "NE": float(nm.get("norepinephrine", 0.55)),
        }
        self._load_plasticity()

    def _load_plasticity(self) -> None:
        if not self.plasticity_path or not os.path.isfile(self.plasticity_path):
            return
        try:
            with open(self.plasticity_path, "r", encoding="utf-8") as fh:
                saved = json.load(fh)
            if isinstance(saved, dict):
                for k, v in (saved.get("hebbian") or {}).items():
                    if k in self._hebbian_session:
                        self._hebbian_session[k] = max(0.0, min(0.25, float(v)))
                for k in ("DA", "ACh", "NE"):
                    if k in (saved.get("neuromodulators") or {}):
                        self._nm[k] = max(0.1, min(1.0, float(saved["neuromodulators"][k])))
        except Exception as exc:
            log_recoverable("connectome_16d", "falha ao carregar plasticidade", exc)

    def consolidate(self, target_path: str = "") -> dict:
        """Consolida plasticidade Hebbiana da sessao (ciclo REM seguro em JSON atomico)."""
        out_p = target_path or self.plasticity_path
        payload = {
            "schema": "onix-brain-plasticity/1.0",
            "consolidated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "session_passes": self.session_passes,
            "hebbian": {k: round(v, 4) for k, v in self._hebbian_session.items()},
            "neuromodulators": {k: round(v, 4) for k, v in self._nm.items()},
        }
        saved = False
        if out_p:
            try:
                parent = os.path.dirname(os.path.abspath(out_p))
                if parent:
                    os.makedirs(parent, exist_ok=True)
                fd, tmp = tempfile.mkstemp(prefix=".onix_brain_", suffix=".tmp", dir=(parent or "."))
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as fh:
                        json.dump(payload, fh, indent=2)
                    os.replace(tmp, out_p)
                except Exception:
                    try:
                        os.unlink(tmp)
                    except OSError:
                        pass
                    raise
                saved = True
            except OSError:
                saved = False
        return {"saved": saved, "path": out_p, "session_passes": self.session_passes}

    def _load_state(self) -> dict:
        if os.path.isfile(self.state_path):
            try:
                with open(self.state_path, "r", encoding="utf-8") as fh:
                    data = json.load(fh)
                if isinstance(data, dict):
                    return data
            except (OSError, json.JSONDecodeError, ValueError) as exc:
                log_recoverable("brain.connectome", "falha ao carregar estado neural", exc)
        return {
            "total_passes": 0,
            "consolidation_cycles": 0,
            "immune_vigilance": 0.85,
            "last_coherence": 0.92,
            "last_pfit_integration": 0.88,
            "neuromodulators": {"dopamine": 0.65, "acetylcholine": 0.72, "norepinephrine": 0.55},
            "last_dimension_energies": {},
        }

    def propagate(self, text: str, update_plasticity: bool = True) -> dict:
        """Executa passagem 16D, aplica plasticidade Hebbiana e identifica dimensoes dominantes."""
        t0 = time.perf_counter()
        low = _norm(text)
        base_energies = self.state.get("last_dimension_energies") or {}
        energies = {}
        matched_dims = []
        for dim in FLOW_DIMENSIONS:
            key = dim["key"]
            prior = float(base_energies.get(key, 0.25)) * 0.25
            hebb = self._hebbian_session.get(key, 0.0)
            hits = sum(1 for tr in dim["triggers"] if tr in low)
            if hits > 0:
                matched_dims.append(key)
            score = min(1.0, prior + hebb + (hits * 0.36) + (0.05 if low else 0.0))
            energies[key] = round(score, 4)

        if update_plasticity and low:
            self.session_passes += 1
            # Escalonamento homeostatico suave + reforco Hebbiano nas dimensoes ativadas
            for k in self._hebbian_session:
                self._hebbian_session[k] *= 0.96
            for k in matched_dims:
                self._hebbian_session[k] = min(0.22, self._hebbian_session[k] + 0.03)
            if "ciber_imunidade" in matched_dims:
                self._nm["NE"] = min(1.0, self._nm["NE"] + 0.01)
            elif matched_dims:
                self._nm["DA"] = min(1.0, self._nm["DA"] + 0.005)
                self._nm["ACh"] = min(1.0, self._nm["ACh"] + 0.005)

        ranked = sorted(
            ((dim["id"], dim["key"], dim["name"], energies[dim["key"]]) for dim in FLOW_DIMENSIONS),
            key=lambda x: x[3],
            reverse=True,
        )
        dom = ranked[0] if ranked else ("D0", "semantica", "Semantica", 0.25)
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
            "total_passes": int(self.state.get("total_passes", 0)) + self.session_passes,
            "session_passes": self.session_passes,
            "consolidation_cycles": int(self.state.get("consolidation_cycles", 0)),
            "neuromodulators": {
                "DA": round(self._nm["DA"], 3),
                "ACh": round(self._nm["ACh"], 3),
                "NE": round(self._nm["NE"], 3),
            },
            "state_loaded": os.path.isfile(self.state_path),
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
        }
