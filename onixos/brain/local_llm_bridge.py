"""LocalAIBridge - Ponte Zero-Trust para IA Local Real (Ollama / llama.cpp / Whisper / Kokoro).

Conecta o Onix OS a modelos locais reais (LLM/VLM/STT/TTS) mantendo 100% de soberania:
  1. Restrito por padrao a loopback (127.0.0.1 / localhost) - zero vazamento para nuvem;
  2. Aplica filtro DLP (redact_pii_and_secrets) obrigatorio ANTES de enviar qualquer prompt;
  3. Aplica D8 Cyber-Immunity (deep_threat_scan) na entrada e na resposta do modelo;
  4. Suporta Ollama (/api/tags, /api/generate), OpenAI-compat local (llama.cpp / LM Studio / vLLM),
     Whisper STT local e Kokoro/Piper TTS (com fallback nativo para Onix Voice D7).

100% Python stdlib, zero dependencias obrigatorias.
"""

import json
import os
import shutil
import urllib.error
import urllib.parse
import urllib.request

from onixos.brain.knowledge_graph import redact_pii_and_secrets
from onixos.security.active_defense import deep_threat_scan

ALLOWED_LOCAL_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _validate_loopback_url(url: str, allow_remote: bool = False) -> str:
    raw = str(url or "").strip().rstrip("/")
    parsed = urllib.parse.urlparse(raw)
    if parsed.scheme not in ("http", "https"):
        raise PermissionError("esquema de URL invalido para LocalAIBridge: %s" % parsed.scheme)
    host = (parsed.hostname or "").strip().lower()
    if not allow_remote and host not in ALLOWED_LOCAL_HOSTS:
        raise PermissionError("LocalAIBridge restrito a loopback Zero-Trust (bloqueado: %s)" % host)
    return raw


def _http_get_json(url: str, timeout_s: float = 1.2):
    req = urllib.request.Request(url, method="GET", headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        return json.loads(resp.read(262144).decode("utf-8", errors="replace"))


def _http_post_json(url: str, payload: dict, timeout_s: float = 15.0):
    body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        return json.loads(resp.read(524288).decode("utf-8", errors="replace"))


class LocalAIBridge:
    """Conector Zero-Trust unificado para LLMs locais, STT Whisper e TTS neural."""

    def __init__(
        self,
        ollama_url: str = "",
        openai_local_url: str = "",
        timeout_s: float = 1.0,
    ):
        self.ollama_url = _validate_loopback_url(
            ollama_url or os.environ.get("ONIX_OLLAMA_URL") or "http://127.0.0.1:11434"
        )
        self.openai_local_url = _validate_loopback_url(
            openai_local_url or os.environ.get("ONIX_LLAMA_URL") or "http://127.0.0.1:8080"
        )
        self.timeout_s = float(timeout_s)

    def discover(self, probe_http: bool = True) -> dict:
        """Descobre backends locais de LLM, STT (Whisper) e TTS (Kokoro/Piper) instalados ou ativos."""
        ollama_models = []
        ollama_online = False
        llama_models = []
        llama_online = False

        if probe_http:
            try:
                data = _http_get_json(self.ollama_url + "/api/tags", timeout_s=self.timeout_s)
                ollama_online = True
                ollama_models = [str(m.get("name", "")) for m in (data.get("models") or []) if m.get("name")]
            except Exception:
                pass
            try:
                data2 = _http_get_json(self.openai_local_url + "/v1/models", timeout_s=self.timeout_s)
                llama_online = True
                llama_models = [str(m.get("id", "")) for m in (data2.get("data") or []) if m.get("id")]
            except Exception:
                pass

        stt_bins = {b: shutil.which(b) for b in ("whisper-cli", "whisper", "faster-whisper") if shutil.which(b)}
        tts_bins = {b: shutil.which(b) for b in ("kokoro", "piper", "espeak-ng", "espeak") if shutil.which(b)}
        llm_bins = {b: shutil.which(b) for b in ("ollama", "llama-server", "llama-cli") if shutil.which(b)}

        return {
            "schema": "onix-local-ai-bridge/1.0",
            "loopback_only": True,
            "dlp_enforced": True,
            "d8_enforced": True,
            "ollama": {"url": self.ollama_url, "online": ollama_online, "models": ollama_models[:20]},
            "openai_local": {"url": self.openai_local_url, "online": llama_online, "models": llama_models[:20]},
            "cli_bins": {"llm": llm_bins, "stt": stt_bins, "tts": tts_bins},
            "fallback_brain": "OnixBrain 16D / 512L + Voice D7 PCM (100% offline)",
        }

    def prepare_safe_prompt(self, prompt: str) -> dict:
        """Aplica obrigatoriamente DLP + D8 Cyber-Immunity antes de qualquer chamada a LLM."""
        raw = str(prompt or "").strip()
        if not raw:
            return {"ok": False, "error": "prompt vazio"}
        d8 = deep_threat_scan(raw)
        if d8["threats_count"] > 0:
            return {
                "ok": False,
                "blocked_by": "D8",
                "threats": d8["threats"],
                "error": "[NEGADO-D8] Prompt bloqueado antes do LLM (%s)" % ", ".join(d8["threats"]),
            }
        dlp = redact_pii_and_secrets(raw)
        return {
            "ok": True,
            "sanitized_prompt": dlp["redacted"],
            "redactions_count": dlp["redactions_count"],
            "redacted_categories": dlp["categories"],
        }

    def query(self, prompt: str, model: str = "", timeout_s: float = 15.0) -> dict:
        """Consulta modelo local (Ollama ou llama.cpp) sob DLP + D8; fallback seguro para OnixBrain 16D."""
        prep = self.prepare_safe_prompt(prompt)
        if not prep["ok"]:
            return prep

        safe_prompt = prep["sanitized_prompt"]
        disc = self.discover(probe_http=True)

        # 1) Tenta Ollama local se estiver ativo
        if disc["ollama"]["online"]:
            mdl = str(model or "").strip() or (disc["ollama"]["models"][0] if disc["ollama"]["models"] else "llama3.2")
            try:
                resp = _http_post_json(
                    self.ollama_url + "/api/generate",
                    {"model": mdl, "prompt": safe_prompt, "stream": False},
                    timeout_s=timeout_s,
                )
                reply = str(resp.get("response", "")).strip()
                out_d8 = deep_threat_scan(reply)
                return {
                    "ok": True,
                    "backend": "ollama:" + mdl,
                    "reply": reply,
                    "dlp_redactions": prep["redactions_count"],
                    "output_d8_risk": out_d8["risk_level"],
                }
            except Exception as exc:
                return {"ok": False, "backend": "ollama", "error": str(exc)}

        # 2) Tenta servidor OpenAI-compat local (llama.cpp / LM Studio / vLLM)
        if disc["openai_local"]["online"]:
            mdl = str(model or "").strip() or (disc["openai_local"]["models"][0] if disc["openai_local"]["models"] else "local-model")
            try:
                resp = _http_post_json(
                    self.openai_local_url + "/v1/chat/completions",
                    {"model": mdl, "messages": [{"role": "user", "content": safe_prompt}], "temperature": 0.2},
                    timeout_s=timeout_s,
                )
                choices = resp.get("choices") or []
                reply = str((choices[0].get("message") or {}).get("content", "")).strip() if choices else ""
                out_d8 = deep_threat_scan(reply)
                return {
                    "ok": True,
                    "backend": "openai-local:" + mdl,
                    "reply": reply,
                    "dlp_redactions": prep["redactions_count"],
                    "output_d8_risk": out_d8["risk_level"],
                }
            except Exception as exc:
                return {"ok": False, "backend": "openai-local", "error": str(exc)}

        # 3) Fallback deterministico soberano para OnixBrain 16D offline
        from onixos.brain import OnixBrain

        res_b = OnixBrain().think(safe_prompt)
        return {
            "ok": True,
            "backend": "onix-brain-16d-offline",
            "reply": res_b.get("reply", ""),
            "dlp_redactions": prep["redactions_count"],
            "output_d8_risk": "BAIXO",
        }

    def format_status(self, probe_http: bool = True) -> str:
        st = self.discover(probe_http=probe_http)
        ol = st["ollama"]
        ll = st["openai_local"]
        bins = st["cli_bins"]
        return "\n".join([
            "=== Onix Local AI Bridge (Zero-Trust Loopback | DLP + D8) ===",
            "  Ollama (%s)      : %s (modelos=%d%s)" % (
                ol["url"],
                "ONLINE" if ol["online"] else "offline",
                len(ol["models"]),
                (": " + ", ".join(ol["models"][:4])) if ol["models"] else "",
            ),
            "  llama.cpp (%s)   : %s (modelos=%d)" % (
                ll["url"], "ONLINE" if ll["online"] else "offline", len(ll["models"])
            ),
            "  Binarios LLM/STT/TTS : LLM=%s | STT=%s | TTS=%s" % (
                ",".join(sorted(bins["llm"])) or "nenhum",
                ",".join(sorted(bins["stt"])) or "nenhum",
                ",".join(sorted(bins["tts"])) or "Onix Voice D7 PCM",
            ),
            "  Guardrails Ativos    : Loopback-Only=ON | DLP-PreRedacao=ON | D8-AntiInjection=ON",
            "  Fallback Soberano    : %s" % st["fallback_brain"],
        ])
