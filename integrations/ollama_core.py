"""Conector Local LLM (Ollama / llama.cpp / vLLM OpenAI-compatible) - 100% stdlib.

Ativacao:
    ONIX_LLM_PROVIDER=ollama   (padrao URL: http://127.0.0.1:11434/api/chat, modelo: ONIX_LLM_MODEL=llama3.2)
    ONIX_LLM_PROVIDER=openai   (padrao URL: http://127.0.0.1:8080/v1/chat/completions)

Regra Zero-Trust:
    O modelo LLM APENAS sugere Intent/Action em JSON estrito.
    Toda acao continua passando obrigatoriamente pela PermissionPolicy (RBAC + Dominio + s/N + Auditoria).
    Se o servidor local estiver offline ou retornar JSON invalido, cai com seguranca para o StubCore.
"""

import json
import os
import re
import urllib.error
import urllib.request

from onixos.core.ai_core import AICore
from onixos.core.intent import Action, Intent
from onixos.core.stub_core import StubCore

SYSTEM_PROMPT = (
    "Voce e o nucleo decisorio do Onix OS (Zero-Trust). "
    "Responda EXCLUSIVAMENTE com um objeto JSON valido no formato: "
    '{"reply":"resumo curto","actions":[{"agent":"<agente>","verb":"<verbo>","args":{},"description":"<desc>"}]}. '
    "Agentes permitidos: system, files, apps, defense, linux, shield, process, hardware, network, office, vault. "
    "Nunca invente verbos destrutivos (delete, remove, shutdown, format)."
)


def extract_json_object(raw_text: str) -> dict:
    """Extrai o primeiro objeto JSON valido de uma resposta textual de LLM."""
    text = (raw_text or "").strip()
    if text.startswith("```"):
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            return obj
    except json.JSONDecodeError:
        pass
    m = re.search(r"\{", text)
    if m:
        dec = json.JSONDecoder()
        obj, _ = dec.raw_decode(text[m.start():])
        if isinstance(obj, dict):
            return obj
    raise ValueError("resposta LLM nao contem JSON valido")


def parse_llm_intent(user_input: str, raw_text: str) -> Intent:
    """Converte resposta JSON do LLM em Intent/Action tipados."""
    data = extract_json_object(raw_text)
    reply = str(data.get("reply", "")).strip()
    actions = []
    for item in data.get("actions") or []:
        if not isinstance(item, dict):
            continue
        ag = str(item.get("agent", "")).strip().lower()
        vb = str(item.get("verb", "")).strip().lower()
        args = item.get("args") if isinstance(item.get("args"), dict) else {}
        desc = str(item.get("description", "%s.%s" % (ag, vb)))
        if ag and vb:
            actions.append(Action(ag, vb, args, description=desc))
    return Intent(raw_input=user_input, reply=reply, actions=actions)


class LocalLLMCore(AICore):
    name = "local-llm"

    def __init__(self, config=None, provider: str = "", url: str = "", model: str = "", timeout: float = 12.0):
        self.config = config
        self.provider = (provider or os.environ.get("ONIX_LLM_PROVIDER", "ollama")).strip().lower()
        default_url = (
            "http://127.0.0.1:8080/v1/chat/completions"
            if self.provider == "openai"
            else "http://127.0.0.1:11434/api/chat"
        )
        self.url = (url or os.environ.get("ONIX_LLM_URL", default_url)).strip()
        self.model = (model or os.environ.get("ONIX_LLM_MODEL", "llama3.2")).strip()
        self.api_key = os.environ.get("ONIX_LLM_API_KEY", "").strip()
        env_to = os.environ.get("ONIX_LLM_TIMEOUT", "").strip()
        try:
            self.timeout = float(env_to) if env_to and timeout == 12.0 else float(timeout)
        except ValueError:
            self.timeout = float(timeout)
        self._fallback = StubCore()

    def _query_llm(self, user_input: str) -> str:
        messages = [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": user_input},
        ]
        if self.provider == "openai":
            body = {"model": self.model, "messages": messages, "temperature": 0.1}
        else:
            body = {"model": self.model, "messages": messages, "stream": False, "format": "json"}

        headers = {"Content-Type": "application/json"}
        if self.api_key:
            headers["Authorization"] = "Bearer %s" % self.api_key

        req = urllib.request.Request(
            self.url,
            data=json.dumps(body).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            payload = json.loads(resp.read().decode("utf-8", errors="replace"))
        if self.provider == "openai":
            return str(payload["choices"][0]["message"]["content"])
        return str(payload["message"]["content"])

    def interpret(self, user_input: str) -> Intent:
        text = (user_input or "").strip()
        if not text:
            return self._fallback.interpret(text)
        try:
            raw = self._query_llm(text)
            return parse_llm_intent(text, raw)
        except Exception:
            # Fail-safe deterministico: nunca trava o SO se o LLM local estiver desligado
            return self._fallback.interpret(text)
