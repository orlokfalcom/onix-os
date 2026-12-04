"""GABARITO do nucleo Onix - NAO e carregado automaticamente.

Como a Onix se anuncia ao sistema
---------------------------------
1. Copie este arquivo para `integrations/onix_core.py`
   (o core_loader so procura exatamente esse nome).
2. No proximo boot o Onix OS detecta o arquivo, importa a classe
   `OnixCore`, chama `OnixCore(config)` (ou `OnixCore()` se o construtor
   nao aceitar argumentos) e em seguida `startup()`.
3. Se algo falhar no carregamento, o sistema imprime [AVISO] e volta
   para o StubCore - o boot nunca trava.

Adaptando ao nucleo real
------------------------
Toda a integracao fica em `_ask_onix()`. Este exemplo usa HTTP (POST JSON
em `config.onix_api_url`), mas voce pode trocar por:
    - chamada direta a uma biblioteca Python do modelo;
    - um servidor local (ex.: ollama, llama.cpp server);
    - um processo separado via stdin/stdout;
    - qualquer API remota.
Basta que `_ask_onix()` devolva um dict no formato:
    {"reply": "...",
     "actions": [{"agent": "...", "verb": "...", "args": {}, "description": "..."}]}

Seguranca
---------
A politica de permissoes CONTINUA valendo. A Onix apenas DECIDE (produz
Intent/Action); quem executa sao os agentes, sob a PermissionPolicy.
Verbos proibidos (delete, shutdown, format...) sao negados, verbos nao
declarados pelos agentes sao negados e write/mkdir pedem confirmacao
humana - nao importa o que a Onix responda.
"""

import json
import urllib.request

from onixos.core.ai_core import AICore
from onixos.core.intent import Action, Intent

DEFAULT_URL = "http://127.0.0.1:8710/interpret"


class OnixCore(AICore):
    name = "onix"

    def __init__(self, config=None):
        self.config = config
        self.api_url = getattr(config, "onix_api_url", DEFAULT_URL) if config else DEFAULT_URL
        self.timeout = 60

    def startup(self) -> None:
        # Carregar modelo / abrir conexao / verificar saude do servico.
        # Nao lance excecao aqui se o servico puder subir depois.
        pass

    def _ask_onix(self, user_input: str) -> dict:
        """Envia a entrada ao nucleo Onix e devolve o dict de resposta."""
        payload = json.dumps({"input": user_input}).encode("utf-8")
        req = urllib.request.Request(
            self.api_url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def interpret(self, user_input: str) -> Intent:
        try:
            data = self._ask_onix(user_input)
        except Exception as exc:
            return Intent(
                raw_input=user_input,
                reply="[ONIX indisponivel] %s: %s" % (type(exc).__name__, exc),
            )

        actions = []
        for item in data.get("actions") or []:
            if not isinstance(item, dict):
                continue
            actions.append(
                Action(
                    agent=str(item.get("agent", "")),
                    verb=str(item.get("verb", "")),
                    args=dict(item.get("args") or {}),
                    description=str(item.get("description", "")),
                )
            )
        return Intent(raw_input=user_input, reply=str(data.get("reply", "")), actions=actions)

    def shutdown(self) -> None:
        # Liberar recursos (fechar conexoes, descarregar modelo...).
        pass
