"""GABARITO DE INTEGRACAO DA ONIX
================================

Quando quiser ligar o nucleo da Onix:

  1. Copie este arquivo para  integrations/onix_core.py
  2. Implemente o metodo interpret() chamando o seu nucleo
  3. Rode o sistema: o carregador detecta o arquivo e a Onix assume

O contrato e simples: a Onix recebe texto do usuario e devolve um
Intent, contendo:
  - reply   : texto para o usuario
  - actions : lista de acoes concretas [{"agent": ..., "verb": ..., "args": {...}}]

Agentes disponiveis hoje:
  files  -> list, read, write, mkdir   (args: path, content)
  apps   -> open                       (args: app)
  system -> info

Exemplo de acao: {"agent": "apps", "verb": "open", "args": {"app": "notepad"}}
Acoes perigosas sao filtradas pela politica de permissoes do sistema -
a Onix NAO pode pedir nada que a politica nao permita.
"""

import json
import urllib.request

from onixos.core.ai_core import AICore
from onixos.core.intent import Intent, Action
from onixos.config import Config


class OnixCore(AICore):
    """Exemplo concreto: Onix rodando como servico HTTP local.

    O servico da Onix recebe {"input": "..."} e responde:
      {
        "reply": "texto para o usuario",
        "actions": [{"agent": "...", "verb": "...", "args": {...}}, ...]
      }

    Se a sua Onix roda de outra forma (biblioteca Python, ollama local,
    processo separado), adapte apenas o metodo _ask_onix().
    """

    name = "onix"

    def __init__(self, config: Config | None = None):
        self.config = config or Config()
        self.api_url = self.config.onix_api_url

    def startup(self) -> None:
        # TODO: conectar/carregar o nucleo da Onix (modelo local, API, etc.)
        print(f"[OnixCore] nucleo Onix iniciado. API: {self.api_url}")

    def shutdown(self) -> None:
        # TODO: encerrar conexoes/recursos do nucleo
        pass

    def _ask_onix(self, user_input: str) -> dict:
        """Fala com o nucleo da Onix e devolve o JSON dela.

        ADAPTE ESTE METODO ao formato real da sua Onix.
        """
        payload = json.dumps({"input": user_input}).encode("utf-8")
        req = urllib.request.Request(
            self.api_url,
            data=payload,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=60) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def interpret(self, user_input: str) -> Intent:
        data = self._ask_onix(user_input)

        intent = Intent(raw_input=user_input, reply=data.get("reply", ""))
        for item in data.get("actions", []):
            intent.actions.append(
                Action(
                    agent=item.get("agent", ""),
                    verb=item.get("verb", ""),
                    args=item.get("args", {}),
                    description=item.get("description", ""),
                )
            )
        return intent
