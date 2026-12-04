"""Carregador do nucleo de IA.

Ordem de prioridade:
  1. integrations/onix_core.py  -> nucleo real da Onix (ponto de encaixe)
  2. StubCore                   -> nucleo provisorio sem IA

Assim a base funciona desde o primeiro dia e, quando a Onix estiver
pronta, basta soltar o arquivo onix_core.py em integrations/ e ela
assume o sistema sem nenhuma mudanca no resto do codigo.
"""

import importlib.util
import os
import sys

from onixos.core.stub_core import StubCore

INTEGRATIONS_DIR = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "integrations"
)
ONIX_CORE_FILE = os.path.join(INTEGRATIONS_DIR, "onix_core.py")


def load_core(config):
    """Devolve (core, origem). origem e 'onix' ou 'stub'."""

    if os.path.exists(ONIX_CORE_FILE):
        try:
            spec = importlib.util.spec_from_file_location("onix_core", ONIX_CORE_FILE)
            module = importlib.util.module_from_spec(spec)
            sys.modules["onix_core"] = module
            spec.loader.exec_module(module)

            cls = getattr(module, "OnixCore", None)
            if cls is None:
                raise AttributeError("integrations/onix_core.py nao define a classe OnixCore")

            try:
                core = cls(config)
            except TypeError:
                core = cls()

            core.startup()
            return core, "onix"
        except Exception as exc:
            print(f"[AVISO] Falha ao carregar nucleo Onix: {type(exc).__name__}: {exc}")
            print("[AVISO] Iniciando com nucleo stub.")

    core = StubCore()
    core.startup()
    return core, "stub"
