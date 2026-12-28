"""Carregador do nucleo de IA.

Se integrations/onix_core.py existir, carrega a classe OnixCore.
Qualquer falha cai para o StubCore - o boot nunca trava.
"""

import importlib.util
import os

from onixos.core.stub_core import StubCore

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ONIX_CORE_PATH = os.path.join(PROJECT_ROOT, "integrations", "onix_core.py")


def _load_onix(config, path):
    spec = importlib.util.spec_from_file_location("onix_core", path)
    if spec is None or spec.loader is None:
        raise ImportError("nao foi possivel criar spec para %s" % path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    cls = getattr(module, "OnixCore", None)
    if cls is None:
        raise ImportError("integrations/onix_core.py nao define a classe OnixCore")
    try:
        core = cls(config)
    except TypeError:
        core = cls()
    core.startup()
    return core


def load_core(config, path=None):
    """Retorna (core, origem) onde origem e 'local-llm', 'onix' ou 'stub'."""
    llm_prov = os.environ.get("ONIX_LLM_PROVIDER", "").strip().lower()
    if llm_prov in ("ollama", "openai"):
        try:
            from integrations.ollama_core import LocalLLMCore

            core = LocalLLMCore(config, provider=llm_prov)
            core.startup()
            return core, "local-llm:%s" % llm_prov
        except Exception as exc:
            print("[AVISO] falha ao iniciar conector LLM local (%s: %s). Usando fallback."
                  % (type(exc).__name__, exc))

    path = path or ONIX_CORE_PATH
    if os.path.isfile(path):
        try:
            return _load_onix(config, path), "onix"
        except Exception as exc:
            print("[AVISO] falha ao carregar nucleo Onix (%s: %s). Usando stub."
                  % (type(exc).__name__, exc))
    core = StubCore()
    core.startup()
    return core, "stub"
