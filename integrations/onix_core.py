"""OnixCore - integracao real do nucleo ONIX IA ao Onix OS.

Conecta o repositorio local da ONIX IA (ex.: ../onix-ia ou ONIX_IA_PATH)
ao contrato AICore do Onix OS, sem alterar nenhuma outra linha do sistema.

Regra de seguranca:
    A ONIX IA apenas DECIDE e RESPONDE (produz Intent/Action).
    Toda acao no sistema operacional continua passando pelo Router,
    pela PermissionPolicy e pela trilha de auditoria SHA-256.
"""

import os
import re
import sys
import unicodedata

from onixos.core.ai_core import AICore
from onixos.core.intent import Action, Intent
from onixos.core.stub_core import StubCore

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEFAULT_ONIX_IA_CANDIDATES = [
    os.environ.get("ONIX_IA_PATH", ""),
    os.path.abspath(os.path.join(PROJECT_ROOT, "..", "onix-ia")),
    r"E:\documentos\GitHub\onix-ia",
]


def _normalize(text: str) -> str:
    nfkd = unicodedata.normalize("NFKD", text or "")
    plain = "".join(ch for ch in nfkd if not unicodedata.combining(ch))
    return " ".join(plain.lower().strip().split())


def _safe_text(text: str) -> str:
    """Garante saida segura mesmo em consoles Windows cp1252."""
    enc = getattr(sys.stdout, "encoding", None) or "utf-8"
    try:
        text.encode(enc)
        return text
    except UnicodeEncodeError:
        return text.encode(enc, errors="replace").decode(enc, errors="replace")


def _find_onix_ia_root(config=None) -> str:
    candidates = []
    if config is not None:
        cfg_path = getattr(config, "onix_ia_path", None)
        if cfg_path:
            candidates.append(str(cfg_path))
    candidates.extend(DEFAULT_ONIX_IA_CANDIDATES)
    for cand in candidates:
        if not cand:
            continue
        root = os.path.abspath(cand)
        skills_dir = os.path.join(root, "onix", "skills")
        if os.path.isdir(skills_dir):
            return root
    raise FileNotFoundError(
        "repositorio onix-ia nao encontrado (defina ONIX_IA_PATH ou coloque em ../onix-ia)"
    )


class OnixCore(AICore):
    name = "onix-ia"

    def __init__(self, config=None):
        self.config = config
        self.onix_ia_root = ""
        self.offline_brain = None
        self.neural_core = None
        self._fallback_parser = StubCore()

    def startup(self) -> None:
        self.onix_ia_root = _find_onix_ia_root(self.config)
        onix_dir = os.path.join(self.onix_ia_root, "onix")
        skills_dir = os.path.join(onix_dir, "skills")
        for path in (onix_dir, skills_dir):
            if path not in sys.path:
                sys.path.insert(0, path)

        import offline_brain  # type: ignore

        self.offline_brain = offline_brain
        try:
            import interlaced_neural_core  # type: ignore

            self.neural_core = interlaced_neural_core
        except Exception:
            self.neural_core = None

    def _extract_nl_action(self, raw_input: str):
        """Interpreta frases em linguagem natural para Actions seguras do Onix OS."""
        norm = _normalize(raw_input)
        if not norm:
            return None

        # 1. Comandos diretos ja reconhecidos pelo parser deterministico
        if norm.startswith("eco "):
            return Intent(raw_input=raw_input, reply=raw_input.split(None, 1)[1].strip())
        if norm in ("ajuda", "help", "guia", "guide", "tour") or norm.startswith(("ajuda ", "help ", "guia ", "guide ")):
            return self._fallback_parser.interpret(raw_input)
        stub_intent = self._fallback_parser.interpret(raw_input)
        if stub_intent.actions:
            stub_intent.reply = "[ONIX] %s" % stub_intent.reply
            return stub_intent

        # 2. Linguagem natural -> sistema
        if any(
            k in norm
            for k in (
                "info do sistema",
                "informacoes do sistema",
                "status do sistema",
                "dados da maquina",
                "memoria ram",
                "quantas cpus",
            )
        ):
            return Intent(
                raw_input=raw_input,
                reply="[ONIX] Consultando telemetria do sistema...",
                actions=[Action("system", "info", {}, description="informacoes do sistema")],
            )

        # 3. Linguagem natural -> abrir aplicativos conhecidos
        known_apps = getattr(self.config, "known_apps", {}) if self.config else {}
        aliases = {
            "calculadora": "calc",
            "bloco de notas": "notepad",
            "explorador": "explorer",
            "gerenciador de tarefas": "taskmgr",
            "terminal": "cmd",
        }
        if any(w in norm for w in ("abrir ", "abra ", "iniciar ", "inicie ", "executar ")):
            for alias, app_key in aliases.items():
                if alias in norm and app_key in known_apps:
                    return Intent(
                        raw_input=raw_input,
                        reply="[ONIX] Abrindo %s..." % app_key,
                        actions=[Action("apps", "open", {"app": app_key}, description="abrir %s" % app_key)],
                    )
            for app_key in known_apps:
                if re.search(r"\b%s\b" % re.escape(app_key), norm):
                    return Intent(
                        raw_input=raw_input,
                        reply="[ONIX] Abrindo %s..." % app_key,
                        actions=[Action("apps", "open", {"app": app_key}, description="abrir %s" % app_key)],
                    )

        # 4. Linguagem natural -> defesa e auditoria
        if any(k in norm for k in ("postura defensiva", "verificar seguranca", "checar hardening", "auditar postura")):
            return Intent(
                raw_input=raw_input,
                reply="[ONIX] Executando avaliacao de postura defensiva...",
                actions=[Action("defense", "hardening_check", {}, description="avaliar postura defensiva")],
            )
        if any(k in norm for k in ("verificar auditoria", "checar auditoria", "integridade do log")):
            return Intent(
                raw_input=raw_input,
                reply="[ONIX] Verificando cadeia SHA-256 da trilha de auditoria...",
                actions=[Action("defense", "audit_verify", {}, description="verificar auditoria")],
            )
        if any(k in norm for k in ("escanear segredos", "procurar segredos", "buscar credenciais")):
            return Intent(
                raw_input=raw_input,
                reply="[ONIX] Iniciando scanner local de segredos...",
                actions=[Action("defense", "secret_scan", {"path": "."}, description="escanear segredos em .")],
            )
        if any(k in norm for k in ("verificar integridade", "checar integridade", "verificar fim")):
            return Intent(
                raw_input=raw_input,
                reply="[ONIX] Verificando integridade de arquivos (FIM)...",
                actions=[Action("defense", "fim_verify", {}, description="verificar integridade FIM")],
            )

        # 5. Linguagem natural -> base Linux, hardening de kernel, servicos, forense e privacidade
        if any(k in norm for k in ("auditar servicos", "servicos em escuta", "portas abertas locais", "servicos de rede")):
            return Intent(
                raw_input=raw_input,
                reply="[ONIX] Auditando servicos TCP em escuta local...",
                actions=[Action("linux", "services_audit", {}, description="auditoria de servicos locais")],
            )
        if any(k in norm for k in ("hardening de kernel", "hardening kernel", "parametros sysctl", "sysctl")):
            return Intent(
                raw_input=raw_input,
                reply="[ONIX] Verificando baseline de hardening do kernel Linux...",
                actions=[Action("linux", "kernel_hardening", {}, description="hardening do kernel Linux")],
            )
        if any(k in norm for k in ("coleta forense", "snapshot forense", "analise forense")):
            return Intent(
                raw_input=raw_input,
                reply="[ONIX] Gerando snapshot forense local somente leitura...",
                actions=[Action("linux", "forensic_snapshot", {}, description="snapshot forense local")],
            )
        if any(k in norm for k in ("checar privacidade", "verificar privacidade", "postura de privacidade")):
            return Intent(
                raw_input=raw_input,
                reply="[ONIX] Avaliando postura de privacidade e menor privilegio...",
                actions=[Action("linux", "privacy_check", {}, description="verificacao de privacidade")],
            )
        if any(k in norm for k in ("uso de disco", "load average", "uptime", "recursos linux")):
            return Intent(
                raw_input=raw_input,
                reply="[ONIX] Consultando disco, carga e uptime...",
                actions=[Action("linux", "resources", {}, description="recursos do sistema")],
            )
        if any(k in norm for k in ("compatibilidade linux", "ambiente posix", "verificar compatibilidade")):
            return Intent(
                raw_input=raw_input,
                reply="[ONIX] Verificando compatibilidade do ambiente Linux/POSIX...",
                actions=[Action("linux", "env_compat", {}, description="compatibilidade Linux/POSIX")],
            )

        return None

    def _run_neural_16d(self, prompt: str) -> str:
        if self.neural_core is None:
            return "[ONIX] Nucleo neural 16D indisponivel nesta instalacao."
        res = self.neural_core.executar_rede_100_camadas(prompt)
        lines = [
            "[ONIX 16D] Modelo: %s" % res.get("connectome_model", "16D"),
            "  Camadas atravessadas : %s | Parametros: %s"
            % (res.get("layers_traversed", "?"), res.get("trainable_parameters_count", "?")),
            "  Dimensao dominante   : %s | Secundaria: %s"
            % (res.get("dominant_dimension", "?"), res.get("secondary_dimension", "?")),
            "  Integracao P-FIT     : %s | Convergencia: %s | Latencia: %s ms"
            % (
                res.get("pfit_integration_score", "?"),
                res.get("metacognitive_convergence", "?"),
                res.get("latency_ms", "?"),
            ),
        ]
        return "\n".join(lines)

    def interpret(self, user_input: str) -> Intent:
        text = (user_input or "").strip()
        if not text:
            return Intent(raw_input=user_input or "", reply="[ONIX] Pronto. Digite um comando ou pergunta.")

        norm = _normalize(text)

        # Inspecao direta do nucleo neural 16D da ONIX IA
        if norm.startswith(("neural ", "16d ", "cognicao ")) or norm in ("neural", "16d", "nucleo"):
            topic = text.split(None, 1)[1].strip() if " " in text else "status cognitivo onix os"
            summary = self._run_neural_16d(topic)
            return Intent(raw_input=user_input, reply=_safe_text(summary))

        # Tenta mapear para uma Action segura do Onix OS
        action_intent = self._extract_nl_action(text)
        if action_intent is not None:
            return action_intent

        # Perguntas livres, matematica, raciocinio e conhecimento -> cerebro da ONIX IA
        if self.offline_brain is not None:
            try:
                res = self.offline_brain.responder_offline(text)
                if isinstance(res, dict):
                    answer = str(res.get("answer") or res.get("reply") or res)
                    intent_tag = str(res.get("intent") or "onix")
                    reply = "[ONIX:%s]\n%s" % (intent_tag, answer)
                else:
                    reply = "[ONIX] %s" % res
                return Intent(raw_input=user_input, reply=_safe_text(reply))
            except Exception as exc:
                return Intent(
                    raw_input=user_input,
                    reply="[ONIX erro] %s: %s" % (type(exc).__name__, exc),
                )

        return self._fallback_parser.interpret(user_input)

    def shutdown(self) -> None:
        self.offline_brain = None
        self.neural_core = None
