"""Roteador Semantico Vetorial & Multi-Dominio (importado do Onix IA v6.0).

Combina unigramas normalizados, bigramas e trigramas de caracteres com peso IDF
e similaridade cosseno (< 1 ms, 100% Python stdlib) para converter linguagem
natural em Intent/Action seguros para os 13 agentes fechados do Onix OS.
"""

import math
import re
import unicodedata
from collections import Counter

from onixos.core.intent import Action

COGNITIVE_DOMAINS = {
    "computacao": {
        "label": "Computacao & Sistemas Operacionais",
        "keywords": ("linux", "unix", "bsd", "windows", "python", "algoritmo", "kernel", "memoria", "disco", "cpu", "ram", "api", "software", "onix"),
    },
    "ciberseguranca": {
        "label": "Ciberseguranca & Zero-Trust",
        "keywords": ("firewall", "seguranca", "criptografia", "sha-256", "owasp", "pentest", "kali", "vulnerabilidade", "pledge", "veriexec", "hash", "malware"),
    },
    "matematica": {
        "label": "Matematica & Logica",
        "keywords": ("matematica", "equacao", "calcule", "soma", "media", "sequencia", "fibonacci", "proximo", "raiz", "porcentagem", "logica"),
    },
    "fisica": {
        "label": "Fisica & Ciencias",
        "keywords": ("fisica", "quantica", "relatividade", "gravidade", "energia", "atomo", "biologia", "dna", "astronomia"),
    },
    "historia_economia": {
        "label": "Historia, Economia & Geral",
        "keywords": ("historia", "brasil", "economia", "inflacao", "pib", "filosofia", "etica", "direito"),
    },
}

# Prototipos semanticos ligando linguagem natural -> acoes fechadas Zero-Trust do Onix OS
OS_ACTION_PROTOTYPES = {
    "memory_disk": {
        "agent": "system",
        "verb": "memory_disk",
        "args": {},
        "description": "ler memoria RAM, Swap e armazenamento em disco",
        "examples": (
            "quanta memoria ram estou usando e quanto espaco em disco tem livre",
            "verifique o uso de memoria ram swap e discos montados no computador",
            "mostrar consumo de memoria e armazenamento do sistema",
        ),
    },
    "system_doctor": {
        "agent": "system",
        "verb": "doctor",
        "args": {},
        "description": "executar System Doctor (10 pilares)",
        "examples": (
            "faca um diagnostico completo de saude do sistema operacional",
            "verificar se o onix os esta saudavel e pronto para producao",
            "rodar checkup medico completo do sistema",
        ),
    },
    "hardening_check": {
        "agent": "defense",
        "verb": "hardening_check",
        "args": {},
        "description": "avaliar postura defensiva e hardening",
        "examples": (
            "como esta a postura defensiva e o hardening de seguranca do sistema",
            "verificar nivel de protecao zero trust e seguranca atual",
            "avaliar controles defensivos do sistema",
        ),
    },
    "secret_scan": {
        "agent": "defense",
        "verb": "secret_scan",
        "args": {"path": "."},
        "description": "escanear segredos e chaves vazadas",
        "examples": (
            "verifique se existem senhas chaves de api ou segredos vazados no codigo",
            "procurar tokens privados e credenciais expostas na pasta",
        ),
    },
    "kali_status": {
        "agent": "secops",
        "verb": "kali_status",
        "args": {},
        "description": "consultar suite Kali Linux SecOps e DFIR",
        "examples": (
            "mostrar ferramentas do kali linux secops e categorias dfir disponiveis",
            "abrir inventario de seguranca kali pentest defensivo",
        ),
    },
    "local_ports": {
        "agent": "secops",
        "verb": "local_ports",
        "args": {"host": "127.0.0.1"},
        "description": "auditar portas TCP abertas em loopback",
        "examples": (
            "quais portas locais estao abertas em escuta no localhost",
            "fazer varredura segura de portas no loopback 127.0.0.1",
        ),
    },
    "l7_firewall": {
        "agent": "network",
        "verb": "l7_status",
        "args": {},
        "description": "consultar Firewall Aplicacional L7",
        "examples": (
            "como esta o firewall de saida l7 e regras de rede por aplicativo",
            "verificar bloqueios de rede outbound do firewall l7",
        ),
    },
    "process_list": {
        "agent": "process",
        "verb": "list",
        "args": {"limit": 15},
        "description": "listar processos ativos no sistema",
        "examples": (
            "quais processos e programas estao rodando agora no sistema",
            "mostrar lista de processos ativos e pids em execucao",
        ),
    },
    "hardware_inventory": {
        "agent": "hardware",
        "verb": "inventory",
        "args": {},
        "description": "coletar inventario de hardware",
        "examples": (
            "mostrar configuracao de hardware cpu placa e dispositivos da maquina",
            "fazer inventario completo do hardware do computador",
        ),
    },
    "pledge_status": {
        "agent": "defense",
        "verb": "pledge_status",
        "args": {},
        "description": "verificar guarda OpenBSD pledge/unveil e Capsicum",
        "examples": (
            "verificar sandbox openbsd pledge unveil e modo capsicum freebsd",
            "mostrar promessas de seguranca unix ativas no roteador",
        ),
    },
    "veriexec_audit": {
        "agent": "defense",
        "verb": "veriexec_audit",
        "args": {},
        "description": "auditar integridade SHA-256 NetBSD Veriexec / SSV",
        "examples": (
            "verificar integridade criptografica veriexec ssv dos modulos do sistema",
            "checar se algum modulo do nucleo foi adulterado via sha256",
        ),
    },
    "smf_status": {
        "agent": "system",
        "verb": "smf_status",
        "args": {},
        "description": "consultar grafo de servicos SMF e Reincarnation Server",
        "examples": (
            "mostrar status dos servicos smf e servidor de reincarnacao minix",
            "verificar se todos os servicos internos do onix estao online",
        ),
    },
    "tcb_audit": {
        "agent": "defense",
        "verb": "tcb_audit",
        "args": {},
        "description": "auditar TCB memory-safe (Asterinas / Redox)",
        "examples": (
            "qual o percentual de codigo memory safe e tamanho do tcb do onix",
            "medir seguranca de memoria estilo asterinas e redox os",
        ),
    },
    "attestation": {
        "agent": "defense",
        "verb": "attestation",
        "args": {},
        "description": "gerar quote de atestacao criptografica Ed25519",
        "examples": (
            "gerar atestacao remota assinada com ed25519 estilo grapheneos",
            "assinar prova criptografica de integridade do sistema",
        ),
    },
    "plan9_root": {
        "agent": "files",
        "verb": "plan9_read",
        "args": {"vpath": "/onix"},
        "description": "explorar namespace virtual Plan 9 (/onix)",
        "examples": (
            "explorar arvore virtual plan 9 9p do onix",
            "listar arquivos virtuais em /onix estilo plan 9",
        ),
    },
    "office_status": {
        "agent": "office",
        "verb": "status",
        "args": {},
        "description": "consultar status do Onix Office Pro",
        "examples": (
            "como esta o onix office writer calc planilhas e apresentacoes",
            "verificar recursos disponiveis da suite office do onix",
        ),
    },
    "vault_status": {
        "agent": "vault",
        "verb": "status",
        "args": {},
        "description": "consultar status do Cofre Criptografico",
        "examples": (
            "verificar estado do cofre criptografico de segredos e chaves hmac",
            "como esta o vault de senhas do onix",
        ),
    },
    "tcc_status": {
        "agent": "packages",
        "verb": "tcc_status",
        "args": {},
        "description": "consultar permissoes TCC / Flatseal dos aplicativos",
        "examples": (
            "quais aplicativos tem permissao de camera microfone e rede no tcc",
            "mostrar matriz de privacidade e permissoes de apps flatseal",
        ),
    },
}


def normalize_text(text: str) -> str:
    nfd = unicodedata.normalize("NFD", str(text or "").lower())
    clean = "".join(c for c in nfd if unicodedata.category(c) != "Mn")
    return re.sub(r"[^a-z0-9\s/-]", " ", clean).strip()


def extract_features(text: str) -> Counter:
    norm = normalize_text(text)
    feats = Counter()
    words = [w for w in norm.split() if len(w) >= 2]
    for w in words:
        feats["w:" + w] += 2.0
        if len(w) >= 4:
            padded = "^" + w + "$"
            for i in range(len(padded) - 2):
                feats["g:" + padded[i : i + 3]] += 0.55
    for i in range(len(words) - 1):
        feats["b:" + words[i] + "_" + words[i + 1]] += 1.5
    return feats


class SemanticIntentRouter:
    """Classificador vetorial IDF-cosseno para roteamento de linguagem natural -> Action."""

    def __init__(self):
        self._idf = {}
        self._vecs = {}
        self._build_index()

    def _build_index(self) -> None:
        docs = {}
        df = Counter()
        for intent_id, cfg in OS_ACTION_PROTOTYPES.items():
            agg = Counter()
            for ex in cfg["examples"]:
                agg.update(extract_features(ex))
            docs[intent_id] = agg
            for k in agg:
                df[k] += 1
        n_docs = max(1, len(docs))
        self._idf = {k: math.log((n_docs + 1.0) / (c + 1.0)) + 1.0 for k, c in df.items()}
        for intent_id, feats in docs.items():
            self._vecs[intent_id] = {k: v * self._idf.get(k, 1.0) for k, v in feats.items()}

    def _cosine(self, v1: dict, v2: dict) -> float:
        common = set(v1).intersection(v2)
        if not common:
            return 0.0
        dot = sum(v1[k] * v2[k] for k in common)
        n1 = math.sqrt(sum(v * v for v in v1.values()))
        n2 = math.sqrt(sum(v * v for v in v2.values()))
        if n1 == 0.0 or n2 == 0.0:
            return 0.0
        return dot / (n1 * n2)

    def classify_domain(self, text: str) -> dict:
        low = normalize_text(text)
        best_dom, best_hits = "geral", []
        for dom, cfg in COGNITIVE_DOMAINS.items():
            hits = [kw for kw in cfg["keywords"] if kw in low]
            if len(hits) > len(best_hits):
                best_dom, best_hits = dom, hits
        is_q = bool(
            re.search(
                r"\b(o que e|o que sao|como funciona|explique|defina|quem foi|quem e|por que|qual a diferenca|fale sobre)\b",
                low,
            )
        )
        cfg = COGNITIVE_DOMAINS.get(best_dom, {"label": "Conhecimento Geral"})
        return {
            "domain": best_dom,
            "label": cfg["label"],
            "matched_terms": best_hits[:5],
            "is_knowledge_query": is_q,
        }

    def route_to_action(self, text: str, min_score: float = 0.24) -> dict:
        """Retorna a melhor Action Zero-Trust se a confianca semantica atingir min_score."""
        dom_info = self.classify_domain(text)
        # Perguntas puras de definicao ("o que e linux?") vao para o Cortex Cognitivo, nao para execucao de acao
        if dom_info["is_knowledge_query"] and not re.search(
            r"\b(mostre|mostrar|verifique|verificar|rode|rodar|execute|executar|liste|listar|audite|auditar|abra|abrir|quanto|quais|como esta)\b",
            normalize_text(text),
        ):
            return {"matched": False, "score": 0.0, "action": None, "domain": dom_info}

        q_feats = extract_features(text)
        q_vec = {k: v * self._idf.get(k, 1.0) for k, v in q_feats.items()}
        best_id, best_score = "", 0.0
        for intent_id, vec in self._vecs.items():
            sc = self._cosine(q_vec, vec)
            if sc > best_score:
                best_id, best_score = intent_id, sc
        if best_id and best_score >= min_score:
            cfg = OS_ACTION_PROTOTYPES[best_id]
            return {
                "matched": True,
                "intent_id": best_id,
                "score": round(best_score, 3),
                "action": Action(cfg["agent"], cfg["verb"], dict(cfg["args"]), description=cfg["description"]),
                "domain": dom_info,
            }
        return {"matched": False, "score": round(best_score, 3), "action": None, "domain": dom_info}
