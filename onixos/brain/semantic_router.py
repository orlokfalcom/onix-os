"""Roteador Semantico Vetorial + NER Local (Onix IA v6.0+ / Onix OS v3.1).

Combina:
1. Extracao deterministica de entidades (NER local): hashes (MD5/SHA/bcrypt/JWT),
   apelidos de aplicativos ('bloco de notas' -> notepad), caminhos de pasta
   ('listar arquivos da pasta docs' -> files.list('docs')) e filtros BFS;
2. Classificacao vetorial IDF-cosseno (unigramas + bigramas + trigramas, < 1 ms)
   mapeando linguagem natural em Intent/Action seguros para os 13 agentes fechados.
"""

import math
import re
import unicodedata
from collections import Counter

from onixos.core.intent import Action

APP_ALIASES = {
    "bloco de notas": "notepad",
    "notas": "notepad",
    "notepad": "notepad",
    "calculadora": "calc",
    "calc": "calc",
    "explorador": "explorer",
    "terminal": "cmd",
}

HASH_TOKEN_RE = re.compile(
    r"(\$(?:2[aby]|argon2(?:id|i|d)|y|6|5)\$[^\s]+|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b|\b[0-9a-fA-F]{32,128}\b)"
)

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
            "qual a saude do sistema e diagnostico medico",
        ),
    },
    "hub_status": {
        "agent": "system",
        "verb": "hub_status",
        "args": {"fmt": "text"},
        "description": "consultar Hub Unificado v3.1 (8 subsistemas)",
        "examples": (
            "mostrar hub unificado e status integrado de todos os subsistemas do onix",
            "como esta a integracao completa do ecossistema onix os",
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
    "timeline_view": {
        "agent": "system",
        "verb": "timeline",
        "args": {"limit": 12},
        "description": "consultar linha do tempo Time-Travel e checkpoints",
        "examples": (
            "mostrar linha do tempo time travel e historico de checkpoints reversiveis",
            "ver passos gravados na timeline para rollback ou replay",
        ),
    },
    "mcp_status": {
        "agent": "system",
        "verb": "mcp_status",
        "args": {},
        "description": "consultar Servidor e Sandbox MCP Zero-Trust",
        "examples": (
            "mostrar status do servidor mcp model context protocol e ferramentas expostas",
            "como conectar claude cursor ou vscode ao kernel mcp do onix",
        ),
    },
    "compliance_audit": {
        "agent": "defense",
        "verb": "compliance_audit",
        "args": {"fmt": "text"},
        "description": "executar auditoria de conformidade NIST/OWASP/ISO27001/CIS",
        "examples": (
            "executar auditoria de conformidade compliance nist owasp iso 27001 e cis",
            "qual o score de compliance e conformidade corporativa do onix os",
        ),
    },
}


def normalize_text(text: str) -> str:
    nfd = unicodedata.normalize("NFD", str(text or "").lower())
    clean = "".join(c for c in nfd if unicodedata.category(c) != "Mn")
    return re.sub(r"[^a-z0-9\s/._$-]", " ", clean).strip()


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
    """Classificador vetorial IDF-cosseno + NER local para roteamento NL -> Action."""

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

    def extract_entity_action(self, text: str):
        """Extrai acoes com argumentos reais de frases naturais (NER local deterministico)."""
        low = normalize_text(text)

        # 1) Identificacao de hash (MD5/SHA/bcrypt/Argon2/JWT)
        if any(k in low for k in ("hash", "identifique", "identificar", "jwt", "md5", "sha")):
            m_hash = HASH_TOKEN_RE.search(str(text or ""))
            if m_hash:
                sample = m_hash.group(1)
                return {
                    "matched": True,
                    "intent_id": "ner_hash_id",
                    "score": 0.96,
                    "action": Action("secops", "hash_id", {"sample": sample}, description="identificar hash (NER)"),
                }

        # 2) Abrir aplicativo por apelido natural ('abra o bloco de notas', 'abrir calculadora')
        if re.search(r"\b(abra|abrir|inicie|iniciar|rode)\b", low):
            for alias, app_id in APP_ALIASES.items():
                if alias in low:
                    return {
                        "matched": True,
                        "intent_id": "ner_open_app",
                        "score": 0.95,
                        "action": Action("apps", "open", {"app": app_id}, description="abrir %s" % app_id),
                    }

        # 3) Listar arquivos de uma pasta natural ('listar arquivos da pasta docs')
        m_dir = re.search(
            r"\b(?:listar|liste|mostrar|mostre)\s+(?:os\s+)?(?:arquivos|conteudo)?\s*(?:da\s+pasta|na\s+pasta|de|em)\s+([a-zA-Z0-9_./\\-]+)",
            low,
        )
        if m_dir:
            target = m_dir.group(1).strip()
            return {
                "matched": True,
                "intent_id": "ner_list_dir",
                "score": 0.94,
                "action": Action("files", "list", {"path": target}, description="listar %s" % target),
            }

        # 4) Busca estruturada BFS Haiku ('buscar arquivos python')
        if re.search(r"\b(buscar|procurar|encontrar)\s+arquivos\s+(python|py|markdown|md|json|shell|sh)\b", low):
            ext_map = {"python": "py", "py": "py", "markdown": "md", "md": "md", "json": "json", "shell": "sh", "sh": "sh"}
            m_ext = re.search(r"\b(python|py|markdown|md|json|shell|sh)\b", low)
            ext = ext_map[m_ext.group(1)]
            return {
                "matched": True,
                "intent_id": "ner_bfs_meta",
                "score": 0.92,
                "action": Action("files", "meta_query", {"expr": "ext=%s" % ext, "path": "."}, description="buscar-meta ext=%s" % ext),
            }

        # 5) Triagem forense DFIR natural ('triagem forense <arq>' ou 'analisar arquivo <arq>')
        m_tri = re.search(r"\b(?:triagem\s+forense|analisar\s+arquivo|inspecionar\s+arquivo)\s+(?:de\s+|em\s+)?([a-zA-Z0-9_./\\-]+)", low)
        if m_tri:
            fp = m_tri.group(1).strip()
            return {
                "matched": True,
                "intent_id": "ner_dfir_triage",
                "score": 0.93,
                "action": Action("secops", "file_triage", {"path": fp}, description="triagem DFIR %s" % fp),
            }

        # 6) Auditoria TLS/SSL natural ('verificar certificado tls de example.com')
        m_tls = re.search(r"\b(?:tls|ssl|certificado)\b.*?\b(?:de|em|para)\s+([a-z0-9][a-z0-9.-]+\.[a-z]{2,})\b", low)
        if m_tls:
            host = m_tls.group(1).strip()
            return {
                "matched": True,
                "intent_id": "ner_tls_audit",
                "score": 0.93,
                "action": Action("secops", "tls_audit", {"host": host, "port": 443}, description="auditar TLS %s" % host),
            }

        # 7) Auditoria HTTP natural ('auditar cabecalhos http de http://127.0.0.1:8787')
        m_http = re.search(r"\b(?:http|cabecalhos)\b.*?(https?://[^\s]+)", str(text or ""), re.IGNORECASE)
        if m_http:
            url = m_http.group(1).strip()
            return {
                "matched": True,
                "intent_id": "ner_http_audit",
                "score": 0.93,
                "action": Action("secops", "http_audit", {"url": url}, description="auditar HTTP %s" % url),
            }

        # 8) Ler arquivo natural ('ler o arquivo README.md')
        m_rd = re.search(r"\b(?:ler|leia|mostrar)\s+(?:o\s+)?arquivo\s+([a-zA-Z0-9_./\\-]+)", str(text or ""), re.IGNORECASE)
        if m_rd:
            fp = m_rd.group(1).strip()
            return {
                "matched": True,
                "intent_id": "ner_read_file",
                "score": 0.92,
                "action": Action("files", "read", {"path": fp}, description="ler %s" % fp),
            }

        # 9) Time-Travel NER ('desfazer step-0001', 'diff step-0001', 'prova step-0001', 'replay step-0001 untrusted')
        m_step = re.search(r"\b(step-\d{1,6})\b", low)
        if m_step:
            sid = m_step.group(1)
            if any(k in low for k in ("desfazer", "reverter", "rollback", "voltar")):
                return {
                    "matched": True,
                    "intent_id": "ner_time_rollback",
                    "score": 0.95,
                    "action": Action("system", "time_rollback", {"step_id": sid}, description="rollback %s" % sid),
                }
            if any(k in low for k in ("diff", "diferenca", "mudanca", "alteracao")):
                return {
                    "matched": True,
                    "intent_id": "ner_time_diff",
                    "score": 0.95,
                    "action": Action("system", "time_diff", {"step_id": sid}, description="diff %s" % sid),
                }
            if any(k in low for k in ("prova", "proof", "recibo", "ed25519", "assinar")):
                return {
                    "matched": True,
                    "intent_id": "ner_time_proof",
                    "score": 0.95,
                    "action": Action("system", "time_proof", {"step_id": sid}, description="proof %s" % sid),
                }
            if any(k in low for k in ("replay", "reexecutar", "simular")):
                dom_m = re.search(r"\b(work|vault|untrusted|soc|gaming)\b", low)
                dom_v = dom_m.group(1) if dom_m else ""
                return {
                    "matched": True,
                    "intent_id": "ner_time_replay",
                    "score": 0.94,
                    "action": Action("system", "time_replay", {"step_id": sid, "domain": dom_v}, description="replay %s" % sid),
                }
        return None

    def route_to_action(self, text: str, min_score: float = 0.24) -> dict:
        """Retorna a melhor Action Zero-Trust (NER local primeiro, depois cosseno IDF)."""
        dom_info = self.classify_domain(text)
        ner_hit = self.extract_entity_action(text)
        if ner_hit is not None:
            ner_hit["domain"] = dom_info
            return ner_hit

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
