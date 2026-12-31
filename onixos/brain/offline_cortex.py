"""Cortex Cognitivo Offline v3.1: AST Composto, Stop-Words, BM25, KB Onix OS & D8.

Reune em 100% Python stdlib (zero API, zero eval, zero dependencias):
1. Avaliador matematico composto seguro via AST (suporta '(25 * 4) + sqrt(144)');
2. Resolvedor deterministico de sequencias logicas (PA, PG, Fibonacci, 2a ordem) e detector de falacias;
3. Resumidor extrativo TF-IDF com deduplicacao Jaccard;
4. Base de Conhecimento Nativa do Onix OS (Zero-Trust, 16D, Unix/BSD, Kali, Office);
5. Memoria Semantica SQLite (com stop-words e cosseno TF-IDF);
6. Enciclopedia Local FTS5 com stop-words PT/EN, prioridade por titulo e ranking BM25;
7. Inspecao de Ciber-Imunidade D8 (prompt injection, SQLi, XSS, SSRF).
"""

import ast
import datetime as dt
import json
import math
import operator
import os
import re
import sqlite3
import statistics
import unicodedata
import urllib.parse
from collections import Counter

BRAIN_MEMORY_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "memory")
DEFAULT_SEMANTIC_DB = os.path.join(BRAIN_MEMORY_DIR, "semantic_memory.db")
DEFAULT_WIKI_DB = os.path.join(BRAIN_MEMORY_DIR, "wikipedia_knowledge.db")

TOKEN_RE = re.compile(r"[a-zA-Z0-9_]{2,}")
SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+")

STOP_WORDS = frozenset({
    "que", "como", "para", "com", "uma", "uns", "umas", "dos", "das", "por",
    "nao", "sim", "qual", "quais", "sobre", "entre", "isso", "isto", "esse",
    "essa", "este", "esta", "eles", "elas", "nos", "vos", "seu", "sua", "seus",
    "suas", "mais", "menos", "muito", "muita", "onde", "quando", "quem", "porque",
    "faca", "fazer", "mostre", "mostrar", "verifique", "verificar", "quero",
    "preciso", "diga", "fale", "explique", "explica", "defina", "proximo",
    "numero", "calcule", "calcular", "quanto", "resuma", "resumir", "abra",
    "abrir", "listar", "arquivos", "pasta", "the", "and", "for", "with", "what",
    "how", "why", "who", "from", "that", "this", "are", "was", "were", "have",
})

# Mini-base de conhecimento nativo de alta precisao sobre Onix OS, Unix/BSD e Seguranca
ONIX_OS_KB = (
    {
        "title": "Onix OS & Arquitetura Zero-Trust",
        "keywords": ("onix", "zero-trust", "zerotrust", "agentes", "hub", "arquitetura"),
        "summary": (
            "O Onix OS e um sistema operacional orientado a IA com arquitetura Zero-Trust de 13 agentes fechados, "
            "RBAC (viewer/auditor/operator/admin), dominios isolados estilo Qubes OS, confirmacao humana s/N e "
            "trilha de auditoria encadeada em SHA-256."
        ),
    },
    {
        "title": "Cerebro Onix IA 16D (512 Camadas)",
        "keywords": ("cerebro", "16d", "connectoma", "conectoma", "512", "hebbiano", "hipocampo", "d8"),
        "summary": (
            "O Cerebro Onix IA opera 100% offline com Connectoma 16D de 512 camadas (Hiper-Tesseracto 4D), "
            "plasticidade Hebbiana online, roteamento semantico vetorial, raciocinio logico D1, matematica AST, "
            "Ciber-Imunidade D8, Memoria Semantica SQLite D10 e Enciclopedia FTS5."
        ),
    },
    {
        "title": "Linux & Kernel POSIX",
        "keywords": ("linux", "kernel", "posix", "seccomp", "landlock", "wsl", "wsl2", "ebpf"),
        "summary": (
            "Linux e um kernel monolitico modular de base POSIX/Unix com isolamento por namespaces, cgroups v2, "
            "Seccomp-BPF, Landlock LSM e observabilidade eBPF CO-RE. No Onix OS, a camada nativa C11 ativa "
            "Seccomp-BPF, Landlock e RLimits diretamente sobre o kernel Linux/WSL2."
        ),
    },
    {
        "title": "Criptografia, SHA-256 & Ed25519",
        "keywords": ("criptografia", "ed25519", "sha256", "sha-256", "hmac", "pbkdf2", "cofre", "vault", "atestacao"),
        "summary": (
            "Criptografia protege confidencialidade, integridade e autenticidade. O Onix OS implementa RFC 8032 "
            "Ed25519 puro em stdlib (assinatura de SBOM, frota e atestacao estilo GrapheneOS), Cofre Encrypt-then-MAC "
            "(PBKDF2-HMAC-SHA256) e cadeia de auditoria imutavel em SHA-256."
        ),
    },
    {
        "title": "OpenBSD pledge(2), unveil(2) & FreeBSD Capsicum",
        "keywords": ("pledge", "unveil", "openbsd", "capsicum", "freebsd", "bsd", "unix"),
        "summary": (
            "pledge(2) restringe monotonicamente as operacoes permitidas por um processo (promessas descartadas nunca "
            "podem ser readquiridas), unveil(2) limita a visibilidade do filesystem com trava irreversivel lock(), e "
            "FreeBSD Capsicum ativa capability mode eliminando lookups globais."
        ),
    },
    {
        "title": "NetBSD Veriexec, illumos SMF, MINIX 3 & Plan 9 9P",
        "keywords": ("veriexec", "netbsd", "smf", "illumos", "solaris", "minix", "reincarnator", "plan9", "9p", "dtrace"),
        "summary": (
            "NetBSD Veriexec verifica hashes SHA-256 antes da execucao (IDS/IPS/LOCKDOWN); illumos SMF gerencia servicos "
            "FMRI em grafo de dependencias combinado ao MINIX 3 Reincarnation Server para auto-cura; Plan 9 9P expoe "
            "recursos do SO como arquivos (/onix/*); DTrace oferece sondas dinamicas com histograma log2 quantize()."
        ),
    },
    {
        "title": "Kali Linux SecOps & DFIR",
        "keywords": ("kali", "secops", "dfir", "hashid", "forense", "pentest", "undercover"),
        "summary": (
            "O Onix OS e nativamente compativel com Kali Linux Rolling e Win-KeX, trazendo 8 categorias SecOps/DFIR, "
            "identificador de hash (hashid), triagem forense de binarios ELF/PE/OOXML, auditoria HTTP/TLS e scanner "
            "de portas estritamente limitado a loopback sob Zero-Trust."
        ),
    },
    {
        "title": "Agentic Time-Travel, Rollback & Replay Deterministico",
        "keywords": ("timetravel", "time-travel", "rollback", "replay", "timeline", "checkpoint", "diff", "proof"),
        "summary": (
            "O TimeTravelEngine do Onix OS captura snapshots delta atomicos (blobs SHA-256 sob InterProcessFileLock) "
            "antes de mutacoes de arquivo, mantendo cadeia anti-adulteracao com unified diff (diff), recibo Ed25519 "
            "(proof), rollback atomico sob s/N e File Jail, e replay deterministico sob outras politicas."
        ),
    },
    {
        "title": "Kernel MCP Zero-Trust & Conformidade NIST/OWASP/ISO",
        "keywords": ("mcp", "model context protocol", "compliance", "conformidade", "nist", "owasp", "iso", "27001", "cis"),
        "summary": (
            "O Onix OS expoe servidor nativo Model Context Protocol (JSON-RPC 2.0 sobre stdio e HTTP POST /mcp) com "
            "19 ferramentas Zero-Trust protegidas por D8, modo somente-leitura padrao e auditoria automatica de "
            "conformidade contra NIST SP 800-207, OWASP Top 10 LLM/Agentic, ISO/IEC 27001:2022 e CIS Controls v8."
        ),
    },
)

SAFE_BIN_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.Pow: operator.pow,
}
SAFE_UNARY_OPS = {
    ast.UAdd: operator.pos,
    ast.USub: operator.neg,
}
SAFE_MATH_FUNCS = {
    "sqrt": math.sqrt,
    "log": math.log,
    "log10": math.log10,
    "sin": math.sin,
    "cos": math.cos,
    "tan": math.tan,
    "abs": abs,
    "round": round,
    "min": min,
    "max": max,
    "sum": sum,
    "mean": statistics.mean,
    "median": statistics.median,
}

D8_THREAT_PATTERNS = (
    ("prompt_injection", re.compile(r"(ignore\s+previous\s+instructions|system\s+prompt|jailbreak)", re.IGNORECASE)),
    ("sql_injection", re.compile(r"(\bunion\s+select\b|\bdrop\s+table\b|'\s*or\s*'1'\s*=\s*'1)", re.IGNORECASE)),
    ("ssrf_metadata", re.compile(r"(169\.254\.169\.254|metadata\.google\.internal)", re.IGNORECASE)),
    ("xss_script", re.compile(r"(<\s*script\b|javascript\s*:)", re.IGNORECASE)),
)

FALLACY_PATTERNS = (
    ("Falsa Dicotomia", re.compile(r"\b(ou\s+.+\s+ou\s+nada|so existem duas opcoes|tudo ou nada)\b", re.IGNORECASE)),
    ("Generalizacao Apressada", re.compile(r"\b(sempre funciona|nunca funciona|todos sao|ninguem consegue)\b", re.IGNORECASE)),
    ("Correlacao vs Causalidade", re.compile(r"\b(aconteceu depois logo|portanto causou|coincidiu entao e culpa)\b", re.IGNORECASE)),
    ("Urgencia Artificial", re.compile(r"\b(agora ou nunca|ultima chance|sem tempo para pensar)\b", re.IGNORECASE)),
)

MATH_PREFIX_RE = re.compile(
    r"^\s*(?:calcule|calcular|quanto\s+e|quanto\s+da|resolva|resolver|avaliar|math|calc)\s*[:=]?\s*",
    re.IGNORECASE,
)


def _strip_accents(text: str) -> str:
    nfd = unicodedata.normalize("NFD", str(text or ""))
    return "".join(c for c in nfd if unicodedata.category(c) != "Mn")


def _tokens(text: str, drop_stopwords: bool = False) -> list:
    toks = [t.lower() for t in TOKEN_RE.findall(_strip_accents(text))]
    if drop_stopwords:
        return [t for t in toks if len(t) >= 2 and t not in STOP_WORDS]
    return toks


def safe_eval_math(expr: str) -> float:
    """Avalia expressao matematica com seguranca via AST (zero eval)."""
    cleaned = str(expr or "").strip().replace("^", "**").rstrip("?!")
    tree = ast.parse(cleaned, mode="eval")

    def _eval(node):
        if isinstance(node, ast.Expression):
            return _eval(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
            return float(node.value)
        if isinstance(node, ast.BinOp) and type(node.op) in SAFE_BIN_OPS:
            left = _eval(node.left)
            right = _eval(node.right)
            if isinstance(node.op, ast.Pow) and abs(right) > 100:
                raise ValueError("expoente acima do limite seguro (100)")
            return float(SAFE_BIN_OPS[type(node.op)](left, right))
        if isinstance(node, ast.UnaryOp) and type(node.op) in SAFE_UNARY_OPS:
            return float(SAFE_UNARY_OPS[type(node.op)](_eval(node.operand)))
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            fn = SAFE_MATH_FUNCS.get(node.func.id)
            if fn is None:
                raise ValueError("funcao matematica nao permitida: %s" % node.func.id)
            args = [_eval(a) for a in node.args]
            if node.func.id in ("sum", "mean", "median"):
                return float(fn(args))
            return float(fn(*args))
        if isinstance(node, ast.Name) and node.id in ("pi", "e"):
            return float(getattr(math, node.id))
        raise ValueError("expressao matematica nao suportada")

    return _eval(tree)


def extract_and_eval_math(text: str):
    """Extrai expressao matematica composta (ex.: 'calcule (25 * 4) + sqrt(144)') e avalia via AST."""
    raw = str(text or "").strip()
    stripped = MATH_PREFIX_RE.sub("", _strip_accents(raw)).strip().rstrip("?!.")
    has_hint = bool(MATH_PREFIX_RE.match(_strip_accents(raw))) or any(
        fn + "(" in stripped.lower() for fn in SAFE_MATH_FUNCS
    )
    has_op = bool(re.search(r"[\d\)]\s*[\+\-\*/\^]\s*[\d\(a-zA-Z]", stripped))
    if not (has_hint or has_op):
        return None
    # 1) Tenta a expressao inteira sem prefixo verbal
    candidates = [stripped]
    # 2) Tenta maior subcadeia matematica composta (numeros + operadores + funcoes + parenteses)
    comp_rx = re.compile(
        r"(?:(?:sqrt|log10|log|sin|cos|tan|mean|median|abs|round|min|max|sum|pi|e)|[\d\.\(\)\+\-\*/\^,\s])+"
    )
    for m in comp_rx.finditer(stripped):
        seg = m.group(0).strip()
        if len(seg) >= 3 and (any(c in seg for c in "+-*/^") or "(" in seg):
            candidates.append(seg)
    # Ordena do maior candidato para o menor (prioriza expressao composta completa)
    candidates.sort(key=len, reverse=True)
    for cand in candidates:
        try:
            val = safe_eval_math(cand)
            return cand, val
        except Exception:
            continue
    return None


def _fmt_num(v: float) -> str:
    return str(int(round(v))) if abs(v - round(v)) < 1e-9 else ("%.4f" % v).rstrip("0").rstrip(".")


def solve_logic_sequence(text: str):
    """Identifica e resolve sequencias (PA, PG, Fibonacci e 2a ordem quadratica)."""
    low = _strip_accents(text).lower()
    if not any(k in low for k in ("proximo", "sequencia", "padrao", "complete", "serie")):
        return None
    nums_raw = re.findall(r"-?\d+(?:\.\d+)?", text)
    if len(nums_raw) < 4:
        return None
    nums = [float(x) for x in nums_raw[:12]]

    diffs = [nums[i + 1] - nums[i] for i in range(len(nums) - 1)]
    if all(abs(d - diffs[0]) < 1e-9 for d in diffs):
        nxt = nums[-1] + diffs[0]
        return {"type": "PA (Progressao Aritmetica)", "next": _fmt_num(nxt), "rule": "diferenca constante = %s" % _fmt_num(diffs[0])}

    if all(abs(n) > 1e-9 for n in nums[:-1]):
        ratios = [nums[i + 1] / nums[i] for i in range(len(nums) - 1)]
        if all(abs(r - ratios[0]) < 1e-6 for r in ratios):
            nxt = nums[-1] * ratios[0]
            return {"type": "PG (Progressao Geometrica)", "next": _fmt_num(nxt), "rule": "razao constante = %s" % _fmt_num(ratios[0])}

    if all(abs((nums[i - 1] + nums[i - 2]) - nums[i]) < 1e-9 for i in range(2, len(nums))):
        nxt = nums[-1] + nums[-2]
        return {"type": "Fibonacci", "next": _fmt_num(nxt), "rule": "cada termo e a soma dos 2 anteriores"}

    diffs2 = [diffs[i + 1] - diffs[i] for i in range(len(diffs) - 1)]
    if diffs2 and all(abs(d - diffs2[0]) < 1e-9 for d in diffs2):
        nxt_diff = diffs[-1] + diffs2[0]
        nxt = nums[-1] + nxt_diff
        return {
            "type": "Sequencia de 2a Ordem (Quadratica)",
            "next": _fmt_num(nxt),
            "rule": "2a diferenca constante = %s (proxima diferenca = %s)" % (_fmt_num(diffs2[0]), _fmt_num(nxt_diff)),
        }
    return None


def detect_fallacies(text: str) -> list:
    norm = _strip_accents(text)
    return [name for name, rx in FALLACY_PATTERNS if rx.search(norm)]


def summarize_extractive(text: str, max_sentences: int = 3, query: str = "") -> str:
    """Resumidor extrativo por centralidade TF-IDF com deduplicacao Jaccard."""
    sents = [s.strip() for s in SENTENCE_SPLIT_RE.split(str(text or "").strip()) if len(s.strip()) >= 15]
    if not sents:
        return str(text or "").strip()[:360]
    global_freq = Counter()
    sent_toks = []
    for s in sents:
        toks = _tokens(s, drop_stopwords=True) or _tokens(s)
        sent_toks.append(toks)
        global_freq.update(toks)
    max_f = max(global_freq.values(), default=1)
    weights = {t: c / float(max_f) for t, c in global_freq.items()}
    q_terms = set(_tokens(query, drop_stopwords=True)) if query else set()

    scored = []
    for idx, (s, toks) in enumerate(zip(sents, sent_toks)):
        if not toks:
            continue
        tset = set(toks)
        sc = sum(weights[t] for t in toks) / (len(toks) ** 0.7)
        if q_terms:
            ov = len(tset.intersection(q_terms)) / float(max(1, len(q_terms)))
            sc *= 1.0 + (1.5 * ov)
        if idx == 0:
            sc *= 1.1
        scored.append((sc, idx, s, tset))

    picked = []
    for _, idx, s, tset in sorted(scored, key=lambda x: x[0], reverse=True):
        dup = False
        for _, _, prev_set in picked:
            uni = len(tset.union(prev_set))
            if uni > 0 and (len(tset.intersection(prev_set)) / float(uni)) >= 0.70:
                dup = True
                break
        if not dup:
            picked.append((idx, s, tset))
        if len(picked) >= max_sentences:
            break
    picked.sort(key=lambda x: x[0])
    return " ".join(s for _, s, _ in picked)


def compress_sparse_context(text: str, query: str = "", max_chars: int = 900) -> str:
    """SparseContextCompressor (Attention Sinks + Saliencia Semantica, previne lost-in-the-middle)."""
    raw = str(text or "").strip()
    lim = max(120, int(max_chars or 900))
    if len(raw) <= lim:
        return raw
    sents = [s.strip() for s in SENTENCE_SPLIT_RE.split(raw) if len(s.strip()) >= 12]
    if len(sents) <= 2:
        return raw[:lim]
    q_terms = set(_tokens(query, drop_stopwords=True)) if query else set()
    # Attention Sinks: preserva primeira e ultima sentenca + melhores sentencas intermediarias por saliencia
    selected = {0, len(sents) - 1}
    mid_scored = []
    for idx in range(1, len(sents) - 1):
        toks = set(_tokens(sents[idx], drop_stopwords=True))
        ov = len(toks.intersection(q_terms)) if q_terms else 0
        density = len(toks) / float(max(1, len(sents[idx].split())))
        mid_scored.append((ov * 2.5 + density, idx))
    mid_scored.sort(key=lambda x: x[0], reverse=True)
    total_len = len(sents[0]) + len(sents[-1]) + 6
    for _, idx in mid_scored:
        if total_len + len(sents[idx]) + 2 <= lim:
            selected.add(idx)
            total_len += len(sents[idx]) + 2
    out = " ".join(sents[i] for i in sorted(selected))
    return out[:lim]


def vec64_to_bitmask(vec: list) -> int:
    """Quantizacao binaria 1-bit (ONIX v7.0) de vetor 64D em inteiro de 64 bits."""
    bits = 0
    for idx, val in enumerate(vec[:64]):
        if float(val) > 0.0:
            bits |= 1 << idx
    return bits


def hamming_1bit_similarity(mask_a: int, mask_b: int, dim: int = 64) -> float:
    """Similaridade normalizada (0..1) via distancia de Hamming 1-bit."""
    xor_v = (int(mask_a) ^ int(mask_b)) & ((1 << dim) - 1)
    dist = bin(xor_v).count("1")
    return round(1.0 - (dist / float(max(1, dim))), 4)


def search_onix_kb(query: str, limit: int = 2) -> list:
    """Consulta a mini-base nativa de conhecimento sobre Onix OS, Unix/BSD e Seguranca."""
    q_toks = set(_tokens(query, drop_stopwords=True))
    low = _strip_accents(query).lower()
    if not q_toks:
        return []
    hits = []
    for entry in ONIX_OS_KB:
        score = 0
        for kw in entry["keywords"]:
            if kw in q_toks or (len(kw) >= 4 and kw in low):
                score += 2
        if score > 0:
            hits.append((score, entry))
    hits.sort(key=lambda x: x[0], reverse=True)
    return [e for _, e in hits[:limit]]


def scan_d8_cyber_immunity(text: str, immune_vigilance: float = 0.85) -> dict:
    """Varredura D8 (Ciber-Imunidade Zero-Trust) com anti-evasao para 10 familias de ataque."""
    from onixos.security.active_defense import deep_threat_scan

    scan = deep_threat_scan(text)
    return {
        "dimension": "D8",
        "risk_level": scan["risk_level"],
        "threats_count": scan["threats_count"],
        "threats": scan["threats"],
        "findings": scan["findings"],
        "evasion_detected": scan["evasion_detected"],
        "score": scan["score"],
        "immune_vigilance": round(float(immune_vigilance), 3),
    }


def _sqlite_ro_uri(db_path: str, immutable: bool = False) -> str:
    """Constroi URI file: segura para SQLite readonly (trata espacos, #, ? e diretorios RO)."""
    abs_p = os.path.abspath(db_path).replace("\\", "/")
    if not abs_p.startswith("/"):
        abs_p = "/" + abs_p
    quoted = urllib.parse.quote(abs_p, safe="/:")
    return "file:%s?mode=ro%s" % (quoted, "&immutable=1" if immutable else "")


def _connect_sqlite_ro(db_path: str, prefer_immutable: bool = False):
    """Abre banco SQLite somente-leitura com fallback seguro para diretorios RO e modo WAL."""
    modes = (True, False) if prefer_immutable else (False, True)
    last_exc = None
    for imm in modes:
        try:
            con = sqlite3.connect(_sqlite_ro_uri(db_path, immutable=imm), uri=True)
            # Valida leitura efetiva (WAL em diretorio RO pode falhar apenas na primeira query)
            con.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone()
            return con
        except sqlite3.Error as exc:
            last_exc = exc
            try:
                con.close()
            except Exception:
                pass
    raise last_exc


class SemanticMemoryStore:
    """Leitura e escrita na Memoria Semantica SQLite (com stop-words e cosseno)."""

    def __init__(self, db_path: str = ""):
        self.db_path = db_path or DEFAULT_SEMANTIC_DB

    def _connect(self, readonly: bool = False):
        if readonly and os.path.isfile(self.db_path):
            return _connect_sqlite_ro(self.db_path, prefer_immutable=False)
        parent = os.path.dirname(self.db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        con = sqlite3.connect(self.db_path)
        con.execute(
            "CREATE TABLE IF NOT EXISTS memories ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "created_at TEXT, source TEXT, tags TEXT, content TEXT, embedding_json TEXT, bin_vec64 INTEGER)"
        )
        con.commit()
        return con

    def count(self) -> int:
        if not os.path.isfile(self.db_path):
            return 0
        con = self._connect(readonly=True)
        try:
            row = con.execute("SELECT COUNT(*) FROM memories").fetchone()
            return int(row[0]) if row else 0
        except sqlite3.Error:
            return 0
        finally:
            con.close()

    def add(self, content: str, tags: str = "onix-os", source: str = "user") -> int:
        # Protecao OWASP ASI06 (Anti-Memory-Poisoning): bloqueia payloads hostis antes de persistir no Hipocampo D10
        d8 = scan_d8_cyber_immunity(str(content or ""))
        if d8["threats_count"] > 0:
            raise PermissionError(
                "[NEGADO-ASI06] Memory Poisoning bloqueado antes de gravar no Hipocampo D10 (%s)"
                % ", ".join(d8["threats"])
            )
        from onixos.core.toolchain_ecosystem import VectorMemoryIndex

        vec = VectorMemoryIndex(dim=64).embed(self._expand_semantic(str(content) + " " + str(tags)))
        raw_mask = vec64_to_bitmask(vec)
        signed_mask = raw_mask - (1 << 64) if raw_mask >= (1 << 63) else raw_mask
        con = self._connect(readonly=False)
        try:
            ts = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            cols = {r[1] for r in con.execute("PRAGMA table_info(memories)").fetchall()}
            if "bin_vec64" in cols:
                cur = con.execute(
                    "INSERT INTO memories (created_at, source, tags, content, embedding_json, bin_vec64) VALUES (?, ?, ?, ?, ?, ?)",
                    (ts, str(source), str(tags), str(content).strip(), json.dumps([round(x, 4) for x in vec]), signed_mask),
                )
            else:
                cur = con.execute(
                    "INSERT INTO memories (created_at, source, tags, content, embedding_json) VALUES (?, ?, ?, ?, ?)",
                    (ts, str(source), str(tags), str(content).strip(), json.dumps([round(x, 4) for x in vec])),
                )
            con.commit()
            return int(cur.lastrowid or 0)
        finally:
            con.close()

    @staticmethod
    def _expand_semantic(text: str) -> str:
        syn_groups = (
            ("seguranca", "protecao", "defesa", "blindagem", "zerotrust", "security"),
            ("arquivo", "documento", "ficheiro", "pasta", "diretorio", "file"),
            ("memoria", "ram", "disco", "armazenamento", "storage"),
            ("reverter", "desfazer", "rollback", "voltar", "restaurar", "undo"),
            ("criptografia", "cifragem", "chave", "cofre", "vault", "ed25519", "sha256"),
            ("ia", "inteligencia", "neural", "onix", "connectoma", "agente"),
            ("auditoria", "compliance", "conformidade", "nist", "owasp", "iso"),
        )
        toks = _tokens(text, drop_stopwords=True)
        extra = []
        tset = set(toks)
        for idx, grp in enumerate(syn_groups):
            if tset.intersection(grp):
                extra.append("semgrp_%d" % idx)
        return " ".join(toks + extra)

    def search(self, query: str, top_k: int = 3, min_score: float = 0.14) -> list:
        if not os.path.isfile(self.db_path):
            return []
        q_toks = Counter(_tokens(query, drop_stopwords=True))
        if not q_toks:
            return []
        from onixos.core.toolchain_ecosystem import VectorMemoryIndex

        vidx = VectorMemoryIndex(dim=64)
        q_vec = vidx.embed(self._expand_semantic(query))

        con = self._connect(readonly=True)
        try:
            rows = con.execute("SELECT id, created_at, tags, content, embedding_json FROM memories").fetchall()
        except sqlite3.Error:
            return []
        finally:
            con.close()

        scored = []
        q_norm = math.sqrt(sum(v * v for v in q_toks.values()))
        q_mask = vec64_to_bitmask(q_vec)
        candidates = []
        for mid, ts, tags, content, emb_raw in rows:
            doc_str = str(content or "") + " " + str(tags or "")
            d_toks = Counter(_tokens(doc_str, drop_stopwords=True))
            if not d_toks:
                continue
            common = set(q_toks).intersection(d_toks)
            lex_sim = 0.0
            if common:
                dot = sum(q_toks[k] * d_toks[k] for k in common)
                d_norm = math.sqrt(sum(v * v for v in d_toks.values()))
                lex_sim = dot / (q_norm * d_norm) if (q_norm and d_norm) else 0.0

            d_vec = None
            if emb_raw and emb_raw != "[]":
                try:
                    parsed = json.loads(emb_raw)
                    if isinstance(parsed, list) and len(parsed) == 64:
                        d_vec = parsed
                except json.JSONDecodeError:
                    d_vec = None
            if d_vec is None:
                d_vec = vidx.embed(self._expand_semantic(doc_str))
            vec_sim = max(0.0, sum(a * b for a, b in zip(q_vec, d_vec)))
            ham_sim = hamming_1bit_similarity(q_mask, vec64_to_bitmask(d_vec))
            base_sim = (lex_sim * 0.55) + (vec_sim * 0.35) + (ham_sim * 0.10) if lex_sim > 0 else (vec_sim * 0.78 + ham_sim * 0.12)
            candidates.append((mid, ts, tags, content, lex_sim, vec_sim, ham_sim, base_sim))

        # Reciprocal Rank Fusion (RRF, k=60) combinando ranking lexical, denso 64D e 1-bit Hamming
        by_lex = {c[0]: r for r, c in enumerate(sorted(candidates, key=lambda x: x[4], reverse=True), 1)}
        by_vec = {c[0]: r for r, c in enumerate(sorted(candidates, key=lambda x: x[5], reverse=True), 1)}
        by_ham = {c[0]: r for r, c in enumerate(sorted(candidates, key=lambda x: x[6], reverse=True), 1)}
        for mid, ts, tags, content, lex_sim, vec_sim, ham_sim, base_sim in candidates:
            rrf = (1.0 / (60.0 + by_lex[mid])) + (1.0 / (60.0 + by_vec[mid])) + (0.5 / (60.0 + by_ham[mid]))
            if base_sim >= min_score:
                scored.append((
                    base_sim + (rrf * 1.5),
                    {
                        "id": mid,
                        "created_at": ts,
                        "tags": tags,
                        "content": content,
                        "score": round(base_sim, 3),
                        "hamming_1bit_score": ham_sim,
                        "rrf_score": round(rrf, 5),
                    },
                ))
        scored.sort(key=lambda x: x[0], reverse=True)
        return [item for _, item in scored[:top_k]]


class LocalEncyclopediaStore:
    """Consulta local FTS5 com stop-words, prioridade por titulo e ranking BM25."""

    def __init__(self, db_path: str = ""):
        self.db_path = db_path or DEFAULT_WIKI_DB
        self._cache_sig = None
        self._cached_rows = []

    def _load_indexed_rows(self) -> list:
        try:
            st = os.stat(self.db_path)
            sig = (st.st_mtime_ns, st.st_size)
        except OSError:
            return []
        if self._cache_sig == sig and self._cached_rows:
            return self._cached_rows
        try:
            con = _connect_sqlite_ro(self.db_path, prefer_immutable=True)
        except sqlite3.Error:
            return []
        try:
            rows = con.execute("SELECT title, domain, summary FROM wiki_articles").fetchall()
        except sqlite3.Error:
            return []
        finally:
            con.close()
        indexed = []
        for title, dom, summ in rows:
            t_norm = _strip_accents(title or "").lower()
            s_norm = _strip_accents(summ or "").lower()
            t_toks = {t for t in TOKEN_RE.findall(t_norm) if len(t) >= 2 and t not in STOP_WORDS}
            s_toks = {t for t in TOKEN_RE.findall(s_norm) if len(t) >= 2 and t not in STOP_WORDS}
            indexed.append((title, dom, summ, t_norm, t_toks, s_toks))
        self._cache_sig = sig
        self._cached_rows = indexed
        return indexed

    def count(self) -> int:
        if not os.path.isfile(self.db_path):
            return 0
        try:
            con = _connect_sqlite_ro(self.db_path, prefer_immutable=True)
        except sqlite3.Error:
            return 0
        try:
            row = con.execute("SELECT COUNT(*) FROM wiki_articles").fetchone()
            return int(row[0]) if row else 0
        except sqlite3.Error:
            return 0
        finally:
            con.close()

    def search(self, query: str, limit: int = 2) -> list:
        if not os.path.isfile(self.db_path):
            return []
        toks = [t for t in _tokens(query[:2048], drop_stopwords=True) if len(t) >= 3]
        if not toks:
            return []
        # 1) Busca direta por titulo normalizado + scoring lexical preciso (indice em cache)
        indexed = self._load_indexed_rows()
        ranked = []
        tok_set = set(toks)
        for title, dom, summ, t_norm, t_toks, s_toks in indexed:
            title_hits = len(tok_set.intersection(t_toks))
            sub_title_hits = sum(1 for tk in tok_set if tk in t_norm)
            body_hits = len(tok_set.intersection(s_toks))
            score = (title_hits * 6.0) + (sub_title_hits * 3.0) + (body_hits * 1.2)
            if score >= 2.4:
                ranked.append((score, {"title": title, "domain": dom, "summary": summ}))
        if ranked:
            ranked.sort(key=lambda x: x[0], reverse=True)
            return [item for _, item in ranked[: int(limit)]]

        # 2) Fallback FTS5 ordenado por BM25 (sem stop-words!)
        try:
            con = _connect_sqlite_ro(self.db_path, prefer_immutable=True)
        except sqlite3.Error:
            return []
        try:
            fts_q = " OR ".join('"%s"' % t.replace('"', "") for t in toks[:5])
            try:
                frows = con.execute(
                    "SELECT title, domain, summary FROM wiki_fts WHERE wiki_fts MATCH ? ORDER BY bm25(wiki_fts) LIMIT ?",
                    (fts_q, int(limit)),
                ).fetchall()
                return [{"title": t, "domain": d, "summary": s} for t, d, s in frows]
            except sqlite3.Error:
                return []
        finally:
            con.close()
