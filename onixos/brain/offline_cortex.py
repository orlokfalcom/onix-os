"""Cortex Cognitivo Offline, Raciocinio, Memoria SQLite & D8 (importado do Onix IA v6.0).

Reune em 100% Python stdlib (zero API, zero eval, zero dependencias):
1. Avaliador matematico seguro via AST;
2. Resolvedor deterministico de sequencias logicas (PA, PG, Fibonacci, 2a ordem) e detector de falacias;
3. Resumidor extrativo TF-IDF com deduplicacao Jaccard;
4. Memoria Semantica SQLite (conectada ao `semantic_memory.db` real do Onix IA);
5. Enciclopedia Local FTS5 (conectada ao `wikipedia_knowledge.db` real do Onix IA);
6. Inspecao de Ciber-Imunidade D8 (prompt injection, SQLi, XSS, SSRF).
"""

import ast
import datetime as dt
import math
import operator
import os
import re
import sqlite3
import statistics
import unicodedata
from collections import Counter

BRAIN_MEMORY_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "memory")
DEFAULT_SEMANTIC_DB = os.path.join(BRAIN_MEMORY_DIR, "semantic_memory.db")
DEFAULT_WIKI_DB = os.path.join(BRAIN_MEMORY_DIR, "wikipedia_knowledge.db")

TOKEN_RE = re.compile(r"[a-zA-Z0-9_]{2,}")
SENTENCE_SPLIT_RE = re.compile(r"(?<=[.!?])\s+|\n+")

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


def _strip_accents(text: str) -> str:
    nfd = unicodedata.normalize("NFD", str(text or ""))
    return "".join(c for c in nfd if unicodedata.category(c) != "Mn")


def _tokens(text: str) -> list:
    return [t.lower() for t in TOKEN_RE.findall(_strip_accents(text))]


def safe_eval_math(expr: str) -> float:
    """Avalia expressao matematica com seguranca via AST (zero eval)."""
    cleaned = str(expr or "").strip().replace("^", "**")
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
    sents = [s.strip() for s in SENTENCE_SPLIT_RE.split(str(text or "").strip()) if len(s.strip()) >= 20]
    if not sents:
        return str(text or "").strip()[:360]
    global_freq = Counter()
    sent_toks = []
    for s in sents:
        toks = _tokens(s)
        sent_toks.append(toks)
        global_freq.update(toks)
    max_f = max(global_freq.values(), default=1)
    weights = {t: c / float(max_f) for t, c in global_freq.items()}
    q_terms = set(_tokens(query)) if query else set()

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


def scan_d8_cyber_immunity(text: str, immune_vigilance: float = 0.85) -> dict:
    """Varredura D8 (Ciber-Imunidade Zero-Trust) contra prompt injection, SQLi, XSS e SSRF."""
    threats = [name for name, rx in D8_THREAT_PATTERNS if rx.search(str(text or ""))]
    risk = "CRITICO" if len(threats) >= 2 else ("ALTO" if threats else "BAIXO")
    return {
        "dimension": "D8",
        "risk_level": risk,
        "threats_count": len(threats),
        "threats": threats,
        "immune_vigilance": round(float(immune_vigilance), 3),
    }


class SemanticMemoryStore:
    """Leitura e escrita na Memoria Semantica SQLite (compativel com Onix IA)."""

    def __init__(self, db_path: str = ""):
        self.db_path = db_path or DEFAULT_SEMANTIC_DB

    def _connect(self, readonly: bool = False):
        if readonly and os.path.isfile(self.db_path):
            con = sqlite3.connect("file:%s?mode=ro" % self.db_path, uri=True)
            return con
        parent = os.path.dirname(self.db_path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        con = sqlite3.connect(self.db_path)
        con.execute(
            "CREATE TABLE IF NOT EXISTS memories ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "created_at TEXT, source TEXT, tags TEXT, content TEXT, embedding_json TEXT)"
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
        con = self._connect(readonly=False)
        try:
            ts = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            cur = con.execute(
                "INSERT INTO memories (created_at, source, tags, content, embedding_json) VALUES (?, ?, ?, ?, ?)",
                (ts, str(source), str(tags), str(content).strip(), "[]"),
            )
            con.commit()
            return int(cur.lastrowid or 0)
        finally:
            con.close()

    def search(self, query: str, top_k: int = 3) -> list:
        if not os.path.isfile(self.db_path):
            return []
        q_toks = Counter(_tokens(query))
        if not q_toks:
            return []
        con = self._connect(readonly=True)
        try:
            rows = con.execute("SELECT id, created_at, tags, content FROM memories").fetchall()
        except sqlite3.Error:
            return []
        finally:
            con.close()

        scored = []
        q_norm = math.sqrt(sum(v * v for v in q_toks.values()))
        for mid, ts, tags, content in rows:
            d_toks = Counter(_tokens(str(content or "") + " " + str(tags or "")))
            if not d_toks:
                continue
            common = set(q_toks).intersection(d_toks)
            if not common:
                continue
            dot = sum(q_toks[k] * d_toks[k] for k in common)
            d_norm = math.sqrt(sum(v * v for v in d_toks.values()))
            sim = dot / (q_norm * d_norm) if (q_norm and d_norm) else 0.0
            if sim > 0.05:
                scored.append((sim, {"id": mid, "created_at": ts, "tags": tags, "content": content, "score": round(sim, 3)}))
        scored.sort(key=lambda x: x[0], reverse=True)
        return [item for _, item in scored[:top_k]]


class LocalEncyclopediaStore:
    """Consulta local FTS5 na base enciclopedica importada do Onix IA."""

    def __init__(self, db_path: str = ""):
        self.db_path = db_path or DEFAULT_WIKI_DB

    def count(self) -> int:
        if not os.path.isfile(self.db_path):
            return 0
        con = sqlite3.connect("file:%s?mode=ro" % self.db_path, uri=True)
        try:
            row = con.execute("SELECT COUNT(*) FROM wiki_articles").fetchone()
            return int(row[0]) if row else 0
        except sqlite3.Error:
            return 0
        finally:
            con.close()

    def search(self, query: str, limit: int = 3) -> list:
        if not os.path.isfile(self.db_path):
            return []
        toks = [t for t in _tokens(query) if len(t) >= 3]
        if not toks:
            return []
        con = sqlite3.connect("file:%s?mode=ro" % self.db_path, uri=True)
        try:
            hits = []
            fts_q = " OR ".join('"%s"' % t.replace('"', "") for t in toks[:6])
            try:
                rows = con.execute(
                    "SELECT title, domain, summary FROM wiki_fts WHERE wiki_fts MATCH ? LIMIT ?",
                    (fts_q, int(limit)),
                ).fetchall()
                for title, dom, summ in rows:
                    hits.append({"title": title, "domain": dom, "summary": summ})
            except sqlite3.Error:
                pass
            if not hits:
                like_p = "%" + toks[0] + "%"
                rows = con.execute(
                    "SELECT title, domain, summary FROM wiki_articles WHERE lower(title) LIKE ? OR lower(summary) LIKE ? LIMIT ?",
                    (like_p, like_p, int(limit)),
                ).fetchall()
                for title, dom, summ in rows:
                    hits.append({"title": title, "domain": dom, "summary": summ})
            return hits
        finally:
            con.close()
