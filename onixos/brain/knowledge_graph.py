"""Knowledge Graph Local, Workspace RAG Indexer & DLP Privacy Redactor (100% stdlib).

Componentes cognitivos offline do Onix IA v6:
  1. LocalKnowledgeGraph: grafo dirigido de entidades (arquivos, hashes, tecnicas MITRE,
     agentes, passos Time-Travel e incidentes) com busca por vizinhanca;
  2. WorkspaceRAGIndex: indexador hibrido (BM25 + vetor denso 64D) de documentos da
     workspace respeitando estritamente o File Jail;
  3. redact_pii_and_secrets: filtro DLP (Data Loss Prevention) que redige chaves privadas,
     tokens AWS/GitHub, JWTs, CPFs e e-mails antes de qualquer ponte para LLM externo/local.
"""

import math
import os
import re
import sqlite3
import time
from collections import Counter

from onixos.core.toolchain_ecosystem import VectorMemoryIndex
from onixos.security.permissions import check_file_jail

DLP_PATTERNS = (
    ("PRIVATE_KEY", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
    ("AWS_KEY", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GITHUB_TOKEN", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,})\b")),
    ("OPENAI_ANTHROPIC_KEY", re.compile(r"\bsk-(?:proj-|ant-[A-Za-z0-9_-]{3,}-)?[A-Za-z0-9_-]{20,}\b")),
    ("GOOGLE_API_KEY", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b")),
    ("BEARER_TOKEN", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{20,}\b")),
    ("CPF", re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b")),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("SECRET_ASSIGN", re.compile(r"(?i)\b(api[_-]?key|secret[_-]?key|password|passwd|token)\s*[:=]\s*['\"]?([^\s'\"]{8,})['\"]?")),
)

SKIP_RAG_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules", "dist", "target"}
RAG_EXTENSIONS = (".md", ".txt", ".py", ".onixdoc", ".json")


def redact_pii_and_secrets(text: str) -> dict:
    """Redige PII e credenciais (DLP) antes de enviar texto para qualquer LLM/log."""
    raw = str(text or "")
    redacted = raw
    hits = {}
    for label, rx in DLP_PATTERNS:
        matches = list(rx.finditer(redacted))
        if matches:
            hits[label] = len(matches)
            if label == "SECRET_ASSIGN":
                redacted = rx.sub(r"\1=[REDACTED_SECRET]", redacted)
            else:
                redacted = rx.sub("[REDACTED_%s]" % label, redacted)
    return {
        "redacted": redacted,
        "redactions_count": sum(hits.values()),
        "categories": hits,
        "clean": len(hits) == 0,
    }


class LocalKnowledgeGraph:
    """Grafo local de entidades e relacoes em SQLite (ou memoria ':memory:')."""

    def __init__(self, db_path: str = ":memory:"):
        self.db_path = db_path or ":memory:"
        self._mem_con = None
        if self.db_path == ":memory:":
            self._mem_con = sqlite3.connect(":memory:")
            self._init_schema(self._mem_con)
        else:
            parent = os.path.dirname(os.path.abspath(self.db_path))
            if parent:
                os.makedirs(parent, exist_ok=True)
            con = sqlite3.connect(self.db_path)
            try:
                self._init_schema(con)
            finally:
                con.close()

    def _init_schema(self, con) -> None:
        con.execute(
            "CREATE TABLE IF NOT EXISTS edges ("
            "id INTEGER PRIMARY KEY AUTOINCREMENT, "
            "src TEXT NOT NULL, relation TEXT NOT NULL, dst TEXT NOT NULL, "
            "kind TEXT DEFAULT 'entity', ts_utc TEXT NOT NULL)"
        )
        con.execute("CREATE INDEX IF NOT EXISTS idx_edges_src ON edges(src)")
        con.execute("CREATE INDEX IF NOT EXISTS idx_edges_dst ON edges(dst)")
        con.commit()

    def _exec(self, fn):
        if self._mem_con is not None:
            return fn(self._mem_con)
        con = sqlite3.connect(self.db_path)
        try:
            return fn(con)
        finally:
            con.close()

    def close(self) -> None:
        if self._mem_con is not None:
            self._mem_con.close()
            self._mem_con = None

    def add_edge(self, src: str, relation: str, dst: str, kind: str = "entity") -> int:
        s = str(src or "").strip()
        r = str(relation or "").strip()
        d = str(dst or "").strip()
        if not (s and r and d):
            raise ValueError("src, relation e dst sao obrigatorios")
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

        def _op(con):
            cur = con.execute(
                "INSERT INTO edges (src, relation, dst, kind, ts_utc) VALUES (?, ?, ?, ?, ?)",
                (s, r, d, str(kind), ts),
            )
            con.commit()
            return int(cur.lastrowid or 0)

        return self._exec(_op)

    def query_entity(self, needle: str, limit: int = 20) -> list:
        q = "%" + str(needle or "").strip() + "%"

        def _op(con):
            rows = con.execute(
                "SELECT src, relation, dst, kind, ts_utc FROM edges "
                "WHERE lower(src) LIKE lower(?) OR lower(dst) LIKE lower(?) OR lower(relation) LIKE lower(?) "
                "ORDER BY id DESC LIMIT ?",
                (q, q, q, int(limit)),
            ).fetchall()
            return [
                {"src": r[0], "relation": r[1], "dst": r[2], "kind": r[3], "ts_utc": r[4]}
                for r in rows
            ]

        return self._exec(_op)

    def stats(self) -> dict:
        def _op(con):
            total = con.execute("SELECT COUNT(*) FROM edges").fetchone()[0]
            nodes = con.execute("SELECT COUNT(*) FROM (SELECT src FROM edges UNION SELECT dst FROM edges)").fetchone()[0]
            return {"edges": int(total), "nodes": int(nodes)}

        return self._exec(_op)

    def format_query(self, needle: str = "") -> str:
        st = self.stats()
        rows = self.query_entity(needle, limit=15)
        lines = [
            "=== Onix IA - Grafo Local de Conhecimento (%d nos | %d arestas) ===" % (st["nodes"], st["edges"])
        ]
        if not rows:
            lines.append("  [INFO] Nenhuma relacao encontrada para '%s'." % (needle or "*"))
            return "\n".join(lines)
        for r in rows:
            lines.append("  (%s) --[%s]--> (%s)  [%s]" % (r["src"], r["relation"], r["dst"], r["kind"]))
        return "\n".join(lines)


class WorkspaceRAGIndex:
    """Indexador RAG Hibrido (BM25 + embeddings 64D) para arquivos da workspace sob File Jail."""

    def __init__(self, root_dir: str = ".", config=None, max_files: int = 120, chunk_chars: int = 420):
        self.root_dir = os.path.abspath(os.path.expanduser(str(root_dir or ".")))
        self.config = config
        self.max_files = int(max_files)
        self.chunk_chars = max(120, int(chunk_chars))
        self._vec = VectorMemoryIndex(dim=64)
        self._chunks = []
        self._df = Counter()

    @staticmethod
    def _tokenize(text: str) -> list:
        return [t.lower() for t in re.findall(r"[a-zA-Z0-9_]{2,}", str(text or ""))]

    def build(self) -> int:
        jerr = check_file_jail(self.config, self.root_dir)
        if jerr:
            raise PermissionError(jerr)
        self._chunks = []
        self._df = Counter()
        real_root = os.path.realpath(self.root_dir)
        scanned = 0
        for cur, dirs, files in os.walk(self.root_dir):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_RAG_DIRS)
            for fn in sorted(files):
                if scanned >= self.max_files:
                    break
                if not fn.lower().endswith(RAG_EXTENSIONS):
                    continue
                full = os.path.join(cur, fn)
                try:
                    real_f = os.path.realpath(full)
                    if os.path.commonpath([real_root, real_f]) != real_root:
                        continue
                    if os.path.getsize(full) > 256 * 1024:
                        continue
                    with open(full, "r", encoding="utf-8", errors="replace") as fh:
                        txt = fh.read(16384)
                except (OSError, ValueError):
                    continue
                scanned += 1
                rel = os.path.relpath(full, self.root_dir).replace("\\", "/")
                for start in range(0, len(txt), self.chunk_chars):
                    seg = txt[start : start + self.chunk_chars].strip()
                    if len(seg) < 20:
                        continue
                    toks = self._tokenize(seg)
                    if not toks:
                        continue
                    tf = Counter(toks)
                    for w in tf:
                        self._df[w] += 1
                    self._chunks.append({
                        "file": rel,
                        "offset": start,
                        "text": seg,
                        "tf": tf,
                        "len": len(toks),
                        "vec": self._vec.embed(seg),
                    })
            if scanned >= self.max_files:
                break
        return len(self._chunks)

    def search(self, query: str, top_k: int = 5) -> list:
        if not self._chunks:
            return []
        q_toks = self._tokenize(query)
        q_vec = self._vec.embed(query)
        n_docs = len(self._chunks)
        avg_dl = sum(c["len"] for c in self._chunks) / float(max(1, n_docs))
        k1, b = 1.5, 0.75
        scored = []
        for ch in self._chunks:
            bm25 = 0.0
            for qt in q_toks:
                f = ch["tf"].get(qt, 0)
                if f > 0:
                    df = self._df.get(qt, 1)
                    idf = math.log(1.0 + (n_docs - df + 0.5) / (df + 0.5))
                    bm25 += idf * (f * (k1 + 1.0)) / (f + k1 * (1.0 - b + b * (ch["len"] / avg_dl)))
            cos = sum(a * bv for a, bv in zip(q_vec, ch["vec"]))
            hybrid = round(0.65 * min(1.0, bm25 / 5.0) + 0.35 * max(0.0, cos), 4)
            if hybrid > 0.05:
                scored.append((hybrid, ch))
        scored.sort(key=lambda x: x[0], reverse=True)
        return [
            {"file": ch["file"], "offset": ch["offset"], "score": sc, "snippet": ch["text"][:160].replace("\n", " ")}
            for sc, ch in scored[: int(top_k)]
        ]
