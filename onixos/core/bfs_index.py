"""Indice de Metadados de Arquivos estilo Haiku OS (BFS / OpenTracker, 100% stdlib).

Indexa atributos estruturados (extensao, tamanho, categoria, mtime, SHA-256 opcional)
para consultas instantaneas por query: `ext=py min_size=1024 name=audit`.
"""

import hashlib
import os

SKIP_DIRS = {".git", "__pycache__", "node_modules", ".venv", "venv", "dist"}

EXT_CATEGORIES = {
    ".py": "code",
    ".c": "code",
    ".h": "code",
    ".rs": "code",
    ".js": "code",
    ".mjs": "code",
    ".cs": "code",
    ".sh": "script",
    ".ps1": "script",
    ".bat": "script",
    ".md": "doc",
    ".txt": "doc",
    ".pdf": "doc",
    ".docx": "office",
    ".xlsx": "office",
    ".pptx": "office",
    ".onixdoc": "office",
    ".onixsheet": "office",
    ".onixdeck": "office",
    ".json": "config",
    ".toml": "config",
    ".yml": "config",
    ".yaml": "config",
}


class MetadataFileIndex:
    """Indice em memoria de metadados de arquivos (inspirado no BFS do Haiku OS)."""

    def __init__(self, root_dir: str, max_files: int = 600):
        self.root_dir = os.path.abspath(os.path.expanduser(root_dir))
        self.max_files = int(max_files)
        self.records = []

    def build(self, with_hash: bool = False) -> int:
        self.records.clear()
        for cur, dirs, files in os.walk(self.root_dir):
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
            for fn in sorted(files):
                full = os.path.join(cur, fn)
                rel = os.path.relpath(full, self.root_dir).replace("\\", "/")
                _, ext = os.path.splitext(fn)
                ext_l = ext.lower()
                try:
                    st = os.stat(full)
                except OSError:
                    continue
                rec = {
                    "name": fn,
                    "rel": rel,
                    "path": full,
                    "ext": ext_l.lstrip("."),
                    "category": EXT_CATEGORIES.get(ext_l, "other"),
                    "size": int(st.st_size),
                    "mtime": int(st.st_mtime),
                }
                if with_hash and st.st_size <= 512 * 1024:
                    try:
                        with open(full, "rb") as fh:
                            rec["sha256"] = hashlib.sha256(fh.read()).hexdigest()[:16]
                    except OSError:
                        pass
                self.records.append(rec)
                if len(self.records) >= self.max_files:
                    return len(self.records)
        return len(self.records)

    def query(self, expr: str = "", limit: int = 25) -> list:
        """Executa consulta por atributos: ext=py cat=office min_size=500 max_size=99999 name=vault."""
        tokens = [t.strip() for t in str(expr or "").split() if t.strip()]
        filters = {}
        free_terms = []
        for tok in tokens:
            if "=" in tok:
                k, v = tok.split("=", 1)
                filters[k.strip().lower()] = v.strip().lower()
            else:
                free_terms.append(tok.lower())

        out = []
        for rec in self.records:
            if "ext" in filters and rec["ext"] != filters["ext"].lstrip("."):
                continue
            if "cat" in filters and rec["category"] != filters["cat"]:
                continue
            if "name" in filters and filters["name"] not in rec["name"].lower():
                continue
            if "min_size" in filters and filters["min_size"].isdigit():
                if rec["size"] < int(filters["min_size"]):
                    continue
            if "max_size" in filters and filters["max_size"].isdigit():
                if rec["size"] > int(filters["max_size"]):
                    continue
            if free_terms and not all(t in rec["rel"].lower() for t in free_terms):
                continue
            out.append(rec)
            if len(out) >= limit:
                break
        return out
