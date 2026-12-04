import os
import time

from onixos.agents.base_agent import BaseAgent


class FilesAgent(BaseAgent):
    """Operacoes no sistema de arquivos."""

    name = "files"
    description = "Operacoes no sistema de arquivos (listar, ler, escrever, criar pasta)"
    capabilities = {"list", "read", "write", "mkdir"}

    def __init__(self, config):
        self.config = config

    def describe(self) -> str:
        return f"{self.name}: {self.description}"

    def do_list(self, path: str = ".") -> str:
        path = os.path.abspath(os.path.expanduser(path))
        entries = os.listdir(path)
        dirs = sorted(e for e in entries if os.path.isdir(os.path.join(path, e)))
        files = sorted(e for e in entries if not os.path.isdir(os.path.join(path, e)))

        lines = [f"Pasta: {path}", f"  {len(dirs)} pasta(s), {len(files)} arquivo(s)"]
        for d in dirs[:50]:
            lines.append(f"  [DIR]  {d}")
        for f in files[:50]:
            try:
                size = os.path.getsize(os.path.join(path, f))
                mtime = time.strftime("%Y-%m-%d %H:%M", time.localtime(os.path.getmtime(os.path.join(path, f))))
                lines.append(f"  {size:>10,}  {mtime}  {f}".replace(",", "."))
            except OSError:
                lines.append(f"  {'?':>10}            {f}")

        if len(dirs) > 50 or len(files) > 50:
            lines.append("  ... (saida truncada em 50+50 entradas)")
        return "\n".join(lines)

    def do_read(self, path: str) -> str:
        path = os.path.abspath(os.path.expanduser(path))
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            data = fh.read()
        if len(data) > self.config.max_read_chars:
            return (
                data[: self.config.max_read_chars]
                + f"\n... [truncado: {len(data)} chars no total, limite {self.config.max_read_chars}]"
            )
        return f"[OK] {path} ({len(data)} chars):\n{data}" if data else f"[OK] {path} (arquivo vazio)"

    def do_write(self, path: str, content: str = "") -> str:
        path = os.path.abspath(os.path.expanduser(path))
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
        return f"[OK] gravado: {path} ({len(content)} chars)"

    def do_mkdir(self, path: str) -> str:
        path = os.path.abspath(os.path.expanduser(path))
        os.makedirs(path, exist_ok=True)
        return f"[OK] pasta criada: {path}"
