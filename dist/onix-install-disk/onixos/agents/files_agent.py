"""FilesAgent - list/read/write/mkdir/stat/search com escrita atomica e jail de diretorios."""

import hashlib
import os
import stat as stat_mod
import tempfile
import time

from onixos.agents.base_agent import BaseAgent
from onixos.security.permissions import check_file_jail

MAX_LIST = 50
SKIP_SEARCH_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules"}


def _resolve(path) -> str:
    return os.path.abspath(os.path.expanduser(str(path or ".")))


def _human_size(n: int) -> str:
    size = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return ("%d %s" % (size, unit)) if unit == "B" else ("%.1f %s" % (size, unit))
        size /= 1024
    return "%d B" % n


class FilesAgent(BaseAgent):
    name = "files"
    description = "arquivos e pastas com escrita atomica e confinamento jail"
    capabilities = {"list", "read", "write", "mkdir", "stat", "search"}

    def _max_chars(self) -> int:
        return getattr(self.config, "max_read_chars", 4000) if self.config else 4000

    def _check_jail(self, target: str) -> str:
        """Valida confinamento contra traversal (..) e escape por symlink. Retorna erro ou ''."""
        return check_file_jail(self.config, target)

    def do_list(self, path=".") -> str:
        target = _resolve(path)
        jail_err = self._check_jail(target)
        if jail_err:
            return jail_err
        if not os.path.isdir(target):
            return "[ERRO] pasta nao encontrada: %s" % target
        dirs, files = [], []
        with os.scandir(target) as it:
            for entry in it:
                try:
                    if entry.is_dir():
                        dirs.append(entry.name)
                    else:
                        st = entry.stat()
                        files.append((entry.name, st.st_size, st.st_mtime))
                except OSError:
                    files.append((entry.name, 0, 0))
        dirs.sort(key=str.lower)
        files.sort(key=lambda f: f[0].lower())

        lines = ["Conteudo de %s:" % target]
        for d in dirs[:MAX_LIST]:
            lines.append("  [DIR]  %s" % d)
        if len(dirs) > MAX_LIST:
            lines.append("  ... (+%d pastas)" % (len(dirs) - MAX_LIST))
        for fname, size, mtime in files[:MAX_LIST]:
            date = time.strftime("%Y-%m-%d %H:%M", time.localtime(mtime)) if mtime else "?"
            lines.append("  %-40s %10s  %s" % (fname, _human_size(size), date))
        if len(files) > MAX_LIST:
            lines.append("  ... (+%d arquivos)" % (len(files) - MAX_LIST))
        lines.append("%d pasta(s), %d arquivo(s)" % (len(dirs), len(files)))
        return "\n".join(lines)

    def do_read(self, path) -> str:
        target = _resolve(path)
        jail_err = self._check_jail(target)
        if jail_err:
            return jail_err
        if not os.path.isfile(target):
            return "[ERRO] arquivo nao encontrado: %s" % target
        limit = self._max_chars()
        with open(target, "r", encoding="utf-8", errors="replace") as fh:
            data = fh.read(limit + 1)
        if len(data) > limit:
            data = data[:limit] + "\n... (truncado em %d caracteres)" % limit
        return data

    def do_stat(self, path) -> str:
        target = _resolve(path)
        jail_err = self._check_jail(target)
        if jail_err:
            return jail_err
        if not os.path.exists(target):
            return "[ERRO] caminho nao encontrado: %s" % target
        st = os.lstat(target)
        kind = "symlink" if stat_mod.S_ISLNK(st.st_mode) else ("diretorio" if stat_mod.S_ISDIR(st.st_mode) else "arquivo")
        mtime = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime))
        lines = [
            "Metadados de %s:" % target,
            "  Tipo       : %s" % kind,
            "  Tamanho    : %s (%d bytes)" % (_human_size(st.st_size), st.st_size),
            "  Permissoes : %s (%o)" % (stat_mod.filemode(st.st_mode), stat_mod.S_IMODE(st.st_mode)),
            "  Modificado : %s" % mtime,
        ]
        if os.path.isfile(target) and not stat_mod.S_ISLNK(st.st_mode) and st.st_size <= 16 * 1024 * 1024:
            h = hashlib.sha256()
            with open(target, "rb") as fh:
                while True:
                    chunk = fh.read(65536)
                    if not chunk:
                        break
                    h.update(chunk)
            lines.append("  SHA-256    : %s" % h.hexdigest())
        return "\n".join(lines)

    def do_search(self, query, path=".") -> str:
        target = _resolve(path)
        jail_err = self._check_jail(target)
        if jail_err:
            return jail_err
        if not os.path.isdir(target):
            return "[ERRO] pasta nao encontrada: %s" % target
        needle = str(query or "").strip().lower()
        if not needle:
            return "[ERRO] informe um termo de busca."
        max_files = getattr(self.config, "max_scan_files", 500) if self.config else 500
        matches = []
        visited = 0
        for root, dirs, files in os.walk(target):
            dirs[:] = [d for d in sorted(dirs) if d not in SKIP_SEARCH_DIRS]
            for fname in sorted(files):
                visited += 1
                if visited > max_files:
                    break
                if needle in fname.lower():
                    rel = os.path.relpath(os.path.join(root, fname), target)
                    matches.append(rel)
            if visited > max_files or len(matches) >= 50:
                break
        if not matches:
            return "[INFO] Nenhum arquivo correspondente a '%s' em %s." % (needle, target)
        lines = ["Busca por '%s' em %s (%d encontrado(s)):" % (needle, target, len(matches))]
        for m in matches[:50]:
            lines.append("  %s" % m)
        return "\n".join(lines)

    def _protected_targets(self) -> set:
        targets = set()
        if self.config is not None:
            for attr in ("audit_log_path", "fim_baseline_path", "canary_db_path"):
                val = getattr(self.config, attr, "")
                if val:
                    targets.add(_resolve(val).replace("\\", "/").lower())
        return targets

    def do_write(self, path, content="") -> str:
        target = _resolve(path)
        jail_err = self._check_jail(target)
        if jail_err:
            return jail_err
        lower_t = target.replace("\\", "/").lower()
        protected_names = (".onix_audit.jsonl", ".onix_fim_baseline.json", ".onix_canaries.json")
        protected_prefixes = (
            "/etc/shadow",
            "/etc/sudoers",
            "/etc/ld.so.preload",
            "/etc/cron",
            "/etc/systemd/",
            "c:/windows/system32/",
        )
        is_git_hook = "/.git/hooks/" in lower_t
        if (
            lower_t in self._protected_targets()
            or os.path.basename(lower_t) in protected_names
            or any(lower_t.startswith(p) for p in protected_prefixes)
            or is_git_hook
        ):
            return "[NEGADO] escrita bloqueada em arquivo protegido do sistema: %s" % target
        parent = os.path.dirname(target) or "."
        jail_parent = self._check_jail(parent)
        if jail_parent:
            return jail_parent
        if not os.path.isdir(parent):
            return "[ERRO] diretorio pai nao encontrado: %s" % parent
        # Escrita atomica (temp + fsync + os.replace) para evitar corrupcao em falhas
        fd, tmp_path = tempfile.mkstemp(prefix=".onix_tmp_", dir=parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(content)
                fh.flush()
                try:
                    os.fsync(fh.fileno())
                except OSError:
                    pass
            os.replace(tmp_path, target)
        except Exception:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise
        return "Arquivo gravado: %s (%d bytes)" % (target, os.path.getsize(target))

    def do_mkdir(self, path) -> str:
        target = _resolve(path)
        jail_err = self._check_jail(target)
        if jail_err:
            return jail_err
        os.makedirs(target, exist_ok=True)
        return "Pasta pronta: %s" % target
