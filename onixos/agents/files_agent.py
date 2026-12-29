"""FilesAgent - list/read/write/mkdir/copy/move/stat/search com escrita atomica e jail."""

import hashlib
import os
import shutil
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
    description = "arquivos e pastas com escrita atomica, copiar/mover e jail"
    capabilities = {"list", "read", "write", "mkdir", "copy", "move", "stat", "search", "meta_query", "plan9_read", "rg_search"}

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
                full_f = os.path.join(root, fname)
                if self._check_jail(full_f):
                    continue
                if needle in fname.lower():
                    rel = os.path.relpath(full_f, target)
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
            for attr in ("audit_log_path", "fim_baseline_path", "canary_db_path", "vault_path"):
                val = getattr(self.config, attr, "")
                if val:
                    targets.add(_resolve(val).replace("\\", "/").lower())
        return targets

    def _is_protected_path(self, target: str) -> bool:
        lower_t = target.replace("\\", "/").lower()
        protected_names = (
            ".onix_audit.jsonl",
            ".onix_fim_baseline.json",
            ".onix_canaries.json",
            ".onix_vault.json",
            "ed25519_key.json",
            "timeline.jsonl",
            ".onix_brain_plasticity.json",
            "semantic_memory.db",
            "wikipedia_knowledge.db",
            "neural_100_state.json",
        )
        protected_prefixes = (
            "/etc/shadow",
            "/etc/sudoers",
            "/etc/ld.so.preload",
            "/etc/cron",
            "/etc/systemd/",
            "c:/windows/system32/",
        )
        is_git_hook = "/.git/hooks/" in lower_t
        return (
            lower_t in self._protected_targets()
            or os.path.basename(lower_t) in protected_names
            or any(lower_t.startswith(p) for p in protected_prefixes)
            or is_git_hook
        )

    def do_write(self, path, content="") -> str:
        target = _resolve(path)
        jail_err = self._check_jail(target)
        if jail_err:
            return jail_err
        if self._is_protected_path(target):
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

    def _resolve_transfer_dest(self, src_path: str, dst_path: str) -> str:
        if os.path.isdir(dst_path):
            return os.path.join(dst_path, os.path.basename(src_path))
        return dst_path

    def do_copy(self, src, dst) -> str:
        src_t = _resolve(src)
        dst_raw = _resolve(dst)
        for p in (src_t, dst_raw):
            jail_err = self._check_jail(p)
            if jail_err:
                return jail_err
        if not os.path.exists(src_t):
            return "[ERRO] origem nao encontrada: %s" % src_t
        dst_t = self._resolve_transfer_dest(src_t, dst_raw)
        jail_dst = self._check_jail(dst_t)
        if jail_dst:
            return jail_dst
        if self._is_protected_path(dst_t):
            return "[NEGADO] copia bloqueada para destino protegido: %s" % dst_t
        if os.path.abspath(src_t) == os.path.abspath(dst_t):
            base, ext = os.path.splitext(dst_t)
            dst_t = "%s_copia%s" % (base, ext)
        parent = os.path.dirname(dst_t) or "."
        if not os.path.isdir(parent):
            return "[ERRO] diretorio destino nao encontrado: %s" % parent
        if os.path.isdir(src_t):
            real_src = os.path.realpath(src_t)
            real_dst = os.path.realpath(dst_t)
            try:
                if os.path.commonpath([real_src, real_dst]) == real_src:
                    return "[ERRO] nao e possivel copiar uma pasta para dentro dela mesma: %s -> %s" % (src_t, dst_t)
            except ValueError:
                pass
            for cur, dirs, files in os.walk(src_t):
                for entry_name in list(dirs) + list(files):
                    entry_full = os.path.join(cur, entry_name)
                    if os.path.islink(entry_full):
                        link_jail = self._check_jail(entry_full)
                        if link_jail:
                            return link_jail
                    rel_e = os.path.relpath(entry_full, src_t)
                    if self._is_protected_path(os.path.join(dst_t, rel_e)):
                        return "[NEGADO] copia bloqueada para destino protegido: %s" % os.path.join(dst_t, rel_e)
            shutil.copytree(src_t, dst_t, symlinks=True, dirs_exist_ok=True)
            return "Pasta copiada: %s -> %s" % (src_t, dst_t)
        fd, tmp_path = tempfile.mkstemp(prefix=".onix_cp_", dir=parent)
        os.close(fd)
        try:
            shutil.copy2(src_t, tmp_path)
            os.replace(tmp_path, dst_t)
        except Exception:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise
        return "Arquivo copiado: %s -> %s (%d bytes)" % (src_t, dst_t, os.path.getsize(dst_t))

    def do_move(self, src, dst) -> str:
        src_t = _resolve(src)
        dst_raw = _resolve(dst)
        for p in (src_t, dst_raw):
            jail_err = self._check_jail(p)
            if jail_err:
                return jail_err
        if not os.path.exists(src_t):
            return "[ERRO] origem nao encontrada: %s" % src_t
        if self._is_protected_path(src_t):
            return "[NEGADO] recorte/movimentacao bloqueado em arquivo protegido: %s" % src_t
        dst_t = self._resolve_transfer_dest(src_t, dst_raw)
        jail_dst = self._check_jail(dst_t)
        if jail_dst:
            return jail_dst
        if self._is_protected_path(dst_t):
            return "[NEGADO] movimentacao bloqueada para destino protegido: %s" % dst_t
        if os.path.abspath(src_t) == os.path.abspath(dst_t):
            return "[INFO] origem e destino sao iguais: %s" % src_t
        if os.path.isdir(src_t):
            real_src = os.path.realpath(src_t)
            real_dst = os.path.realpath(dst_t)
            try:
                if os.path.commonpath([real_src, real_dst]) == real_src:
                    return "[ERRO] nao e possivel mover uma pasta para dentro dela mesma: %s -> %s" % (src_t, dst_t)
            except ValueError:
                pass
        parent = os.path.dirname(dst_t) or "."
        if not os.path.isdir(parent):
            return "[ERRO] diretorio destino nao encontrado: %s" % parent
        shutil.move(src_t, dst_t)
        return "Item movido (recortar/colar): %s -> %s" % (src_t, dst_t)

    def do_meta_query(self, expr="", path=".") -> str:
        """Consulta estruturada por metadados de arquivo (estilo Haiku BFS / OpenTracker)."""
        from onixos.core.bfs_index import MetadataFileIndex

        target = _resolve(path)
        jail_err = self._check_jail(target)
        if jail_err:
            return jail_err
        if not os.path.isdir(target):
            return "[ERRO] pasta nao encontrada: %s" % target
        max_files = getattr(self.config, "max_scan_files", 500) if self.config else 500
        idx = MetadataFileIndex(target, max_files=max_files)
        total = idx.build(with_hash=False)
        hits = idx.query(expr=str(expr or ""), limit=25)
        lines = [
            "=== Indice de Metadados BFS (estilo Haiku OS) ===",
            "  Raiz: %s | Indexados: %d | Consulta: '%s' | Resultados: %d" % (target, total, str(expr or "*"), len(hits)),
        ]
        if not hits:
            lines.append("  [INFO] Nenhum arquivo corresponde ao filtro informado.")
            return "\n".join(lines)
        for rec in hits:
            lines.append(
                "  [%-6s] %-42s %10s  (.%s)" % (rec["category"], rec["rel"][:42], _human_size(rec["size"]), rec["ext"] or "-")
            )
        return "\n".join(lines)

    def do_plan9_read(self, vpath="/onix") -> str:
        """Navega/le a arvore virtual 9P 'Everything is a File' (estilo Plan 9 / 9front)."""
        from onixos.core.plan9_vfs import Plan9VirtualFS

        vfs = Plan9VirtualFS(config=self.config, router_ref=getattr(self, "_router_ref", None))
        try:
            return vfs.read(vpath or "/onix")
        except PermissionError as exc:
            return str(exc)

    def do_rg_search(self, pattern: str = "", path: str = ".") -> str:
        """Busca textual regex recursiva estilo ripgrep (rg) sob File Jail."""
        from onixos.core.toolchain_ecosystem import rg_search_builtin

        target = _resolve(path)
        jail_err = self._check_jail(target)
        if jail_err:
            return jail_err
        if not os.path.isdir(target):
            return "[ERRO] pasta nao encontrada: %s" % target
        pat = str(pattern or "").strip()
        if not pat:
            return "[ERRO] informe um padrao regex para busca (ex.: rg OnixSystemHub .)"
        try:
            hits = rg_search_builtin(pat, target, max_hits=25)
        except Exception as exc:
            return "[ERRO] padrao regex invalido: %s" % exc
        lines = ["=== Busca Ripgrep Builtin (rg): '%s' em %s (%d hit(s)) ===" % (pat, target, len(hits))]
        for h in hits:
            lines.append("  %s:%d: %s" % (h["file"], h["line"], h["text"]))
        return "\n".join(lines)
