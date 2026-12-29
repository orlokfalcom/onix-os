"""AST Static Guard - Auditoria Estatica Anti-NameError & Higiene de Codigo (100% stdlib).

Escaneia todos os modulos Python do repositorio via `ast` para detectar antes
da producao qualquer identificador referenciado sem definicao no escopo
(prevenindo regressao de NameError em callbacks GUI, threads e agentes).

Uso CLI:
    python3 -m onixos.core.ast_guard [diretorio_raiz]
"""

import ast
import builtins
import os
import pathlib
import sys

BUILTIN_NAMES = frozenset(dir(builtins)) | frozenset({
    "__file__",
    "__name__",
    "__doc__",
    "__package__",
    "__spec__",
    "__loader__",
    "__cached__",
    "__annotations__",
})

SKIP_PARTS = frozenset({".git", "__pycache__", "dist", ".venv", "venv", "node_modules", "build"})


def check_file_undefined_names(path: pathlib.Path) -> list:
    """Analisa um arquivo .py e retorna lista de tuplas (path, lineno, name) indefinidas."""
    try:
        src = path.read_text(encoding="utf-8")
        tree = ast.parse(src, filename=str(path))
    except SyntaxError as exc:
        return [(str(path), int(exc.lineno or 1), "SyntaxError:%s" % exc.msg)]

    issues = []

    def collect_defs(node) -> set:
        defs = set()
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                defs.add(child.name)
            elif isinstance(child, ast.Import):
                for alias in child.names:
                    defs.add(alias.asname or alias.name.split(".")[0])
            elif isinstance(child, ast.ImportFrom):
                for alias in child.names:
                    if alias.name != "*":
                        defs.add(alias.asname or alias.name)
            elif isinstance(child, (ast.Global, ast.Nonlocal)):
                defs.update(child.names)
            elif isinstance(
                child,
                (
                    ast.Assign,
                    ast.AugAssign,
                    ast.AnnAssign,
                    ast.For,
                    ast.AsyncFor,
                    ast.With,
                    ast.AsyncWith,
                    ast.ExceptHandler,
                ),
            ):
                for sub in ast.walk(child):
                    if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Store):
                        defs.add(sub.id)
                    elif isinstance(sub, ast.ExceptHandler) and sub.name:
                        defs.add(sub.name)
                    elif isinstance(sub, ast.NamedExpr) and isinstance(sub.target, ast.Name):
                        defs.add(sub.target.id)
                defs |= collect_defs(child)
            elif isinstance(child, (ast.If, ast.While, ast.Try)):
                defs |= collect_defs(child)
            elif hasattr(ast, "TryStar") and isinstance(child, ast.TryStar):
                defs |= collect_defs(child)
            elif hasattr(ast, "Match") and isinstance(child, ast.Match):
                for sub in ast.walk(child):
                    if hasattr(ast, "MatchAs") and isinstance(sub, ast.MatchAs) and sub.name:
                        defs.add(sub.name)
                defs |= collect_defs(child)
        return defs

    def walk_scope(node, visible: set) -> None:
        local = set(visible) | collect_defs(node)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            for arg in list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs):
                local.add(arg.arg)
            if node.args.vararg:
                local.add(node.args.vararg.arg)
            if node.args.kwarg:
                local.add(node.args.kwarg.arg)

        def visit_expr(n, scope_vars: set) -> None:
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                for dec in n.decorator_list:
                    visit_expr(dec, scope_vars)
                if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    for d in list(n.args.defaults) + [x for x in n.args.kw_defaults if x is not None]:
                        visit_expr(d, scope_vars)
                walk_scope(n, scope_vars)
                return
            if isinstance(n, ast.Lambda):
                for d in list(n.args.defaults) + [x for x in n.args.kw_defaults if x is not None]:
                    visit_expr(d, scope_vars)
                walk_scope(n, scope_vars)
                return
            if isinstance(n, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
                comp_vars = set(scope_vars)
                for gen in n.generators:
                    visit_expr(gen.iter, comp_vars)
                    for sub in ast.walk(gen.target):
                        if isinstance(sub, ast.Name) and isinstance(sub.ctx, ast.Store):
                            comp_vars.add(sub.id)
                    for iff in gen.ifs:
                        visit_expr(iff, comp_vars)
                if isinstance(n, ast.DictComp):
                    visit_expr(n.key, comp_vars)
                    visit_expr(n.value, comp_vars)
                else:
                    visit_expr(n.elt, comp_vars)
                return
            if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Load):
                if n.id not in scope_vars:
                    issues.append((str(path), int(n.lineno), n.id))
                return
            for ch in ast.iter_child_nodes(n):
                visit_expr(ch, scope_vars)

        body = node.body if isinstance(node.body, list) else [node.body]
        for stmt in body:
            visit_expr(stmt, local)

    walk_scope(tree, set(BUILTIN_NAMES))
    return issues


def audit_undefined_names(root_dir: str = "") -> dict:
    """Audita todos os arquivos .py sob root_dir contra nomes nao definidos."""
    base = pathlib.Path(root_dir or os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))).resolve()
    files_checked = 0
    all_issues = []
    for p in sorted(base.rglob("*.py")):
        if any(part in SKIP_PARTS for part in p.parts):
            continue
        files_checked += 1
        for fp, ln, name in check_file_undefined_names(p):
            try:
                rel = str(pathlib.Path(fp).resolve().relative_to(base))
            except ValueError:
                rel = fp
            all_issues.append((rel, ln, name))
    return {
        "ok": len(all_issues) == 0,
        "root": str(base),
        "files_checked": files_checked,
        "issues": all_issues,
    }


def main(argv=None) -> int:
    target = (argv[0] if argv else (sys.argv[1] if len(sys.argv) > 1 else ""))
    res = audit_undefined_names(target)
    if res["ok"]:
        print("[OK] AST Static Guard: %d arquivo(s) .py verificado(s), 0 nomes indefinidos." % res["files_checked"])
        return 0
    print("[FAIL] AST Static Guard: %d problema(s) encontrado(s) em %d arquivo(s):" % (len(res["issues"]), res["files_checked"]))
    for rel, ln, name in res["issues"][:50]:
        print("  - %s:%d -> nome nao definido: '%s'" % (rel, ln, name))
    return 1


if __name__ == "__main__":
    sys.exit(main())
