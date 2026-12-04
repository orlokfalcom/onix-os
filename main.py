"""Onix OS - ponto de entrada.

Uso:
    python main.py                       console interativo
    python main.py --exec "sistema"      executa um comando e sai
    python main.py --exec "abrir notepad" --dry-run
    python main.py --selftest            bateria de testes
"""

import argparse
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from onixos.agents import build_agents  # noqa: E402
from onixos.config import Config  # noqa: E402
from onixos.core.intent import Action, Intent  # noqa: E402
from onixos.core.router import Router  # noqa: E402
from onixos.core.stub_core import StubCore  # noqa: E402
from onixos.core_loader import load_core  # noqa: E402
from onixos.security.permissions import PermissionPolicy  # noqa: E402
from onixos.shell.console import Console, confirm_prompt  # noqa: E402


def run_selftest() -> int:
    config = Config()
    agents = build_agents(config)
    dry = Router(agents, PermissionPolicy(), dry_run=True)
    real = Router(agents, PermissionPolicy(), dry_run=False)
    failures = []

    def check(name, fn):
        try:
            ok = bool(fn())
        except Exception as exc:
            print("    excecao: %s: %s" % (type(exc).__name__, exc))
            ok = False
        print("[TEST] %s -> %s" % (name, "OK" if ok else "FALHOU"))
        if not ok:
            failures.append(name)

    def t_interpret():
        intent = StubCore().interpret("abrir notepad")
        if len(intent.actions) != 1:
            return False
        a = intent.actions[0]
        return (a.agent, a.verb, a.args) == ("apps", "open", {"app": "notepad"})

    def t_dry_run():
        out = dry.execute(StubCore().interpret("abrir notepad"))
        return "[DRY-RUN] apps.open" in out

    def t_dangerous():
        intent = Intent("x", "", [Action("files", "delete", {"path": "qualquer"})])
        return "[NEGADO]" in dry.execute(intent) and "[NEGADO]" in real.execute(intent)

    def t_capability():
        intent = Intent("x", "", [Action("system", "list", {"path": "."})])
        return "[NEGADO]" in dry.execute(intent)

    def t_confirm():
        tmpdir = tempfile.mkdtemp(prefix="onix_selftest_")
        try:
            target = os.path.join(tmpdir, "nao_deve_existir.txt")
            intent = Intent("x", "", [
                Action("files", "write", {"path": target, "content": "x"},
                       description="escrever teste")
            ])
            out = real.execute(intent, confirm_fn=lambda a: False)
            return "[CANCELADO]" in out and not os.path.exists(target)
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def t_unknown_agent():
        intent = Intent("x", "", [Action("fantasma", "list", {})])
        return "[ERRO]" in real.execute(intent)

    check("interpretacao", t_interpret)
    check("roteamento dry-run", t_dry_run)
    check("verbo perigoso negado", t_dangerous)
    check("capability nao declarada", t_capability)
    check("confirmacao humana", t_confirm)
    check("agente desconhecido", t_unknown_agent)

    if failures:
        print("SELFTEST FALHOU: %s" % ", ".join(failures))
        return 1
    print("SELFTEST OK")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Onix OS - sistema orientado a IA")
    parser.add_argument("--exec", dest="exec_cmd", metavar="COMANDO",
                        help="interpreta e executa um comando e sai")
    parser.add_argument("--dry-run", action="store_true",
                        help="mostra o plano sem executar (use com --exec)")
    parser.add_argument("--selftest", action="store_true",
                        help="roda a bateria de testes")
    args = parser.parse_args(argv)

    if args.selftest:
        return run_selftest()

    config = Config()
    core, origin = load_core(config)
    router = Router(build_agents(config), PermissionPolicy(), dry_run=args.dry_run)

    if args.exec_cmd is not None:
        try:
            intent = core.interpret(args.exec_cmd)
            if intent.reply and intent.actions:
                print(intent.reply)
            print(router.execute(intent, confirm_fn=confirm_prompt))
        finally:
            core.shutdown()
        return 0

    Console(config, core, origin, router).run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
