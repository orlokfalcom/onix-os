"""Onix OS - base do sistema. Ponto de entrada.

Uso:
  python main.py                        -> shell interativo
  python main.py --exec "sistema"       -> executa um comando e sai
  python main.py --exec "..." --dry-run -> mostra o plano sem executar
  python main.py --selftest             -> bateria de testes da base
"""

import argparse
import sys

from onixos.config import Config
from onixos.core_loader import load_core, ONIX_CORE_FILE
from onixos.core.router import Router
from onixos.core.stub_core import StubCore
from onixos.agents import AppsAgent, FilesAgent, SystemAgent
from onixos.shell.console import Console


def build_system(config, core=None, dry_run: bool = False):
    agents = [FilesAgent(config), AppsAgent(config), SystemAgent(config)]
    if core is None:
        core, origin = load_core(config)
    else:
        origin = "override"
    router = Router(agents, dry_run=dry_run)
    return core, origin, router


def selftest() -> int:
    config = Config()
    failures = []

    core = StubCore()
    core.startup()
    _, origin, router = build_system(config, core=core, dry_run=True)

    # 1. interpretacao basica -> plano correto
    intent = core.interpret("abrir notepad")
    ok = (
        len(intent.actions) == 1
        and intent.actions[0].agent == "apps"
        and intent.actions[0].verb == "open"
        and intent.actions[0].args.get("app") == "notepad"
    )
    print(f"[TEST] interpret 'abrir notepad' -> {'OK' if ok else 'FALHOU'}")
    if not ok:
        failures.append("interpret abrir")

    # 2. roteamento em dry-run
    out = router.execute(intent)
    ok = "[DRY-RUN] apps.open" in out
    print(f"[TEST] roteamento dry-run   -> {'OK' if ok else 'FALHOU'} ({out!r})")
    if not ok:
        failures.append("router dry-run")

    # 3. verbo perigoso e negado mesmo se o nucleo pedir
    from onixos.core.intent import Intent, Action

    bad = Intent(raw_input="apagar tudo", actions=[Action("files", "delete", {"path": "C:/"}, "apagar C:/")])
    out = router.execute(bad)
    ok = "[NEGADO]" in out
    print(f"[TEST] verbo perigoso       -> {'OK' if ok else 'FALHOU'} ({out!r})")
    if not ok:
        failures.append("politica denied")

    # 4. capability nao declarada e negada
    bad = Intent(raw_input="x", actions=[Action("system", "list", {"path": "."}, "list via system")])
    out = router.execute(bad)
    ok = "[NEGADO]" in out
    print(f"[TEST] capability invalida  -> {'OK' if ok else 'FALHOU'} ({out!r})")
    if not ok:
        failures.append("politica capabilities")

    # 5. escrita exige confirmacao; negada a confirmacao, o arquivo NAO e gravado
    import os, tempfile

    router_real = Router([FilesAgent(config), AppsAgent(config), SystemAgent(config)], dry_run=False)
    target = os.path.join(tempfile.mkdtemp(prefix="onixos_test_"), "nao_deve_existir.txt")
    bad = Intent(raw_input="x", actions=[Action("files", "write", {"path": target, "content": "x"}, "gravar")])
    out = router_real.execute(bad, confirm_fn=lambda a: False)
    ok = "[CANCELADO]" in out and not os.path.exists(target)
    print(f"[TEST] confirmacao humana   -> {'OK' if ok else 'FALHOU'} ({out!r})")
    if not ok:
        failures.append("politica confirm")

    # 6. agente desconhecido e rejeitado com erro, sem quebrar
    bad = Intent(raw_input="x", actions=[Action("fantasma", "list", {}, "list")])
    out = router.execute(bad)
    ok = "[ERRO]" in out
    print(f"[TEST] agente desconhecido  -> {'OK' if ok else 'FALHOU'} ({out!r})")
    if not ok:
        failures.append("agente desconhecido")

    core.shutdown()

    print()
    if failures:
        print(f"SELFTEST FALHOU: {failures}")
        return 1
    print("SELFTEST OK - base integra (interpreta, roteia, aplica permissoes).")
    print(f"Ponto de encaixe da Onix: {ONIX_CORE_FILE}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Onix OS base")
    parser.add_argument("--exec", dest="command", help="executa um comando e sai")
    parser.add_argument("--dry-run", action="store_true", help="mostra o plano sem executar")
    parser.add_argument("--selftest", action="store_true", help="testes internos da base")
    args = parser.parse_args()

    if args.selftest:
        return selftest()

    config = Config()
    core, origin, router = build_system(config, dry_run=args.dry_run)

    if args.command:
        intent = core.interpret(args.command)
        result = router.execute(intent)
        if intent.reply:
            print(intent.reply)
        if result and result != "(nada a fazer)":
            print(result)
        core.shutdown()
        return 0

    console = Console(config, core, origin, router)
    console.run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
