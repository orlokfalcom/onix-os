"""Onix OS - ponto de entrada enxuto e modular.

Uso:
    python main.py                                  console interativo
    python main.py --mode defesa                    console no modo defesa
    python main.py --exec "sistema ; linux compat"  encadeamento seguro
    python main.py --exec "@sistema-completo"       plano unificado
    python main.py --doctor                         diagnostico 10 pilares
    python main.py --gui                            Desktop Environment
    python main.py --office                         Onix Office Pro
    python main.py --selftest                       bateria completa de testes
"""

import argparse
import json
import os
import sys
import time

ROOT = os.path.dirname(os.path.abspath(__file__))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from onixos import __version__  # noqa: E402
from onixos.config import Config  # noqa: E402
from onixos.core.intent import Action, Intent  # noqa: E402
from onixos.core.prompt_engine import PROMPT_MODES  # noqa: E402
from onixos.security.native_bridge import get_native_bridge  # noqa: E402
from onixos.security.permissions import RBAC_ROLES, SECURITY_DOMAINS  # noqa: E402
from onixos.selftest import run_selftest  # noqa: E402
from onixos.shell.console import Console, confirm_prompt  # noqa: E402
from onixos.shell.gui import OnixDesktop  # noqa: E402
from onixos.shell.theme import THEMES, ThemeEngine  # noqa: E402


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Onix OS - sistema operacional orientado a IA (Zero-Trust)")
    parser.add_argument(
        "--version",
        action="store_true",
        help="exibe versao do Onix OS e sai",
    )
    parser.add_argument(
        "--config",
        dest="config_path",
        metavar="ARQUIVO",
        help="carrega configuracao JSON customizada",
    )
    parser.add_argument(
        "--jail",
        dest="jail_dirs",
        action="append",
        metavar="PASTA",
        help="confina FilesAgent (e Landlock no Linux) as pastas informadas (pode repetir)",
    )
    parser.add_argument(
        "--exec",
        dest="exec_cmd",
        metavar="COMANDO",
        help="interpreta e executa um comando (ou '-' para ler de stdin) e sai",
    )
    parser.add_argument(
        "--json",
        dest="json_out",
        action="store_true",
        help="emite saida estruturada em JSON (use com --exec para SIEM/automacao)",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="retorna codigo de saida != 0 se houver [ERRO], [NEGADO], [CANCELADO] ou [ISOLADO]",
    )
    parser.add_argument(
        "--mode",
        choices=sorted(PROMPT_MODES),
        default=None,
        help="modo inicial de prompt (padrao, defesa, linux, conciso)",
    )
    parser.add_argument(
        "--theme",
        choices=sorted(THEMES),
        default=None,
        help="tema visual do console (cyber, obsidian, emerald, amber, mono)",
    )
    parser.add_argument(
        "--domain",
        choices=sorted(SECURITY_DOMAINS),
        default=None,
        help="dominio de seguranca estilo Qubes/OpenBSD (work, vault, untrusted, soc)",
    )
    parser.add_argument(
        "--role",
        choices=sorted(RBAC_ROLES),
        default=None,
        help="papel RBAC Zero-Trust (viewer, auditor, operator, admin)",
    )
    parser.add_argument(
        "--doctor",
        action="store_true",
        help="executa diagnostico profissional completo (System Doctor) e sai",
    )
    parser.add_argument(
        "--gui",
        action="store_true",
        help="abre o ambiente visual Desktop Environment (tkinter)",
    )
    parser.add_argument(
        "--office",
        action="store_true",
        help="abre o Onix Office Suite (Writer, Calc e Slides) diretamente",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="mostra o plano sem executar (use com --exec)",
    )
    parser.add_argument(
        "--mcp",
        action="store_true",
        help="inicia servidor MCP (Model Context Protocol JSON-RPC 2.0) sobre stdio",
    )
    parser.add_argument(
        "--mcp-once",
        action="store_true",
        help="processa uma unica requisicao MCP JSON-RPC 2.0 de stdin e sai (usado por HTTP /mcp)",
    )
    parser.add_argument(
        "--mcp-allow-write",
        action="store_true",
        help="habilita mutacoes MCP com auto-checkpoint Time-Travel (padrao: somente-leitura)",
    )
    parser.add_argument(
        "--worker",
        action="store_true",
        help="inicia worker persistente JSON-lines para execucao ultrarrapida (<15ms) pelo Web HUD",
    )
    parser.add_argument(
        "--amnesic",
        action="store_true",
        help="inicia sessao efemera estilo Tails (RAM/tmpfs) com zeragem 3-passos ao sair",
    )
    parser.add_argument(
        "--selftest",
        action="store_true",
        help="roda a bateria completa de testes",
    )
    args = parser.parse_args(argv)

    if args.version:
        print("Onix OS v%s" % __version__)
        return 0

    if args.selftest:
        return run_selftest()

    amnesic_session = None
    if args.amnesic:
        from onixos.security.amnesic_mode import AmnesicSession

        amnesic_session = AmnesicSession()
        config = amnesic_session.build_config(
            base_config=Config.from_file(args.config_path) if args.config_path else Config()
        )
    else:
        config = Config.from_file(args.config_path) if args.config_path else Config()
    if args.jail_dirs:
        config.file_jail_roots = [
            os.path.realpath(os.path.expanduser(d)) for d in args.jail_dirs if d.strip()
        ]
    if args.domain:
        config.security_domain = args.domain
    if args.role:
        config.role = args.role
    active_mode = args.mode or config.default_mode
    active_theme = args.theme or config.default_theme

    # Inicializa ponte nativa poliglota (aplica sandbox C11 se compilado)
    bridge = get_native_bridge()
    if config.file_jail_roots and sys.platform.startswith("linux"):
        bridge.apply_landlock(
            ro_paths=["/usr", "/lib", "/lib64", "/etc", "/proc", "/sys", ROOT],
            rw_paths=config.file_jail_roots,
        )

    from onixos.core.system_hub import OnixSystemHub

    hub = OnixSystemHub.boot(config, mode=active_mode, dry_run=args.dry_run)
    core, origin = hub.core, hub.origin
    policy = hub.policy
    audit_log = hub.audit_log
    router = hub.router
    prompt_engine = hub.prompt_engine

    if args.worker:
        from onixos.security.permissions import PermissionPolicy
        from onixos.security.unix_pledge import PledgeUnveilGuard

        try:
            for raw_line in sys.stdin:
                line = raw_line.strip()
                if not line:
                    continue
                t0 = time.monotonic()
                try:
                    req = json.loads(line)
                    cmd_text = str(req.get("command", "")).strip()
                    req_mode = str(req.get("mode") or active_mode).strip().lower()
                    req_dom = str(req.get("domain") or config.security_domain).strip().lower()
                    if req_dom not in SECURITY_DOMAINS:
                        req_dom = config.security_domain
                    req_role = str(req.get("role") or config.role).strip().lower()
                    if req_role not in RBAC_ROLES:
                        req_role = config.role
                    req_dry = bool(req.get("dryRun", False))
                    if req_mode in PROMPT_MODES:
                        prompt_engine.mode = req_mode
                    prev_pol = router.policy
                    prev_pg = router.pledge_guard
                    prev_dry = router.dry_run
                    try:
                        if req_dom != prev_pol.domain or req_role != prev_pol.role:
                            router.policy = PermissionPolicy(domain=req_dom, role=req_role)
                            router.pledge_guard = PledgeUnveilGuard(domain=req_dom)
                        router.dry_run = req_dry
                        intent = prompt_engine.interpret(core, cmd_text)
                        output = router.execute(intent, confirm_fn=lambda _a: False)
                    finally:
                        router.policy = prev_pol
                        router.pledge_guard = prev_pg
                        router.dry_run = prev_dry
                    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
                    has_failure = any(
                        tok in (output or "")
                        for tok in (
                            "[ERRO]", "[NEGADO]", "[NEGADO-", "[CANCELADO]",
                            "[ISOLADO]", "[LOCKDOWN-IPS]", "[LOCKDOWN-RANSOMWARE]", "[QUARENTENA-IPS]",
                        )
                    )
                    audit_ok, audit_total, _ = audit_log.verify_chain()
                    resp = {
                        "system": config.system_name,
                        "version": config.version,
                        "core": core.name,
                        "origin": origin,
                        "mode": prompt_engine.mode,
                        "security_domain": req_dom,
                        "role": req_role,
                        "dry_run": req_dry,
                        "command": cmd_text,
                        "reply": intent.reply,
                        "actions": [
                            {"agent": a.agent, "verb": a.verb, "description": a.description}
                            for a in intent.actions
                        ],
                        "output": output,
                        "ok": not has_failure,
                        "elapsed_ms": elapsed_ms,
                        "audit_chain_ok": audit_ok,
                        "audit_events": audit_total,
                        "worker_warm": True,
                    }
                except Exception as exc:
                    resp = {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc), "worker_warm": True}
                sys.stdout.write(json.dumps(resp, ensure_ascii=False) + "\n")
                sys.stdout.flush()
            return 0
        finally:
            core.shutdown()
            if amnesic_session is not None:
                amnesic_session.wipe()

    if args.mcp or args.mcp_once:
        from onixos.core.mcp_server import OnixMCPServer

        srv = OnixMCPServer(hub, allow_mutations=bool(args.mcp_allow_write))
        try:
            if args.mcp_once:
                raw_in = sys.stdin.read().strip()
                try:
                    req = json.loads(raw_in) if raw_in else {}
                except json.JSONDecodeError:
                    resp = srv._err(None, -32700, "Parse error: JSON invalido")
                else:
                    resp = srv.handle_request(req)
                if resp is not None:
                    print(json.dumps(resp, ensure_ascii=False))
                return 0
            return srv.serve_stdio()
        finally:
            core.shutdown()
            if amnesic_session is not None:
                amnesic_session.wipe()

    if args.doctor:
        try:
            out = router.execute(Intent("doctor", "", [Action("system", "doctor", {}, description="system doctor")]))
            print(out)
            return 1 if "[FAIL]" in out else 0
        finally:
            core.shutdown()
            if amnesic_session is not None:
                amnesic_session.wipe()

    if args.exec_cmd is not None:
        cmd_text = sys.stdin.read().strip() if args.exec_cmd == "-" else args.exec_cmd
        t0 = time.monotonic()
        try:
            intent = prompt_engine.interpret(core, cmd_text)
            output = router.execute(intent, confirm_fn=confirm_prompt)
            elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
            has_failure = any(
                tok in (output or "")
                for tok in (
                    "[ERRO]", "[NEGADO]", "[NEGADO-", "[CANCELADO]",
                    "[ISOLADO]", "[LOCKDOWN-IPS]", "[LOCKDOWN-RANSOMWARE]", "[QUARENTENA-IPS]",
                )
            )
            if args.json_out:
                audit_ok, audit_total, _ = audit_log.verify_chain()
                payload = {
                    "system": config.system_name,
                    "version": config.version,
                    "core": core.name,
                    "origin": origin,
                    "mode": prompt_engine.mode,
                    "security_domain": config.security_domain,
                    "role": config.role,
                    "dry_run": bool(args.dry_run),
                    "command": cmd_text,
                    "reply": intent.reply,
                    "actions": [
                        {"agent": a.agent, "verb": a.verb, "description": a.description}
                        for a in intent.actions
                    ],
                    "output": output,
                    "ok": not has_failure,
                    "elapsed_ms": elapsed_ms,
                    "audit_chain_ok": audit_ok,
                    "audit_events": audit_total,
                }
                print(json.dumps(payload, indent=2, ensure_ascii=False))
            else:
                if intent.reply and intent.actions:
                    print(intent.reply)
                print(output)
            return 2 if (args.strict and has_failure) else 0
        finally:
            core.shutdown()
            if amnesic_session is not None:
                amnesic_session.wipe()

    if args.office:
        from onixos.office.gui_app import run_standalone_office

        try:
            return run_standalone_office(config)
        finally:
            core.shutdown()
            if amnesic_session is not None:
                amnesic_session.wipe()

    if args.gui:
        return OnixDesktop(config, core, origin, router, prompt_engine=prompt_engine).run()

    Console(
        config,
        core,
        origin,
        router,
        prompt_engine=prompt_engine,
        theme=ThemeEngine(active_theme),
    ).run()
    return 0


if __name__ == "__main__":
    sys.exit(main())
