"""StubCore - nucleo provisorio deterministico (sem IA).

Tambem serve de referencia do formato de Intent/Action que a Onix
deve produzir.
"""

import os

from onixos.core.ai_core import AICore
from onixos.core.help_system import HelpSystem
from onixos.core.intent import Action, Intent

HELP_TEXT = (
    "Comandos suportados:\n"
    "  abrir <app>\n"
    "  listar [pasta]\n"
    "  ler <arquivo>\n"
    "  metadados <caminho> | buscar <termo> [pasta] | buscar-meta <filtro>\n"
    "  escrever <arquivo> : <conteudo>\n"
    "  copiar <origem> -> <destino> | mover <origem> -> <destino>\n"
    "  criar pasta <nome>\n"
    "  sistema [snapshot | doctor] | status | sysinfo\n"
    "  processos [filtro] | processo <pid> | cgroups | portas-pid\n"
    "  hardware [inventario | usb | energia | discos]\n"
    "  rede [interfaces | rotas | dns | firewall]\n"
    "  office [status | calc <expr> | stats <arq> | doc <arq> [tpl] | docx <arq> | xlsx <arq> | slides <arq>]\n"
    "  cofre [status | listar | selar <chave> <valor> <senha> | abrir <chave> <senha>]\n"
    "  eco <texto>\n"
    "Defesa e auditoria local:\n"
    "  fim baseline [pasta]\n"
    "  fim verificar [pasta]\n"
    "  segredos [pasta]\n"
    "  entropia [pasta]\n"
    "  auditoria [verificar | log [n] | siem [n]]\n"
    "  hardening | postura\n"
    "  relatorio [json] | nativos | tcb | atestar | caps | ignition\n"
    "  Unix/BSD/Plan9: pledge | veriexec | smf | 9p [/onix/...] | dtrace | unix\n"
    "  Cerebro Onix IA 16D: onix-ia | cerebro | hub [json] | watchdog | compliance [json] | ferramentas | plataforma | nu <tab> | rg <rx>\n"
    "  Time-Travel & MCP  : timeline [n] | diff <step> | proof <step> | rollback <step> | replay <step> [dom] | mcp\n"
    "  Kali SecOps / DFIR : kali [status | hash <h> | triage <arq> | yara <arq> | ports | http <url> | tls <host>]\n"
    "  Ajuda & Comandos   : ajuda [termo] | comandos [categoria] | guia [tema] | tour\n"
    "  simular <agente> <verbo>\n"
    "  senha <candidata>\n"
    "  hexdump <arquivo> [bytes]\n"
    "  cabecalho <arquivo>\n"
    "Contra-espionagem e contra-medidas:\n"
    "  escudo isca [pasta] | verificar | analisar <texto> | persistencia | exfiltracao | matriz | ips | lockdown | liberar\n"
    "  forense-pack <arq.zip> | forense-verificar <arq.zip>\n"
    "Base Linux / hardening / forense:\n"
    "  linux info | servicos | kernel | forense | privacidade | recursos | systemd | compat\n"
    "Prompts avancados:\n"
    "  @<template> [arg]  (ex: @auditoria-completa, @triagem-pasta .)\n"
    "  cmd1 ; cmd2        (encadeamento seguro) | variaveis $PWD $HOME $USER"
)


class StubCore(AICore):
    name = "stub"

    def __init__(self):
        self._help = HelpSystem()

    def interpret(self, user_input: str) -> Intent:
        text = (user_input or "").strip()
        intent = Intent(raw_input=user_input or "")
        if not text:
            intent.reply = HELP_TEXT
            return intent

        parts = text.split(None, 1)
        cmd = parts[0].lower()
        rest = parts[1].strip() if len(parts) > 1 else ""

        if cmd == "abrir" and rest:
            app = rest.lower()
            intent.reply = "Abrindo %s..." % app
            intent.actions.append(
                Action("apps", "open", {"app": app}, description="abrir %s" % app)
            )
        elif cmd == "listar":
            path = rest or "."
            intent.reply = "Listando %s..." % path
            intent.actions.append(
                Action("files", "list", {"path": path}, description="listar %s" % path)
            )
        elif cmd == "ler" and rest:
            intent.reply = "Lendo %s..." % rest
            intent.actions.append(
                Action("files", "read", {"path": rest}, description="ler %s" % rest)
            )
        elif cmd in ("metadados", "stat") and rest:
            intent.reply = "Coletando metadados de %s..." % rest
            intent.actions.append(
                Action("files", "stat", {"path": rest}, description="metadados de %s" % rest)
            )
        elif cmd in ("buscar", "find") and rest:
            sparts = rest.split(None, 1)
            q = sparts[0]
            target = sparts[1].strip() if len(sparts) > 1 else "."
            intent.reply = "Buscando '%s' em %s..." % (q, target)
            intent.actions.append(
                Action("files", "search", {"query": q, "path": target}, description="buscar %s em %s" % (q, target))
            )
        elif cmd in ("buscar-meta", "meta", "bfs"):
            intent.reply = "Consultando indice de metadados BFS (estilo Haiku OS)..."
            intent.actions.append(
                Action("files", "meta_query", {"expr": rest, "path": "."}, description="buscar-meta %s" % (rest or "*"))
            )
        elif cmd == "escrever" and ":" in rest:
            if " : " in rest:
                path, content = rest.split(" : ", 1)
            elif len(rest) >= 3 and rest[1] == ":" and ":" in rest[2:]:
                sep_i = rest.find(":", 2)
                path, content = rest[:sep_i], rest[sep_i + 1 :]
            else:
                path, content = rest.split(":", 1)
            path, content = path.strip(), content.strip()
            if not path:
                intent.reply = "Uso: escrever <arquivo> : <conteudo>"
                return intent
            intent.reply = "Escrevendo em %s..." % path
            intent.actions.append(
                Action(
                    "files",
                    "write",
                    {"path": path, "content": content},
                    description="escrever %d caracteres em %s" % (len(content), path),
                )
            )
        elif cmd in ("copiar", "copy", "cp") and ("->" in rest or ":" in rest):
            sep = "->" if "->" in rest else ":"
            src, dst = rest.split(sep, 1)
            src, dst = src.strip(), dst.strip()
            if not src or not dst:
                intent.reply = "Uso: copiar <origem> -> <destino>"
                return intent
            intent.reply = "Copiando %s para %s..." % (src, dst)
            intent.actions.append(
                Action("files", "copy", {"src": src, "dst": dst}, description="copiar %s para %s" % (src, dst))
            )
        elif cmd in ("mover", "recortar", "move", "mv") and ("->" in rest or ":" in rest):
            sep = "->" if "->" in rest else ":"
            src, dst = rest.split(sep, 1)
            src, dst = src.strip(), dst.strip()
            if not src or not dst:
                intent.reply = "Uso: mover <origem> -> <destino>"
                return intent
            intent.reply = "Movendo %s para %s..." % (src, dst)
            intent.actions.append(
                Action("files", "move", {"src": src, "dst": dst}, description="mover %s para %s" % (src, dst))
            )
        elif cmd == "criar" and rest.lower().startswith("pasta "):
            name = rest[6:].strip()
            if not name:
                intent.reply = "Uso: criar pasta <nome>"
                return intent
            intent.reply = "Criando pasta %s..." % name
            intent.actions.append(
                Action("files", "mkdir", {"path": name}, description="criar pasta %s" % name)
            )
        elif cmd in ("sistema", "status", "sysinfo"):
            if rest.lower() in ("snapshot", "estado", "manifesto"):
                intent.reply = "Gerando snapshot declarativo de estado (SHA-256)..."
                intent.actions.append(
                    Action("system", "state_snapshot", {}, description="snapshot declarativo de estado")
                )
            elif rest.lower() in ("doctor", "diagnostico", "saude"):
                intent.reply = "Executando System Doctor (diagnostico profissional)..."
                intent.actions.append(
                    Action("system", "doctor", {}, description="diagnostico profissional do sistema")
                )
            else:
                intent.reply = "Coletando informacoes do sistema..."
                intent.actions.append(
                    Action("system", "info", {}, description="informacoes do sistema")
                )
        elif cmd == "doctor":
            intent.reply = "Executando System Doctor (diagnostico profissional)..."
            intent.actions.append(
                Action("system", "doctor", {}, description="diagnostico profissional do sistema")
            )
        elif cmd == "snapshot":
            intent.reply = "Gerando snapshot declarativo de estado (SHA-256)..."
            intent.actions.append(
                Action("system", "state_snapshot", {}, description="snapshot declarativo de estado")
            )
        elif cmd in ("processos", "ps"):
            intent.reply = "Listando processos ativos..."
            intent.actions.append(
                Action("process", "list", {"filter_name": rest}, description="listar processos")
            )
        elif cmd in ("processo", "pid"):
            pid_val = int(rest) if rest.isdigit() else 0
            intent.reply = "Inspecionando processo PID %s..." % (pid_val or "atual")
            intent.actions.append(
                Action("process", "inspect", {"pid": pid_val}, description="inspecionar processo %s" % (pid_val or "atual"))
            )
        elif cmd in ("cgroups", "cgroup"):
            intent.reply = "Auditando cgroups v2 e pressao de recursos..."
            intent.actions.append(
                Action("process", "cgroups", {}, description="auditar cgroups v2")
            )
        elif cmd in ("portas-pid", "ports-map", "portaspid"):
            intent.reply = "Mapeando portas TCP em escuta para PIDs..."
            intent.actions.append(
                Action("process", "ports_map", {}, description="mapear portas TCP para PIDs")
            )
        elif cmd in ("hardware", "hw"):
            sub = rest.split()[0].lower() if rest else "inventario"
            hw_map = {
                "inventario": ("inventory", "Coletando inventario de hardware..."),
                "inventory": ("inventory", "Coletando inventario de hardware..."),
                "usb": ("usb_audit", "Auditando dispositivos USB..."),
                "energia": ("power_status", "Consultando status de energia e termica..."),
                "power": ("power_status", "Consultando status de energia e termica..."),
                "bateria": ("power_status", "Consultando status de energia e termica..."),
                "discos": ("storage_health", "Auditando discos e montagens..."),
                "storage": ("storage_health", "Auditando discos e montagens..."),
                "audio": ("media_bt", "Auditando audio e Bluetooth..."),
                "bluetooth": ("media_bt", "Auditando audio e Bluetooth..."),
            }
            if sub in hw_map:
                verb, msg = hw_map[sub]
                intent.reply = msg
                intent.actions.append(Action("hardware", verb, {}, description="hardware %s" % sub))
            else:
                intent.reply = "Uso: hardware [inventario | usb | energia | discos | audio | bluetooth]"
        elif cmd in ("rede", "net", "network"):
            sub = rest.split()[0].lower() if rest else "interfaces"
            net_map = {
                "interfaces": ("interfaces", "Consultando interfaces de rede..."),
                "ifaces": ("interfaces", "Consultando interfaces de rede..."),
                "rotas": ("routes", "Consultando tabela de roteamento IPv4..."),
                "routes": ("routes", "Consultando tabela de roteamento IPv4..."),
                "dns": ("dns_check", "Auditando DNS e resolucao local..."),
                "firewall": ("firewall_status", "Verificando postura de firewall..."),
                "fw": ("firewall_status", "Verificando postura de firewall..."),
                "vpn": ("vpn_wifi", "Auditando tuneis VPN e Wi-Fi..."),
                "wifi": ("vpn_wifi", "Auditando tuneis VPN e Wi-Fi..."),
                "doh": ("dns_doh", "Auditando DNS criptografado (DoH/DoT)..."),
                "killswitch": ("vpn_killswitch", "Consultando politica VPN Kill-Switch..."),
                "l7": ("l7_status", "Consultando Firewall Aplicacional L7..."),
            }
            if sub in net_map:
                verb, msg = net_map[sub]
                intent.reply = msg
                intent.actions.append(Action("network", verb, {}, description="rede %s" % sub))
            else:
                intent.reply = "Uso: rede [interfaces | rotas | dns | firewall | vpn | wifi]"
        elif cmd == "office":
            oparts = rest.split(None, 1)
            sub = oparts[0].lower() if oparts else "status"
            arg = oparts[1].strip() if len(oparts) > 1 else ""
            if sub == "status":
                intent.reply = "Consultando Onix Office Suite..."
                intent.actions.append(Action("office", "status", {}, description="status do Onix Office"))
            elif sub == "calc" and arg:
                install_root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
                is_sheet_file = (
                    os.path.isfile(arg)
                    or os.path.isfile(os.path.join(install_root, arg))
                    or arg.lower().endswith((".onixsheet", ".xlsx", ".csv", ".enc"))
                )
                if is_sheet_file:
                    intent.reply = "Avaliando planilha %s..." % arg
                    intent.actions.append(Action("office", "calc_eval", {"path": arg}, description="avaliar planilha %s" % arg))
                else:
                    intent.reply = "Calculando formula %s..." % arg
                    intent.actions.append(Action("office", "calc_eval", {"expr": arg}, description="calcular %s" % arg))
            elif sub == "stats" and arg:
                intent.reply = "Calculando estatisticas de %s..." % arg
                intent.actions.append(Action("office", "doc_stats", {"path": arg}, description="estatisticas de %s" % arg))
            elif sub == "doc" and arg:
                dp = arg.split(None, 1)
                p_out = dp[0]
                tpl = dp[1].strip() if len(dp) > 1 else "relatorio"
                intent.reply = "Criando documento %s (modelo %s)..." % (p_out, tpl)
                intent.actions.append(Action("office", "new_doc", {"path": p_out, "template": tpl}, description="criar documento %s" % p_out))
            elif sub == "docx" and arg:
                dp = arg.split(None, 1)
                src_p = dp[0]
                dst_p = dp[1].strip() if len(dp) > 1 else ""
                intent.reply = "Exportando %s para DOCX..." % src_p
                intent.actions.append(Action("office", "export_docx", {"src": src_p, "dst": dst_p}, description="exportar DOCX de %s" % src_p))
            elif sub in ("typst", "typ") and arg:
                dp = arg.split(None, 1)
                src_p = dp[0]
                dst_p = dp[1].strip() if len(dp) > 1 else ""
                intent.reply = "Exportando %s para Typst (.typ)..." % src_p
                intent.actions.append(Action("office", "export_typst", {"src": src_p, "dst": dst_p}, description="exportar Typst de %s" % src_p))
            elif sub == "xlsx" and arg:
                dp = arg.split(None, 1)
                dst_p = dp[0]
                tpl = dp[1].strip() if len(dp) > 1 else "orcamento"
                intent.reply = "Exportando planilha XLSX %s..." % dst_p
                intent.actions.append(Action("office", "export_xlsx", {"dst": dst_p, "template": tpl}, description="exportar XLSX %s" % dst_p))
            elif sub == "slides" and arg:
                dp = arg.split(None, 1)
                p_out = dp[0]
                tpl = dp[1].strip() if len(dp) > 1 else "pitch"
                intent.reply = "Criando apresentacao %s (modelo %s)..." % (p_out, tpl)
                intent.actions.append(Action("office", "new_deck", {"path": p_out, "template": tpl}, description="criar slides %s" % p_out))
            elif sub == "html" and arg:
                dp = arg.split(None, 1)
                src_p = dp[0]
                dst_p = dp[1].strip() if len(dp) > 1 else ""
                intent.reply = "Exportando apresentacao %s para HTML..." % src_p
                intent.actions.append(Action("office", "export_deck_html", {"src": src_p, "dst": dst_p}, description="exportar slides HTML de %s" % src_p))
            elif sub == "pptx" and arg:
                dp = arg.split(None, 1)
                src_p = dp[0]
                dst_p = dp[1].strip() if len(dp) > 1 else ""
                intent.reply = "Exportando apresentacao %s para PPTX..." % src_p
                intent.actions.append(Action("office", "export_pptx", {"src": src_p, "dst": dst_p}, description="exportar PPTX de %s" % src_p))
            elif sub == "pdf" and arg:
                dp = arg.split(None, 1)
                src_p = dp[0]
                dst_p = dp[1].strip() if len(dp) > 1 else ""
                intent.reply = "Exportando %s para PDF..." % src_p
                intent.actions.append(Action("office", "export_pdf", {"src": src_p, "dst": dst_p}, description="exportar PDF de %s" % src_p))
            elif sub == "pivot" and arg:
                dp = arg.split()
                p_in = dp[0]
                gc = dp[1] if len(dp) > 1 else "H"
                vc = dp[2] if len(dp) > 2 else "G"
                intent.reply = "Gerando Tabela Dinamica (Pivot %s por %s)..." % (vc, gc)
                intent.actions.append(Action("office", "calc_pivot", {"path": p_in, "group_col": gc, "value_col": vc}, description="pivot %s (%s/%s)" % (p_in, gc, vc)))
            elif sub in ("ia", "ai") and arg:
                intent.reply = "Consultando Assistente de IA Zero-Trust do Onix Office..."
                intent.actions.append(Action("office", "ai_formula", {"prompt": arg}, description="IA office: %s" % arg[:40]))
            elif sub in ("guard", "auditar", "lgpd") and arg:
                intent.reply = "Executando ONIX Sovereign Guard (LGPD + Anti-Injection Indireta)..."
                cand = arg.strip()
                looks_like_path = (
                    " " not in cand
                    and (
                        os.path.isfile(os.path.expanduser(cand))
                        or "/" in cand
                        or "\\" in cand
                        or cand.lower().endswith((".onixdoc", ".docx", ".md", ".txt", ".json", ".py"))
                    )
                )
                if looks_like_path:
                    intent.actions.append(Action("office", "sovereign_guard", {"path": cand}, description="Sovereign Guard arquivo"))
                else:
                    intent.actions.append(Action("office", "sovereign_guard", {"text": arg}, description="Sovereign Guard texto"))
            else:
                intent.reply = "Uso: office [status | calc <expr|arq> | pivot <arq> [colG colV] | guard <arq|texto> | stats <arq> | doc <arq> [tpl] | docx/typst/xlsx/slides/pptx/pdf/html ...]"
        elif cmd in ("pacotes", "pkg", "loja", "tcc"):
            pparts = rest.split()
            sub = pparts[0].lower() if pparts else ("tcc" if cmd == "tcc" else "backends")
            if cmd == "tcc":
                pparts = ["tcc"] + pparts
                sub = "tcc"
            if sub in ("backends", "status", "gerenciadores"):
                intent.reply = "Detectando gerenciadores de pacotes e sandbox..."
                intent.actions.append(Action("packages", "backends", {}, description="gerenciadores de pacotes"))
            elif sub in ("listar", "list", "instalados"):
                q = " ".join(pparts[1:]) if len(pparts) > 1 else ""
                intent.reply = "Listando pacotes instalados..."
                intent.actions.append(Action("packages", "list_installed", {"limit": 20, "query": q}, description="listar pacotes"))
            elif sub in ("catalogo", "loja", "store"):
                intent.reply = "Consultando catalogo curado da Onix Sandbox Store..."
                intent.actions.append(Action("packages", "store_catalog", {}, description="catalogo sandbox store"))
            elif sub in ("plano", "plan") and len(pparts) >= 2:
                intent.reply = "Gerando plano transacional de instalacao para %s..." % pparts[1]
                intent.actions.append(Action("packages", "install_plan", {"app": pparts[1]}, description="plano instalar %s" % pparts[1]))
            elif sub in ("instalar", "install") and len(pparts) >= 2:
                intent.reply = "Preparando instalacao controlada de %s (s/N + TCC)..." % pparts[1]
                intent.actions.append(Action("packages", "install_app", {"app": pparts[1], "execute": False}, description="instalar %s" % pparts[1]))
            elif sub == "tcc":
                if len(pparts) >= 5 and pparts[1].lower() in ("set", "definir"):
                    app_n = pparts[2]
                    cap_n = pparts[3].lower()
                    val_b = pparts[4].lower() in ("1", "true", "on", "sim", "allow", "permitir")
                    intent.reply = "Atualizando permissao TCC %s.%s=%s..." % (app_n, cap_n, val_b)
                    intent.actions.append(
                        Action(
                            "packages",
                            "tcc_set",
                            {"app": app_n, "capability": cap_n, "allowed": val_b},
                            description="tcc %s %s=%s" % (app_n, cap_n, val_b),
                        )
                    )
                else:
                    app_f = pparts[1] if len(pparts) > 1 else ""
                    intent.reply = "Consultando permissoes TCC / Flatseal..."
                    intent.actions.append(Action("packages", "tcc_status", {"app": app_f}, description="status TCC"))
            else:
                intent.reply = "Uso: pacotes [backends | listar [filtro] | catalogo | tcc [app] | tcc set <app> <perm> <on|off>]"
        elif cmd in ("geracoes", "generations", "imutabilidade"):
            gparts = rest.split()
            sub = gparts[0].lower() if gparts else ("audit" if cmd == "imutabilidade" else "listar")
            if sub in ("audit", "status", "imutabilidade"):
                intent.reply = "Auditando imutabilidade A/B e boot verificado..."
                intent.actions.append(Action("system", "immutability_audit", {}, description="auditoria de imutabilidade"))
            elif sub in ("criar", "create", "nova"):
                lbl = " ".join(gparts[1:]) if len(gparts) > 1 else "manual"
                intent.reply = "Criando geracao imutavel (%s)..." % lbl
                intent.actions.append(Action("system", "generation_create", {"label": lbl}, description="criar geracao %s" % lbl))
            elif sub == "diff":
                ga = gparts[1] if len(gparts) > 1 else ""
                gb = gparts[2] if len(gparts) > 2 else ""
                intent.reply = "Comparando geracoes imutaveis..."
                intent.actions.append(Action("system", "generation_diff", {"gen_a": ga, "gen_b": gb}, description="diff geracoes"))
            elif sub == "rollback" and len(gparts) >= 2:
                gid = gparts[1]
                intent.reply = "Executando rollback verificado para %s..." % gid
                intent.actions.append(Action("system", "generation_rollback", {"gen_id": gid}, description="rollback para %s" % gid))
            else:
                intent.reply = "Listando geracoes imutaveis Onix A/B..."
                intent.actions.append(Action("system", "generations", {}, description="listar geracoes"))
        elif cmd in ("identidade", "identity", "pam", "fido2"):
            intent.reply = "Auditando identidade, multi-usuario, PAM e FIDO2..."
            intent.actions.append(Action("defense", "identity_audit", {}, description="auditoria de identidade"))
        elif cmd in ("fwl7", "l7"):
            lparts = rest.split()
            sub = lparts[0].lower() if lparts else "status"
            if sub in ("set", "regra") and len(lparts) >= 3:
                app_n = lparts[1]
                act_n = lparts[2].lower()
                dst_n = lparts[3] if len(lparts) > 3 else "*"
                prt_n = lparts[4] if len(lparts) > 4 else "*"
                intent.reply = "Atualizando regra L7 %s -> %s:%s = %s..." % (app_n, dst_n, prt_n, act_n)
                intent.actions.append(Action("network", "l7_rule_set", {"app": app_n, "action": act_n, "dest": dst_n, "port": prt_n}, description="regra L7 %s %s" % (app_n, act_n)))
            elif sub in ("check", "testar") and len(lparts) >= 2:
                app_n = lparts[1]
                dst_n = lparts[2] if len(lparts) > 2 else "*"
                prt_n = lparts[3] if len(lparts) > 3 else "443"
                intent.reply = "Testando conexao outbound L7 de %s..." % app_n
                intent.actions.append(Action("network", "l7_check", {"app": app_n, "dest": dst_n, "port": prt_n}, description="testar L7 %s" % app_n))
            else:
                intent.reply = "Consultando Firewall Aplicacional L7..."
                intent.actions.append(Action("network", "l7_status", {}, description="status firewall L7"))
        elif cmd in ("kali", "secops", "dfir", "hashid"):
            kparts = rest.split()
            if cmd == "hashid":
                kparts = ["hash"] + kparts
            sub = kparts[0].lower() if kparts else "status"
            if sub in ("status", "tools", "ferramentas", "categorias"):
                intent.reply = "Consultando Suite Kali Linux SecOps & DFIR..."
                intent.actions.append(Action("secops", "kali_status", {}, description="status Kali SecOps"))
            elif sub in ("hash", "hashid") and len(kparts) >= 2:
                sample = " ".join(kparts[1:])
                intent.reply = "Identificando formato de hash (estilo Kali hashid)..."
                intent.actions.append(Action("secops", "hash_id", {"sample": sample}, description="identificar hash"))
            elif sub in ("triage", "triagem", "forense", "arquivo") and len(kparts) >= 2:
                fp = " ".join(kparts[1:])
                intent.reply = "Executando triagem forense DFIR em %s..." % fp
                intent.actions.append(Action("secops", "file_triage", {"path": fp}, description="triagem DFIR %s" % fp))
            elif sub in ("ports", "portas"):
                h = kparts[1] if len(kparts) > 1 else "127.0.0.1"
                intent.reply = "Auditando portas loopback em %s..." % h
                intent.actions.append(Action("secops", "local_ports", {"host": h}, description="auditoria portas %s" % h))
            elif sub == "http" and len(kparts) >= 2:
                u = kparts[1]
                intent.reply = "Auditando cabecalhos HTTP de seguranca em %s..." % u
                intent.actions.append(Action("secops", "http_audit", {"url": u}, description="auditoria HTTP %s" % u))
            elif sub in ("tls", "ssl") and len(kparts) >= 2:
                h = kparts[1]
                prt = int(kparts[2]) if len(kparts) > 2 and kparts[2].isdigit() else 443
                intent.reply = "Auditando TLS/SSL e certificado X.509 de %s:%d..." % (h, prt)
                intent.actions.append(Action("secops", "tls_audit", {"host": h, "port": prt}, description="auditoria TLS %s" % h))
            elif sub == "yara" and len(kparts) >= 2:
                fp = " ".join(kparts[1:])
                intent.reply = "Executando varredura defensiva YARA-X em %s..." % fp
                intent.actions.append(Action("secops", "yara_scan", {"path": fp}, description="yara %s" % fp))
            else:
                intent.reply = "Uso: kali [status | hash <amostra> | triage <arquivo> | yara <arquivo> | ports [127.0.0.1] | http <url> | tls <host> [porta]]"
        elif cmd in ("memoria", "ram", "disco", "discos", "armazenamento"):
            intent.reply = "Lendo uso de Memoria RAM, Swap e Armazenamento em Disco..."
            intent.actions.append(Action("system", "memory_disk", {}, description="leitura de memoria e disco"))
        elif cmd in ("gaming", "gpu"):
            intent.reply = "Auditando pilha GPU e dominio Gaming isolado..."
            intent.actions.append(Action("hardware", "gaming_check", {}, description="auditoria gaming GPU"))
        elif cmd in ("frota", "fleet"):
            intent.reply = "Verificando conformidade corporativa de frota (Ed25519)..."
            intent.actions.append(Action("defense", "fleet_status", {}, description="conformidade frota"))
        elif cmd == "fido2-gate":
            intent.reply = "Consultando portao de aprovacao FIDO2/Hardware-Key..."
            intent.actions.append(Action("defense", "fido2_status", {}, description="status portao FIDO2"))
        elif cmd in ("tcb", "framekernel"):
            intent.reply = "Auditando TCB e proporcao Memory-Safe (estilo Asterinas / Redox OS)..."
            intent.actions.append(Action("defense", "tcb_audit", {}, description="auditoria TCB Asterinas"))
        elif cmd in ("atestar", "attest", "attestation"):
            intent.reply = "Gerando quote de atestacao criptografica Ed25519 (estilo GrapheneOS Auditor)..."
            intent.actions.append(Action("defense", "attestation", {}, description="atestacao Ed25519 GrapheneOS"))
        elif cmd in ("caps", "capabilities", "sel4"):
            intent.reply = "Consultando CapabilityBroker delegavel/revogavel (estilo seL4)..."
            intent.actions.append(Action("defense", "cap_status", {}, description="status CapabilityBroker seL4"))
        elif cmd == "ignition":
            intent.reply = "Exportando manifesto declarativo first-boot Ignition (estilo Flatcar)..."
            intent.actions.append(Action("system", "ignition_template", {}, description="manifesto Ignition Flatcar"))
        elif cmd in ("pledge", "unveil", "capsicum"):
            intent.reply = "Verificando guarda pledge(2)/unveil(2) + Capsicum (OpenBSD / FreeBSD)..."
            intent.actions.append(Action("defense", "pledge_status", {}, description="status pledge/unveil/capsicum"))
        elif cmd == "veriexec":
            intent.reply = "Auditando assinaturas SHA-256 Veriexec / SSV (NetBSD / Darwin)..."
            intent.actions.append(Action("defense", "veriexec_audit", {}, description="auditoria NetBSD Veriexec"))
        elif cmd in ("smf", "svcs", "reincarnator"):
            intent.reply = "Consultando grafo de servicos SMF & Reincarnation Server (illumos / MINIX 3)..."
            intent.actions.append(Action("system", "smf_status", {}, description="status SMF e Reincarnation Server"))
        elif cmd in ("9p", "plan9"):
            vp = rest or "/onix"
            intent.reply = "Lendo namespace virtual Plan 9 (9P): %s..." % vp
            intent.actions.append(Action("files", "plan9_read", {"vpath": vp}, description="ler 9P %s" % vp))
        elif cmd == "dtrace":
            intent.reply = "Coletando sondas dinamicas e histograma quantize() (estilo DTrace)..."
            intent.actions.append(Action("system", "dtrace_summary", {}, description="relatorio sondas DTrace"))
        elif cmd in ("unix", "bsd"):
            intent.reply = "Auditando compatibilidade e arquitetura Unix/BSD/POSIX..."
            intent.actions.append(Action("system", "unix_audit", {}, description="auditoria arquitetura Unix/BSD"))
        elif cmd in ("cerebro", "brain", "onix-ia", "onixia", "connectoma", "16d"):
            intent.reply = "Consultando Onix IA (16D / 512 camadas)..."
            intent.actions.append(Action("system", "brain_status", {}, description="status Onix IA 16D"))
        elif cmd in ("pensar", "lembrar", "memorizar", "calcular", "consolidar", "contexto"):
            intent.reply = "[INFO] Comando cognitivo '%s' requer nucleo Onix IA ativo (desative --strict para modo 16D completo)." % cmd
        elif cmd in ("hub", "integracao", "ecossistema"):
            fmt = "json" if rest.strip().lower() == "json" else "text"
            intent.reply = "Consultando Hub Unificado do Onix OS (%s)..." % fmt
            intent.actions.append(Action("system", "hub_status", {"fmt": fmt}, description="status Hub Unificado (%s)" % fmt))
        elif cmd in ("watchdog", "vigia"):
            intent.reply = "Executando ciclo de Watchdog & Auto-Cura SMF..."
            intent.actions.append(Action("system", "watchdog", {"auto_heal": True}, description="executar SystemWatchdog"))
        elif cmd in ("timeline", "linha-do-tempo", "timetravel"):
            lim = int(rest) if rest.isdigit() else 12
            intent.reply = "Consultando linha do tempo Time-Travel (%d passos)..." % lim
            intent.actions.append(Action("system", "timeline", {"limit": lim}, description="timeline %d passos" % lim))
        elif cmd in ("rollback", "desfazer") and rest:
            sid = rest.split()[0].strip()
            intent.reply = "Executando Time-Travel Rollback atomico para %s..." % sid
            intent.actions.append(Action("system", "time_rollback", {"step_id": sid}, description="rollback %s" % sid))
        elif cmd in ("replay", "reexecutar") and rest:
            rp = rest.split()
            sid = rp[0].strip()
            dom_r = rp[1].strip() if len(rp) > 1 else ""
            role_r = rp[2].strip() if len(rp) > 2 else ""
            intent.reply = "Executando Replay Deterministico de %s..." % sid
            intent.actions.append(Action("system", "time_replay", {"step_id": sid, "domain": dom_r, "role": role_r}, description="replay %s" % sid))
        elif cmd in ("replay-matrix", "matriz-replay") and rest:
            sid = rest.split()[0].strip()
            intent.reply = "Executando Replay Matrix (5 dominios x 4 papeis RBAC) para %s..." % sid
            intent.actions.append(Action("system", "time_replay_matrix", {"step_id": sid}, description="replay-matrix %s" % sid))
        elif cmd in ("rollback-burst", "reverter-rajada"):
            cnt = int(rest.split()[0]) if rest and rest.split()[0].isdigit() else 5
            intent.reply = "Revertendo ultimos %d passos reversiveis (Burst Rollback)..." % cnt
            intent.actions.append(Action("system", "time_burst_rollback", {"count": cnt}, description="burst rollback %d" % cnt))
        elif cmd in ("merkle", "ancora"):
            intent.reply = "Calculando raiz Merkle SHA-256 + assinatura Ed25519..."
            intent.actions.append(Action("system", "time_merkle", {}, description="ancora Merkle Ed25519"))
        elif cmd in ("branch", "branches"):
            bp = rest.split()
            bsub = bp[0].lower() if bp else "listar"
            if bsub in ("listar", "list", "status"):
                intent.reply = "Listando branches efemeros Time-Travel..."
                intent.actions.append(Action("system", "branch_list", {}, description="listar branches Time-Travel"))
            elif bsub in ("criar", "create", "new") and len(bp) >= 2:
                intent.reply = "Criando branch Time-Travel '%s'..." % bp[1]
                intent.actions.append(Action("system", "branch_create", {"name": bp[1], "files": bp[2:]}, description="criar branch %s" % bp[1]))
            elif bsub == "stage" and len(bp) >= 4:
                b_rest = rest.split(None, 3)
                intent.reply = "Gravando alteracao isolada no branch '%s'..." % b_rest[1]
                intent.actions.append(Action("system", "branch_stage", {"name": b_rest[1], "path": b_rest[2], "content": b_rest[3]}, description="stage branch %s" % b_rest[1]))
            elif bsub in ("merge", "aplicar") and len(bp) >= 2:
                intent.reply = "Aplicando merge atomico do branch '%s' (requer s/N)..." % bp[1]
                intent.actions.append(Action("system", "branch_merge", {"name": bp[1]}, requires_confirm=True, description="merge branch %s" % bp[1]))
            elif bsub in ("descartar", "discard", "rm") and len(bp) >= 2:
                intent.reply = "Descartando branch Time-Travel '%s'..." % bp[1]
                intent.actions.append(Action("system", "branch_discard", {"name": bp[1]}, description="descartar branch %s" % bp[1]))
            else:
                intent.reply = "Uso: branch [listar | criar <nome> [arqs...] | stage <nome> <arq> <texto> | merge <nome> | descartar <nome>]"
        elif cmd == "shamir":
            sp = rest.split()
            ssub = sp[0].lower() if sp else ""
            if ssub in ("dividir", "split") and len(sp) >= 4 and sp[1].isdigit() and sp[2].isdigit():
                k_s, n_s = int(sp[1]), int(sp[2])
                pw_s = " ".join(sp[3:])
                intent.reply = "Dividindo segredo via Shamir GF(256) (%d-de-%d)..." % (k_s, n_s)
                intent.actions.append(Action("vault", "shamir_split", {"passphrase": pw_s, "threshold": k_s, "shares": n_s}, description="Shamir split %d/%d" % (k_s, n_s)))
            elif ssub in ("recuperar", "recover") and len(sp) >= 3:
                intent.reply = "Reconstruindo segredo via Shamir GF(256)..."
                intent.actions.append(Action("vault", "shamir_recover", {"shares": sp[1:]}, description="Shamir recover"))
            else:
                intent.reply = "Uso: shamir dividir <M> <N> <passphrase> | shamir recuperar <frag1> <frag2> ..."
        elif cmd in ("plugins", "plugin-sdk"):
            intent.reply = "Consultando Onix Signed Plugin SDK..."
            intent.actions.append(Action("system", "plugin_status", {}, description="status Plugin SDK"))
        elif cmd in ("politicas", "opa"):
            intent.reply = "Consultando Motor de Politicas Declarativas (OPA/Rego-lite)..."
            intent.actions.append(Action("system", "policy_rules", {}, description="politicas declarativas"))
        elif cmd in ("mitre", "attack", "heatmap"):
            fmt_m = rest.strip().lower() if rest.strip().lower() in ("text", "json", "svg") else "text"
            intent.reply = "Gerando correlacao e Heatmap MITRE ATT&CK (%s)..." % fmt_m
            intent.actions.append(Action("shield", "mitre_heatmap", {"fmt": fmt_m}, description="MITRE ATT&CK heatmap"))
        elif cmd in ("chaos-drill", "purple-team"):
            intent.reply = "Executando Purple Team Chaos Security Drill (MTTD/MTTR)..."
            intent.actions.append(Action("shield", "chaos_drill", {}, description="Chaos Security Drill"))
        elif cmd in ("a2a", "agent-card"):
            fmt_a = "json" if rest.strip().lower() == "json" else "text"
            intent.reply = "Gerando Agent2Agent (A2A) Signed Agent Card (%s)..." % fmt_a
            intent.actions.append(Action("system", "a2a_card", {"fmt": fmt_a}, description="A2A Agent Card"))
        elif cmd in ("pqc", "pos-quantico"):
            intent.reply = "Verificando postura criptografica Pos-Quantica (FIPS 203/204)..."
            intent.actions.append(Action("system", "pqc_status", {}, description="postura PQC"))
        elif cmd in ("slsa", "in-toto"):
            intent.reply = "Emitindo atestacao in-toto Statement v1 + SLSA Provenance v1.0..."
            intent.actions.append(Action("system", "slsa_attest", {"path": rest.strip()}, description="atestacao SLSA in-toto"))
        elif cmd in ("sandbox", "wasi", "microvm"):
            intent.reply = "Inspecionando Onix Sandbox Runtime (MicroVM / WASI / OS Jail)..."
            intent.actions.append(Action("system", "sandbox_status", {}, description="status Sandbox Runtime"))
        elif cmd in ("hwkey", "tee", "tpm", "dpapi"):
            do_test = rest.strip().lower() in ("test", "teste", "seal-test", "selftest")
            intent.reply = "Auditando Hardware Keystore (DPAPI / TPM 2.0) & Confidential Computing TEE..."
            intent.actions.append(Action("system", "hw_security", {"test_seal": do_test}, description="hardware keystore & TEE"))
        elif cmd in ("formal-verify", "verificar-formal", "sel4-verify"):
            intent.reply = "Executando Formal Policy Model Checker (5 invariantes Zero-Trust)..."
            intent.actions.append(Action("system", "formal_verify", {}, description="verificacao formal de politicas"))
        elif cmd in ("llm", "ollama", "ia-local"):
            lp = rest.split(None, 1)
            lsub = lp[0].lower() if lp else "status"
            if lsub in ("status", "modelos", "models"):
                intent.reply = "Consultando LocalAIBridge (Ollama / llama.cpp / Whisper / Kokoro)..."
                intent.actions.append(Action("system", "llm_bridge", {}, description="status LocalAIBridge"))
            elif lsub in ("perguntar", "ask", "query") and len(lp) > 1:
                intent.reply = "Consultando IA local sob guarda DLP + D8..."
                intent.actions.append(Action("system", "llm_bridge", {"prompt": lp[1].strip()}, description="consulta LocalAIBridge"))
            else:
                intent.reply = "Consultando IA local sob guarda DLP + D8..."
                intent.actions.append(Action("system", "llm_bridge", {"prompt": rest}, description="consulta LocalAIBridge"))
        elif cmd in ("p2p-sync", "p2p"):
            intent.reply = "Consultando Onix P2P LAN Sync Daemon (Ed25519 + SAS)..."
            intent.actions.append(Action("system", "p2p_sync_status", {"peer_pub": rest.strip()}, description="status P2P LAN Sync"))
        elif cmd in ("amnesic", "tails", "tails-mode"):
            intent.reply = "Consultando modo Amnesico (RAM-only / wipe 3-passos)..."
            intent.actions.append(Action("system", "amnesic_status", {}, description="status modo amnesico"))
        elif cmd in ("v7", "onix-v7", "onix7"):
            vp = rest.split(None, 1)
            vsub = vp[0].lower() if vp else "status"
            varg = vp[1].strip() if len(vp) > 1 else ""
            if vsub in ("provas", "ledger", "verify", "verificar"):
                vfmt = "json" if varg.lower() == "json" else "text"
                intent.reply = "Verificando Merkle Proof-of-Reasoning Ledger ONIX v7.0..."
                intent.actions.append(Action("system", "v7_ledger_verify", {"fmt": vfmt}, description="verificar ledger v7.0"))
            elif vsub in ("orcamento", "budget") and varg:
                intent.reply = "Calculando orcamento adaptativo System 1<->2..."
                intent.actions.append(Action("system", "v7_budget", {"prompt": varg}, description="orcamento System 1/2"))
            elif vsub in ("pensar", "ask", "think", "stream") and varg:
                intent.reply = "Executando pipeline cognitivo ONIX v7.0 com prova Merkle..."
                intent.actions.append(Action("system", "v7_think", {"prompt": varg}, description="raciocinio ONIX v7.0"))
            elif vsub == "json":
                intent.reply = "Consultando telemetria ONIX v7.0 (JSON)..."
                intent.actions.append(Action("system", "v7_status", {"fmt": "json"}, description="status ONIX v7.0 JSON"))
            else:
                intent.reply = "Consultando motor cognitivo ONIX v7.0..."
                intent.actions.append(Action("system", "v7_status", {"fmt": "text"}, description="status ONIX v7.0"))
        elif cmd in ("sre", "preflight", "metrics"):
            sp = rest.split(None, 1)
            if cmd == "preflight":
                ssub, sarg = "preflight", rest.strip()
            elif cmd == "metrics":
                ssub, sarg = "metrics", ""
            else:
                ssub = sp[0].lower() if sp else "preflight"
                sarg = sp[1].strip() if len(sp) > 1 else ""
            if ssub in ("metrics", "prometheus"):
                intent.reply = "Exportando metricas OpenMetrics / Prometheus do Onix OS v7.0..."
                intent.actions.append(Action("system", "sre_metrics", {}, description="metricas Prometheus"))
            elif ssub == "backup":
                intent.reply = "Criando Backup Online Atomico com SHA-256 (requer s/N)..."
                intent.actions.append(Action("system", "sre_backup", {"backup_dir": sarg}, requires_confirm=True, description="backup online atomico SRE"))
            elif ssub in ("verify", "verificar") and sarg:
                intent.reply = "Verificando integridade SHA-256 do backup %s..." % sarg
                intent.actions.append(Action("system", "sre_verify_backup", {"path": sarg}, description="verificar backup %s" % sarg))
            else:
                sfmt = "json" if "json" in sarg.lower() else "text"
                sstrict = "strict" in sarg.lower()
                intent.reply = "Executando SRE Production Preflight Gate..."
                intent.actions.append(Action("system", "sre_preflight", {"fmt": sfmt, "strict": sstrict}, description="SRE preflight gate"))
        elif cmd in ("sigma", "sigmahq"):
            lim_s = int(rest.split()[0]) if rest and rest.split()[0].isdigit() else 50
            intent.reply = "Executando SigmaHQ Detection Engine nos ultimos %d eventos..." % lim_s
            intent.actions.append(Action("shield", "sigma_scan", {"limit": lim_s}, description="SigmaHQ scan"))
        elif cmd in ("quarentena", "quarantine"):
            qp = rest.split()
            qsub = qp[0].lower() if qp else "status"
            if qsub in ("isolar", "add", "set") and len(qp) >= 3:
                intent.reply = "Aplicando Quarentena Cirurgica IPS em %s '%s'..." % (qp[1], qp[2])
                intent.actions.append(Action("shield", "quarantine_set", {"kind": qp[1], "target": qp[2], "reason": " ".join(qp[3:]) or "quarentena manual"}, description="quarentena %s %s" % (qp[1], qp[2])))
            elif qsub in ("liberar", "release", "del") and len(qp) >= 3:
                intent.reply = "Liberando Quarentena Cirurgica IPS de %s '%s'..." % (qp[1], qp[2])
                intent.actions.append(Action("shield", "quarantine_release", {"kind": qp[1], "target": qp[2]}, description="liberar quarentena %s %s" % (qp[1], qp[2])))
            else:
                intent.reply = "Consultando Quarentena Cirurgica IPS..."
                intent.actions.append(Action("shield", "quarantine_status", {}, description="status quarentena IPS"))
        elif cmd in ("diff", "time-diff") and rest:
            sid = rest.split()[0].strip()
            intent.reply = "Gerando Unified Diff pre/pos para %s..." % sid
            intent.actions.append(Action("system", "time_diff", {"step_id": sid}, description="diff %s" % sid))
        elif cmd in ("proof", "prova", "time-proof") and rest:
            sid = rest.split()[0].strip()
            intent.reply = "Emitindo prova criptografica Ed25519 para %s..." % sid
            intent.actions.append(Action("system", "time_proof", {"step_id": sid}, description="proof %s" % sid))
        elif cmd == "mcp":
            intent.reply = "Consultando Servidor & Sandbox MCP Zero-Trust..."
            intent.actions.append(Action("system", "mcp_status", {}, description="status servidor MCP"))
        elif cmd in ("compliance", "conformidade"):
            fmt_c = "json" if rest.strip().lower() == "json" else "text"
            intent.reply = "Executando Auditoria de Conformidade Internacional (NIST/OWASP/ISO27001/CIS)..."
            intent.actions.append(Action("defense", "compliance_audit", {"fmt": fmt_c}, description="conformidade (%s)" % fmt_c))
        elif cmd in ("ferramentas", "ecosystem", "tools"):
            intent.reply = "Consultando Ecossistema Universal de 20+ Ferramentas (NATIVE + STDLIB)..."
            intent.actions.append(Action("system", "ecosystem_status", {}, description="status ecossistema ferramentas"))
        elif cmd in ("plataforma", "compat", "multi-so"):
            intent.reply = "Verificando camada de portabilidade universal Multi-SO..."
            intent.actions.append(Action("system", "platform_compat", {}, description="relatorio portabilidade multi-SO"))
        elif cmd in ("nu", "nushell"):
            nparts = rest.split(None, 1)
            tbl = nparts[0] if nparts else "tools"
            wh = nparts[1].strip() if len(nparts) > 1 else ""
            intent.reply = "Consultando tabela estruturada Nushell '%s'..." % tbl
            intent.actions.append(Action("system", "nu_table", {"table": tbl, "where": wh}, description="nu %s" % tbl))
        elif cmd in ("rg", "ripgrep") and rest:
            rparts = rest.split(None, 1)
            pat = rparts[0]
            tgt = rparts[1].strip() if len(rparts) > 1 else "."
            intent.reply = "Buscando regex '%s' em %s (ripgrep builtin)..." % (pat, tgt)
            intent.actions.append(Action("files", "rg_search", {"pattern": pat, "path": tgt}, description="rg %s" % pat))
        elif cmd == "trivy":
            intent.reply = "Executando auditoria supply-chain & IaC (estilo Trivy)..."
            intent.actions.append(Action("defense", "trivy_audit", {"path": rest}, description="trivy audit"))
        elif cmd in ("voz", "voice", "tts"):
            intent.reply = "Sintetizando voz D7 (Piper/PCM stdlib)..."
            intent.actions.append(Action("system", "voice_d7", {"text": rest or "Onix OS v6.0 operacional"}, description="sintese voz D7"))
        elif cmd in ("sops", "age"):
            sp = rest.split()
            k_n = sp[0] if len(sp) >= 1 else "secret_key"
            v_n = sp[1] if len(sp) >= 2 else "valor_protegido"
            pw_n = sp[2] if len(sp) >= 3 else "onix-age-key"
            intent.reply = "Executando cifragem estruturada age + SOPS..."
            intent.actions.append(Action("vault", "sops_seal", {"key": k_n, "value": v_n, "passphrase": pw_n}, description="sops %s" % k_n))
        elif cmd in ("watch", "ebpf-watch"):
            intent.reply = "Executando Onix Runtime Watch / eBPF..."
            intent.actions.append(Action("defense", "runtime_watch", {}, description="runtime watch eBPF"))
        elif cmd in ("telemetria", "ebpf", "soc"):
            intent.reply = "Coletando telemetria SOC/eBPF e anomalias..."
            intent.actions.append(Action("defense", "telemetry_soc", {}, description="telemetria SOC/eBPF"))
        elif cmd in ("otel", "opentelemetry"):
            lim = int(rest) if rest.isdigit() else 20
            intent.reply = "Exportando trilha em formato OpenTelemetry JSON..."
            intent.actions.append(Action("defense", "otel_export", {"limit": lim}, description="exportar OpenTelemetry"))
        elif cmd in ("conteineres", "containers"):
            intent.reply = "Auditando conteineres, MicroVMs e sandboxes..."
            intent.actions.append(Action("linux", "containers_audit", {}, description="auditoria de conteineres"))
        elif cmd == "sync":
            sparts = rest.split()
            sub = sparts[0].lower() if sparts else ""
            if sub in ("exportar", "export") and len(sparts) >= 3:
                p_out = sparts[1]
                pw = " ".join(sparts[2:])
                intent.reply = "Exportando pacote Sync E2EE criptografado para %s..." % p_out
                intent.actions.append(Action("vault", "sync_export", {"path": p_out, "passphrase": pw}, description="sync E2EE exportar %s" % p_out))
            elif sub in ("importar", "import") and len(sparts) >= 3:
                p_in = sparts[1]
                pw = " ".join(sparts[2:])
                intent.reply = "Autenticando e importando pacote Sync E2EE de %s..." % p_in
                intent.actions.append(Action("vault", "sync_import", {"path": p_in, "passphrase": pw}, description="sync E2EE importar %s" % p_in))
            else:
                intent.reply = "Uso: sync exportar <arquivo.onixsync.enc> <senha> | sync importar <arquivo> <senha>"
        elif cmd in ("cofre", "vault"):
            vparts = rest.split()
            sub = vparts[0].lower() if vparts else "status"
            if sub == "status":
                intent.reply = "Consultando status do Cofre Criptografico..."
                intent.actions.append(Action("vault", "status", {}, description="status do cofre criptografico"))
            elif sub in ("listar", "list", "chaves"):
                intent.reply = "Listando chaves do Cofre Criptografico..."
                intent.actions.append(Action("vault", "list", {}, description="listar chaves do cofre"))
            elif sub == "shamir" and len(vparts) >= 4 and vparts[1].isdigit() and vparts[2].isdigit():
                k_s, n_s = int(vparts[1]), int(vparts[2])
                pw_s = " ".join(vparts[3:])
                intent.reply = "Dividindo chave mestra via Shamir GF(256) (%d-de-%d)..." % (k_s, n_s)
                intent.actions.append(Action("vault", "shamir_split", {"passphrase": pw_s, "threshold": k_s, "shares": n_s}, description="Shamir split %d/%d" % (k_s, n_s)))
            elif sub in ("recuperar", "recover") and len(vparts) >= 3:
                intent.reply = "Reconstruindo chave mestra via Shamir GF(256)..."
                intent.actions.append(Action("vault", "shamir_recover", {"shares": vparts[1:]}, description="Shamir recover"))
            elif sub in ("selar", "seal") and len(vparts) >= 4:
                key_n = vparts[1]
                pw = vparts[-1]
                val_s = " ".join(vparts[2:-1])
                intent.reply = "Selando segredo '%s' no Cofre Criptografico..." % key_n
                intent.actions.append(
                    Action(
                        "vault",
                        "seal",
                        {"key": key_n, "value": val_s, "passphrase": pw},
                        description="selar segredo '%s' no cofre" % key_n,
                    )
                )
            elif sub in ("abrir", "unseal") and len(vparts) >= 3:
                key_n = vparts[1]
                pw = " ".join(vparts[2:])
                intent.reply = "Autenticando HMAC e abrindo segredo '%s'..." % key_n
                intent.actions.append(
                    Action(
                        "vault",
                        "unseal",
                        {"key": key_n, "passphrase": pw},
                        description="abrir segredo '%s' no cofre" % key_n,
                    )
                )
            else:
                intent.reply = "Uso: cofre [status | listar | selar <chave> <valor> <senha> | abrir <chave> <senha>]"
        elif cmd == "fim":
            subparts = rest.split(None, 1)
            sub = subparts[0].lower() if subparts else ""
            target = subparts[1].strip() if len(subparts) > 1 else "."
            if sub == "baseline":
                intent.reply = "Criando baseline FIM de %s..." % target
                intent.actions.append(
                    Action(
                        "defense",
                        "fim_baseline",
                        {"path": target},
                        description="criar baseline FIM de %s" % target,
                    )
                )
            elif sub in ("verificar", "verify", "check"):
                args = {"path": target} if len(subparts) > 1 else {}
                intent.reply = "Verificando integridade FIM..."
                intent.actions.append(
                    Action("defense", "fim_verify", args, description="verificar integridade FIM")
                )
            else:
                intent.reply = "Uso: fim baseline [pasta] | fim verificar [pasta]"
        elif cmd in ("segredos", "secrets"):
            target = rest or "."
            intent.reply = "Analisando segredos expostos em %s..." % target
            intent.actions.append(
                Action(
                    "defense",
                    "secret_scan",
                    {"path": target},
                    description="escanear segredos em %s" % target,
                )
            )
        elif cmd in ("entropia", "entropy"):
            target = rest or "."
            intent.reply = "Analisando entropia de arquivos em %s..." % target
            intent.actions.append(
                Action(
                    "defense",
                    "entropy_scan",
                    {"path": target},
                    description="analisar entropia em %s" % target,
                )
            )
        elif cmd in ("auditoria", "audit"):
            subparts = rest.split()
            sub = subparts[0].lower() if subparts else "verificar"
            if sub in ("verificar", "verify", "check"):
                intent.reply = "Verificando integridade da trilha de auditoria..."
                intent.actions.append(
                    Action("defense", "audit_verify", {}, description="verificar auditoria")
                )
            elif sub in ("log", "tail"):
                limit = 10
                if len(subparts) > 1 and subparts[1].isdigit():
                    limit = int(subparts[1])
                intent.reply = "Lendo ultimos %d eventos de auditoria..." % limit
                intent.actions.append(
                    Action(
                        "defense",
                        "audit_tail",
                        {"limit": limit},
                        description="ler %d eventos de auditoria" % limit,
                    )
                )
            elif sub in ("siem", "cef"):
                limit = 50
                if len(subparts) > 1 and subparts[1].isdigit():
                    limit = int(subparts[1])
                intent.reply = "Exportando trilha de auditoria em formato SIEM CEF..."
                intent.actions.append(
                    Action("defense", "siem_export", {"limit": limit}, description="exportar %d eventos SIEM CEF" % limit)
                )
            else:
                intent.reply = "Uso: auditoria [verificar | log [n] | siem [n]]"
        elif cmd in ("hardening", "postura"):
            intent.reply = "Avaliando postura defensiva local..."
            intent.actions.append(
                Action("defense", "hardening_check", {}, description="avaliar postura defensiva")
            )
        elif cmd in ("relatorio", "report"):
            r_low = rest.strip().lower()
            if r_low == "sbom":
                intent.reply = "Gerando SBOM criptografico do Onix OS..."
                intent.actions.append(Action("defense", "sbom", {"fmt": "text"}, description="gerar SBOM criptografico"))
            elif r_low == "html" or r_low.startswith("html "):
                out_p = rest.strip()[4:].strip() or "onix_report.html"
                intent.reply = "Exportando Relatorio Executivo HTML para %s..." % out_p
                intent.actions.append(Action("defense", "export_html_report", {"path": out_p}, description="exportar relatorio HTML %s" % out_p))
            else:
                fmt = "json" if r_low == "json" else "text"
                intent.reply = "Gerando relatorio executivo de seguranca (%s)..." % fmt
                intent.actions.append(
                    Action(
                        "defense",
                        "security_report",
                        {"fmt": fmt},
                        description="gerar relatorio executivo (%s)" % fmt,
                    )
                )
        elif cmd == "sbom":
            fmt = "json" if rest.strip().lower() == "json" else "text"
            intent.reply = "Gerando SBOM criptografico (%s)..." % fmt
            intent.actions.append(Action("defense", "sbom", {"fmt": fmt}, description="gerar SBOM (%s)" % fmt))
        elif cmd in ("nativos", "native", "motores"):
            intent.reply = "Consultando motores nativos poliglotas (Rust/C11/C#)..."
            intent.actions.append(
                Action("defense", "native_status", {}, description="status dos motores nativos")
            )
        elif cmd in ("simular", "sim"):
            subparts = rest.split()
            if len(subparts) == 2:
                ag, vb = subparts[0].lower(), subparts[1].lower()
                intent.reply = "Simulando politica para %s.%s..." % (ag, vb)
                intent.actions.append(
                    Action(
                        "defense",
                        "policy_sim",
                        {"agent": ag, "verb": vb},
                        description="simular politica %s.%s" % (ag, vb),
                    )
                )
            else:
                intent.reply = "Uso: simular <agente> <verbo>"
        elif cmd in ("senha", "password"):
            if rest:
                intent.reply = "Avaliando forca/entropia da senha..."
                intent.actions.append(
                    Action(
                        "defense",
                        "password_audit",
                        {"password": rest},
                        description="avaliar forca de senha",
                    )
                )
            else:
                intent.reply = "Uso: senha <candidata>"
        elif cmd == "hexdump" and rest:
            hparts = rest.rsplit(None, 1)
            if len(hparts) == 2 and hparts[1].isdigit():
                fpath, nbytes = hparts[0], int(hparts[1])
            else:
                fpath, nbytes = rest, 256
            intent.reply = "Gerando hexdump de %s..." % fpath
            intent.actions.append(
                Action(
                    "defense",
                    "hexdump",
                    {"path": fpath, "length": nbytes},
                    description="hexdump %s (%d bytes)" % (fpath, nbytes),
                )
            )
        elif cmd in ("cabecalho", "header", "elf", "pe") and rest:
            intent.reply = "Inspecionando cabecalho forense de %s..." % rest
            intent.actions.append(
                Action(
                    "defense",
                    "bin_header",
                    {"path": rest},
                    description="inspecionar cabecalho de %s" % rest,
                )
            )
        elif cmd in ("escudo", "shield"):
            subparts = rest.split(None, 1)
            sub = subparts[0].lower() if subparts else "matriz"
            arg = subparts[1].strip() if len(subparts) > 1 else ""
            if sub in ("isca", "canary", "deploy"):
                target = arg or "."
                intent.reply = "Implantando honeytokens (canarios) em %s..." % target
                intent.actions.append(
                    Action("shield", "canary_deploy", {"path": target}, description="implantar canarios em %s" % target)
                )
            elif sub in ("verificar", "check"):
                intent.reply = "Verificando integridade dos canarios anti-espionagem..."
                intent.actions.append(
                    Action("shield", "canary_check", {}, description="verificar canarios")
                )
            elif sub in ("analisar", "prompt", "scan"):
                intent.reply = "Analisando texto no Prompt Shield..."
                intent.actions.append(
                    Action("shield", "prompt_shield", {"text": arg}, description="analisar texto no Prompt Shield")
                )
            elif sub in ("persistencia", "persistence", "hooks"):
                intent.reply = "Auditando vetores de persistencia e hijack..."
                intent.actions.append(
                    Action("shield", "persistence_audit", {}, description="auditar persistencia")
                )
            elif sub in ("exfiltracao", "rede", "exfil"):
                intent.reply = "Executando auditoria passiva contra exfiltracao..."
                intent.actions.append(
                    Action("shield", "net_exfil_audit", {}, description="auditoria anti-exfiltracao")
                )
            elif sub in ("ips", "ids", "defcon"):
                intent.reply = "Consultando Motor IDS/IPS Ativo (DEFCON / Auto-Lockdown)..."
                intent.actions.append(Action("shield", "ips_status", {}, description="status IPS ativo"))
            elif sub == "lockdown":
                intent.reply = "Acionando Contencao Ativa DEFCON 1 (IPS Lockdown)..."
                intent.actions.append(Action("shield", "ips_lockdown", {"reason": arg or "lockdown manual"}, description="ativar lockdown IPS"))
            elif sub in ("liberar", "release", "desbloquear"):
                intent.reply = "Desativando Modo Lockdown IPS (requer s/N)..."
                intent.actions.append(Action("shield", "ips_release", {}, description="liberar lockdown IPS"))
            elif sub in ("matriz", "matrix"):
                intent.reply = "Carregando matriz de contra-medidas ativas..."
                intent.actions.append(
                    Action("shield", "threat_matrix", {}, description="matriz de contra-medidas")
                )
            else:
                intent.reply = "Uso: escudo isca [pasta] | verificar | analisar <texto> | persistencia | exfiltracao | matriz | ips | lockdown | liberar"
        elif cmd in ("ips", "defcon"):
            intent.reply = "Consultando Motor IDS/IPS Ativo (DEFCON / Auto-Lockdown)..."
            intent.actions.append(Action("shield", "ips_status", {}, description="status IPS ativo"))
        elif cmd in ("forense-pack", "ir-pack"):
            out_z = rest.strip() or "onix_ir_bundle.zip"
            intent.reply = "Exportando Pacote Forense IR Assinado (Ed25519) para %s..." % out_z
            intent.actions.append(Action("defense", "export_incident_bundle", {"path": out_z}, description="exportar pacote forense %s" % out_z))
        elif cmd in ("forense-verificar", "ir-verify") and rest:
            intent.reply = "Verificando Cadeia de Custodia Ed25519 + SHA-256 de %s..." % rest
            intent.actions.append(Action("defense", "verify_incident_bundle", {"path": rest}, description="verificar pacote forense %s" % rest))
        elif cmd == "linux":
            sub = rest.split()[0].lower() if rest else "info"
            mapping = {
                "info": ("distro_info", "Coletando informacoes da base Linux..."),
                "distro": ("distro_info", "Coletando informacoes da base Linux..."),
                "servicos": ("services_audit", "Auditando servicos TCP em escuta local..."),
                "services": ("services_audit", "Auditando servicos TCP em escuta local..."),
                "portas": ("services_audit", "Auditando servicos TCP em escuta local..."),
                "kernel": ("kernel_hardening", "Verificando hardening do kernel Linux..."),
                "forense": ("forensic_snapshot", "Gerando snapshot forense local..."),
                "forensic": ("forensic_snapshot", "Gerando snapshot forense local..."),
                "privacidade": ("privacy_check", "Verificando postura de privacidade..."),
                "privacy": ("privacy_check", "Verificando postura de privacidade..."),
                "recursos": ("resources", "Coletando disco, carga e uptime..."),
                "resources": ("resources", "Coletando disco, carga e uptime..."),
                "systemd": ("systemd_check", "Verificando unidades systemd..."),
                "compat": ("env_compat", "Verificando compatibilidade Linux/POSIX..."),
                "isolamento": ("isolation_audit", "Auditando isolamento de kernel e namespaces..."),
                "isolation": ("isolation_audit", "Auditando isolamento de kernel e namespaces..."),
            }
            if sub in mapping:
                verb, msg = mapping[sub]
                intent.reply = msg
                intent.actions.append(
                    Action("linux", verb, {}, description="linux %s" % sub)
                )
            else:
                intent.reply = (
                    "Uso: linux info | servicos | kernel | forense | "
                    "privacidade | recursos | systemd | compat | isolamento"
                )
        elif cmd in ("isolamento", "isolation"):
            intent.reply = "Auditando isolamento de kernel e namespaces..."
            intent.actions.append(Action("linux", "isolation_audit", {}, description="auditar isolamento de kernel"))
        elif cmd in ("ajuda", "help"):
            intent.reply = self._help.search(rest)
        elif cmd in ("comandos", "commands", "lista-comandos"):
            intent.reply = self._help.list_commands(rest)
        elif cmd in ("guia", "guide"):
            intent.reply = self._help.guide(rest)
        elif cmd == "tour":
            intent.reply = self._help.tour()
        elif cmd == "eco":
            intent.reply = rest
        else:
            sugg = self._help.suggest(text)
            if sugg:
                intent.reply = "Nao entendi '%s'. Voce quis dizer: %s?\nUse 'ajuda <tema>' ou '/help'." % (
                    text,
                    ", ".join(sugg),
                )
            else:
                intent.reply = "Nao entendi '%s'.\n%s" % (text, HELP_TEXT)
        return intent
