"""HelpSystem - sistema de ajuda moderno, contextual e pesquisavel do Onix OS.

Recursos (100% stdlib):
- Catalogo estruturado por categorias (sistema, arquivos, defesa, linux, prompts, console)
- Busca inteligente por palavra-chave, categoria ou tag (/help <termo>)
- Sugestao fuzzy "Voce quis dizer...?" (difflib) para erros de digitacao
- Cards detalhados com sintaxe, nivel de permissao e exemplos praticos
- Guias rapidos passo a passo (/guide <tema>) e tour interativo (/tour)
"""

import difflib

HELP_ENTRIES = [
    # --- Sistema e apps ---
    {
        "cmd": "sistema",
        "category": "sistema",
        "safety": "somente leitura",
        "summary": "Exibe telemetria da maquina (SO, CPU, RAM, Python e host).",
        "syntax": "sistema | status | sysinfo",
        "examples": ["sistema", "status"],
        "tags": ["cpu", "ram", "memoria", "host", "so", "hardware", "info"],
    },
    {
        "cmd": "abrir",
        "category": "sistema",
        "safety": "lista fechada",
        "summary": "Abre um aplicativo permitido pela lista fechada config.known_apps.",
        "syntax": "abrir <app>",
        "examples": ["abrir notepad", "abrir calc"],
        "tags": ["app", "aplicativo", "programa", "executar"],
    },
    {
        "cmd": "processos",
        "category": "sistema",
        "safety": "somente leitura",
        "summary": "Lista processos ativos, inspeciona PIDs, cgroups v2 e mapeia portas TCP para PID.",
        "syntax": "processos [filtro] | processo <pid> | cgroups | portas-pid",
        "examples": ["processos", "processos python", "cgroups", "portas-pid"],
        "tags": ["ps", "pid", "processo", "cgroups", "psi", "memoria", "portas"],
    },
    {
        "cmd": "hardware",
        "category": "sistema",
        "safety": "somente leitura",
        "summary": "Audita inventario de CPU/volumes, dispositivos USB, energia e flags de montagem de discos.",
        "syntax": "hardware [inventario | usb | energia | discos]",
        "examples": ["hardware", "hardware usb", "hardware energia", "hardware discos"],
        "tags": ["hw", "usb", "badusb", "bateria", "energia", "disco", "storage"],
    },
    {
        "cmd": "rede",
        "category": "sistema",
        "safety": "somente leitura",
        "summary": "Diagnostica interfaces de rede, tabela de rotas IPv4, DNS/DoT e postura de firewall.",
        "syntax": "rede [interfaces | rotas | dns | firewall]",
        "examples": ["rede", "rede rotas", "rede dns", "rede firewall"],
        "tags": ["network", "net", "ip", "rotas", "dns", "firewall", "ufw", "nftables"],
    },
    # --- Arquivos ---
    {
        "cmd": "metadados",
        "category": "arquivos",
        "safety": "somente leitura (respeita jail)",
        "summary": "Exibe metadados, permissoes e SHA-256 de arquivo ou pasta (respeita --jail).",
        "syntax": "metadados <caminho> | buscar <termo> [pasta]",
        "examples": ["metadados README.md", "buscar config onixos"],
        "tags": ["stat", "sha256", "buscar", "find", "jail", "permissoes"],
    },
    {
        "cmd": "listar",
        "category": "arquivos",
        "safety": "somente leitura",
        "summary": "Lista pastas e arquivos com tamanho e data de modificacao.",
        "syntax": "listar [pasta]",
        "examples": ["listar", "listar onixos", "listar $PWD"],
        "tags": ["ls", "dir", "pasta", "diretorio", "arquivos"],
    },
    {
        "cmd": "ler",
        "category": "arquivos",
        "safety": "somente leitura",
        "summary": "Le o conteudo de um arquivo texto (truncado em max_read_chars).",
        "syntax": "ler <arquivo>",
        "examples": ["ler README.md", "ler onixos/config.py"],
        "tags": ["cat", "ver", "arquivo", "texto"],
    },
    {
        "cmd": "escrever",
        "category": "arquivos",
        "safety": "confirmacao s/N",
        "summary": "Grava texto em um arquivo de forma atomica (exige confirmacao humana).",
        "syntax": "escrever <arquivo> : <conteudo>",
        "examples": ["escrever nota.txt : reuniao amanha"],
        "tags": ["gravar", "salvar", "criar", "arquivo", "atomico"],
    },
    {
        "cmd": "criar pasta",
        "category": "arquivos",
        "safety": "confirmacao s/N",
        "summary": "Cria um diretorio local (exige confirmacao humana).",
        "syntax": "criar pasta <nome>",
        "examples": ["criar pasta relatorios"],
        "tags": ["mkdir", "diretorio", "pasta", "nova"],
    },
    {
        "cmd": "copiar",
        "category": "arquivos",
        "safety": "confirmacao s/N (respeita jail)",
        "summary": "Copia arquivo ou pasta de forma atomica com protecao de arquivos criticos.",
        "syntax": "copiar <origem> -> <destino> | mover <origem> -> <destino>",
        "examples": ["copiar nota.txt -> backup/nota.txt", "mover rascunho.txt -> docs/"],
        "tags": ["copy", "cp", "mover", "move", "recortar", "colar", "clipboard"],
    },
    {
        "cmd": "office",
        "category": "sistema",
        "safety": "leitura (calc/stats/status) | confirmacao s/N (criacao/exportacao)",
        "summary": "Onix Office Suite exclusivo: Writer (.docx/.html/.md), Calc (formulas/.xlsx/.csv) e Slides (.html/F5).",
        "syntax": "office [status | calc <formula> | stats <arq> | doc <arq> [tpl] | docx <arq> | xlsx <arq> | slides <arq> | html <deck>]",
        "examples": ["office", "office calc =SOMA(10,20,30)", "office stats README.md", "office xlsx orcamento.xlsx orcamento"],
        "tags": ["writer", "calc", "slides", "word", "excel", "powerpoint", "docx", "xlsx", "planilha", "documento"],
    },
    # --- Defesa & Forense ---
    {
        "cmd": "hardening",
        "category": "defesa",
        "safety": "somente leitura",
        "summary": "Avalia a postura defensiva local do Onix OS com pontuacao e recomendacoes.",
        "syntax": "hardening | postura",
        "examples": ["hardening", "postura"],
        "tags": ["seguranca", "postura", "score", "cis", "defesa"],
    },
    {
        "cmd": "relatorio",
        "category": "defesa",
        "safety": "somente leitura",
        "summary": "Gera relatorio executivo consolidado de postura, auditoria SHA-256 e motores nativos.",
        "syntax": "relatorio [json] | report [json]",
        "examples": ["relatorio", "relatorio json", "@relatorio-executivo"],
        "tags": ["report", "executivo", "compliance", "siem", "json", "auditoria"],
    },
    {
        "cmd": "nativos",
        "category": "defesa",
        "safety": "somente leitura",
        "summary": "Exibe status da ponte FFI poliglota (Rust onix_guard, C11 onix_sandbox, C# WinGuard).",
        "syntax": "nativos | native | motores",
        "examples": ["nativos"],
        "tags": ["rust", "c", "csharp", "ffi", "poliglota", "acelerador"],
    },
    {
        "cmd": "fim",
        "category": "defesa",
        "safety": "baseline: confirmacao s/N | verificar: leitura",
        "summary": "Monitor de Integridade de Arquivos (FIM) baseado em hashes SHA-256.",
        "syntax": "fim baseline [pasta] | fim verificar [pasta]",
        "examples": ["fim baseline onixos", "fim verificar onixos"],
        "tags": ["integridade", "sha256", "hash", "alteracao", "fim"],
    },
    {
        "cmd": "segredos",
        "category": "defesa",
        "safety": "somente leitura",
        "summary": "Escaneia arquivos texto locais por chaves/senhas expostas (saida redigida).",
        "syntax": "segredos [pasta]",
        "examples": ["segredos .", "segredos onixos"],
        "tags": ["secrets", "credenciais", "token", "chave", "vazamento"],
    },
    {
        "cmd": "entropia",
        "category": "defesa",
        "safety": "somente leitura",
        "summary": "Calcula entropia de Shannon para sinalizar arquivos anomalos ou ofuscados.",
        "syntax": "entropia [pasta]",
        "examples": ["entropia .", "entropia onixos"],
        "tags": ["shannon", "anomalia", "binario", "ofuscacao"],
    },
    {
        "cmd": "auditoria",
        "category": "defesa",
        "safety": "somente leitura",
        "summary": "Verifica a cadeia SHA-256 anti-adulteracao do log ou lista eventos recentes.",
        "syntax": "auditoria [verificar | log [n]]",
        "examples": ["auditoria", "auditoria log 10"],
        "tags": ["audit", "log", "cadeia", "sha256", "trilha"],
    },
    {
        "cmd": "simular",
        "category": "defesa",
        "safety": "somente leitura",
        "summary": "Simula a decisao da PermissionPolicy para um agente e verbo sem executar.",
        "syntax": "simular <agente> <verbo>",
        "examples": ["simular files delete", "simular files write"],
        "tags": ["politica", "permissao", "dry-run", "teste"],
    },
    {
        "cmd": "senha",
        "category": "defesa",
        "safety": "somente leitura (nao loga senha)",
        "summary": "Avalia forca e entropia em bits de uma senha candidata sem exibi-la.",
        "syntax": "senha <candidata>",
        "examples": ["senha Exemplo!Forte#92"],
        "tags": ["password", "entropia", "forca", "credencial"],
    },
    {
        "cmd": "hexdump",
        "category": "defesa",
        "safety": "somente leitura",
        "summary": "Visualizador hexadecimal + ASCII somente leitura (ate 1024 bytes).",
        "syntax": "hexdump <arquivo> [bytes]",
        "examples": ["hexdump main.py 64"],
        "tags": ["hex", "forense", "binario", "bytes"],
    },
    {
        "cmd": "cabecalho",
        "category": "defesa",
        "safety": "somente leitura",
        "summary": "Inspeciona magic bytes, formato (ELF, PE, PDF, ZIP, PNG) e SHA-256.",
        "syntax": "cabecalho <arquivo>",
        "examples": ["cabecalho main.py"],
        "tags": ["elf", "pe", "magic", "forense", "header"],
    },
    {
        "cmd": "escudo",
        "category": "defesa",
        "safety": "isca: confirmacao s/N | demais: leitura",
        "summary": "Motor de contra-espionagem (canarios/honeytokens, anti-injection, persistencia, exfiltracao e matriz).",
        "syntax": "escudo isca [pasta] | verificar | analisar <texto> | persistencia | exfiltracao | matriz",
        "examples": ["escudo matriz", "escudo persistencia", "escudo exfiltracao", "escudo isca ."],
        "tags": ["shield", "espionagem", "honeytoken", "canario", "injection", "exfiltracao", "persistencia"],
    },
    # --- Base Linux ---
    {
        "cmd": "linux",
        "category": "linux",
        "safety": "somente leitura",
        "summary": "Diagnostico defensivo Linux/Debian (distro, servicos, kernel, forense, privacidade, recursos, systemd, compat).",
        "syntax": "linux info | servicos | kernel | forense | privacidade | recursos | systemd | compat",
        "examples": ["linux info", "linux servicos", "linux kernel", "linux forense", "linux compat"],
        "tags": ["debian", "kernel", "sysctl", "portas", "servicos", "privacidade", "systemd", "posix", "forense"],
    },
    # --- Prompts avancados ---
    {
        "cmd": "@template",
        "category": "prompts",
        "safety": "conforme acoes do plano",
        "summary": "Executa um plano multi-acao pre-definido (ex.: @auditoria-completa).",
        "syntax": "@<template> [arg]  ou  /run <template> [arg]",
        "examples": ["@auditoria-completa", "@triagem-pasta onixos", "@saude-sistema", "@snapshot-defensivo"],
        "tags": ["macro", "plano", "template", "automacao", "encadeamento"],
    },
    # --- Console interno ---
    {
        "cmd": "/health",
        "category": "console",
        "safety": "interno",
        "summary": "Mostra saude, latencia media e estado do Circuit Breaker dos agentes.",
        "syntax": "/health  |  /events [n]  |  /reset [agente]",
        "examples": ["/health", "/events 5", "/reset"],
        "tags": ["supervisor", "circuit", "breaker", "latencia", "eventos", "eventbus"],
    },
    {
        "cmd": "/mode",
        "category": "console",
        "safety": "interno",
        "summary": "Alterna o modo de prompt (padrao, defesa, linux, conciso).",
        "syntax": "/mode [padrao|defesa|linux|conciso]",
        "examples": ["/mode defesa", "/mode linux"],
        "tags": ["perfil", "prompt", "modo"],
    },
    {
        "cmd": "/theme",
        "category": "console",
        "safety": "interno",
        "summary": "Alterna a paleta visual do terminal (cyber, obsidian, emerald, amber, mono) ou abra Desktop HUD com --gui.",
        "syntax": "/theme [cyber|obsidian|emerald|amber|mono]",
        "examples": ["/theme cyber", "/theme emerald", "python main.py --gui"],
        "tags": ["visual", "tema", "cor", "ansi", "gui", "desktop", "hud"],
    },
]

HELP_GUIDES = {
    "inicio": (
        "GUIA RAPIDO: Primeiros passos no Onix OS\n"
        "  1. Veja telemetria da maquina   : sistema\n"
        "  2. Confira a saude dos agentes  : /health\n"
        "  3. Avalie sua postura defensiva : hardening\n"
        "  4. Liste templates prontos      : /templates\n"
        "  5. Busque ajuda sobre qualquer tema: /help <palavra>"
    ),
    "auditoria": (
        "GUIA RAPIDO: Auditoria Defensiva Completa\n"
        "  1. Rode o plano completo        : @auditoria-completa\n"
        "  2. Crie um baseline FIM         : fim baseline .\n"
        "  3. Verifique alteracoes depois  : fim verificar .\n"
        "  4. Escaneie segredos e entropia : @triagem-pasta .\n"
        "  5. Valide a trilha SHA-256      : auditoria"
    ),
    "forense": (
        "GUIA RAPIDO: Triagem Forense Somente Leitura\n"
        "  1. Snapshot do host em JSON     : linux forense\n"
        "  2. Inspecione magic bytes/ELF/PE: cabecalho <arquivo>\n"
        "  3. Veja bytes em hexadecimal    : hexdump <arquivo> 128\n"
        "  4. Detecte arquivos anomalos    : entropia <pasta>"
    ),
    "prompts": (
        "GUIA RAPIDO: Prompts Avancados\n"
        "  - Trocar modo de prompt         : /mode defesa\n"
        "  - Encadear comandos com ';'     : sistema ; hardening ; linux compat\n"
        "  - Variaveis seguras de contexto : listar $PWD | eco $OS $HOST\n"
        "  - Repetir historico             : /history | !! | !1"
    ),
    "instalacao": (
        "GUIA RAPIDO: Instalacao em Disco / Dual-Boot\n"
        "  1. Gere a midia de instalacao   : OnixDiskCreator.bat (ou python onix-disk-creator.pyz)\n"
        "  2. No Linux Live, confira envio : sudo bash AUTORUN_ONIX.sh\n"
        "  3. Disco dedicado UEFI + defesa : sudo bash onix-installer/onix-install.sh --disk /dev/sdX --blue-team\n"
        "  4. Dual-Boot Windows/Linux      : sudo bash onix-installer/onix-install.sh --dual-boot --root-part /dev/sdX5 --efi-part /dev/sdX1 --windows-rtc"
    ),
}


class HelpSystem:
    def __init__(self):
        self.entries = list(HELP_ENTRIES)
        self.guides = dict(HELP_GUIDES)

    def _by_cmd(self, query: str):
        q = query.strip().lower()
        for entry in self.entries:
            if entry["cmd"].lower() == q:
                return entry
        return None

    def format_card(self, entry: dict) -> str:
        lines = [
            "==============================================",
            " Comando    : %s  [%s]" % (entry["cmd"], entry["category"]),
            " Seguranca  : %s" % entry["safety"],
            " Resumo     : %s" % entry["summary"],
            " Sintaxe    : %s" % entry["syntax"],
            " Exemplos   : %s" % " | ".join(entry["examples"]),
            "==============================================",
        ]
        return "\n".join(lines)

    def overview(self, active_mode: str = "padrao") -> str:
        by_cat = {}
        for e in self.entries:
            by_cat.setdefault(e["category"], []).append(e["cmd"])

        lines = [
            "=== Central de Ajuda do Onix OS (modo ativo: %s) ===" % active_mode,
            "Use '/help <comando ou termo>' para detalhes ou busca inteligente.",
            "",
        ]
        for cat in ("sistema", "arquivos", "defesa", "linux", "prompts", "console"):
            cmds = by_cat.get(cat, [])
            if cmds:
                lines.append("  %-10s: %s" % (cat.upper(), ", ".join(cmds)))

        lines.extend([
            "",
            "Comandos do console: /help [tema] | /guide [tema] | /tour | /status | /agents | /health | /events | /audit | /mode | /templates | /history | /exit",
            "Guias rapidos (/guide): %s" % ", ".join(sorted(self.guides)),
        ])
        if active_mode == "defesa":
            lines.append("Dica [defesa]: experimente '@auditoria-completa' ou '/guide auditoria'.")
        elif active_mode == "linux":
            lines.append("Dica [linux]: experimente 'linux compat ; linux kernel' ou '/guide forense'.")
        return "\n".join(lines)

    def suggest(self, bad_input: str) -> list:
        """Retorna sugestoes fuzzy de comandos semelhantes para erros de digitacao."""
        token = (bad_input or "").strip().lower().split()[0] if (bad_input or "").strip() else ""
        if not token:
            return []
        vocab = [e["cmd"].lower() for e in self.entries]
        for e in self.entries:
            vocab.extend(e["tags"])
        matches = difflib.get_close_matches(token, sorted(set(vocab)), n=3, cutoff=0.6)
        # Mapeia tags encontradas de volta para o comando principal
        resolved = []
        for m in matches:
            direct = self._by_cmd(m)
            if direct and direct["cmd"] not in resolved:
                resolved.append(direct["cmd"])
            else:
                for e in self.entries:
                    if m in e["tags"] and e["cmd"] not in resolved:
                        resolved.append(e["cmd"])
        return resolved[:3]

    def search(self, query: str, active_mode: str = "padrao") -> str:
        q = (query or "").strip().lower()
        if not q:
            return self.overview(active_mode)

        # 1. Correspondencia exata de comando
        exact = self._by_cmd(q)
        if exact is not None:
            return self.format_card(exact)

        # 2. Correspondencia exata de guia
        if q in self.guides:
            return self.guides[q]

        # 3. Busca por categoria, substring ou tag
        hits = []
        for e in self.entries:
            hay = " ".join([e["cmd"], e["category"], e["summary"], e["syntax"]] + e["tags"]).lower()
            if q in hay:
                hits.append(e)

        if len(hits) == 1:
            return self.format_card(hits[0])
        if hits:
            lines = ["Resultados da ajuda para '%s' (%d encontrado(s)):" % (q, len(hits))]
            for e in hits:
                lines.append("  %-12s [%-8s] %s" % (e["cmd"], e["category"], e["summary"]))
            lines.append("Dica: use '/help <comando>' para ver sintaxe e exemplos.")
            return "\n".join(lines)

        # 4. Sugestao fuzzy
        sugg = self.suggest(q)
        if sugg:
            return "Nenhum topico exato para '%s'. Voce quis dizer: %s?" % (q, ", ".join(sugg))
        return "Nenhum topico encontrado para '%s'. Digite '/help' para ver todas as categorias." % q

    def guide(self, topic: str = "") -> str:
        key = (topic or "").strip().lower()
        if not key:
            lines = ["Guias rapidos disponiveis (use /guide <tema>):"]
            for k in sorted(self.guides):
                first_line = self.guides[k].splitlines()[0]
                lines.append("  %-12s %s" % (k, first_line))
            return "\n".join(lines)
        if key in self.guides:
            return self.guides[key]
        close = difflib.get_close_matches(key, sorted(self.guides), n=2, cutoff=0.5)
        if close:
            return "Guia '%s' nao encontrado. Voce quis dizer: %s?" % (key, ", ".join(close))
        return "Guia '%s' nao encontrado. Disponiveis: %s" % (key, ", ".join(sorted(self.guides)))

    def tour(self) -> str:
        return (
            "=== Tour Rapido do Onix OS (5 Camadas + Motores Poliglotas) ===\n"
            "  1. Interfaces      : Console REPL (temas ANSI), Desktop HUD (--gui) e Web Dashboard (Node.js).\n"
            "  2. Nucleo IA       : AICore plugavel (stub deterministico ou IA real em integrations/onix_core.py).\n"
            "  3. Router & Saude  : PermissionPolicy Zero-Trust + Supervisor/Circuit Breaker (/health) + EventBus (/events).\n"
            "  4. Auditoria & FFI : Trilha encadeada SHA-256 (/audit) + NativeBridge (Rust, C11, C#/.NET).\n"
            "  5. 6 Agentes       : files, apps, system, defense (FIM/segredos/relatorio), linux e shield (contra-espionagem).\n"
            "Proximo passo: digite 'relatorio', 'nativos', '/guide inicio' ou '@auditoria-completa'."
        )
