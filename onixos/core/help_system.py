"""HelpSystem - sistema de ajuda moderno, contextual e pesquisavel do Onix OS.

Recursos (100% stdlib):
- Catalogo completo estruturado por categorias (sistema, arquivos, onix-ia, defesa, kali, linux, prompts, console)
- Lista completa de comandos do Onix OS (comandos / /help comandos / /commands) com filtro por categoria
- Busca inteligente por palavra-chave, categoria ou tag (/help <termo>)
- Sugestao fuzzy "Voce quis dizer...?" (difflib) para erros de digitacao
- Cards detalhados com sintaxe, nivel de permissao e exemplos praticos
- Guias rapidos passo a passo (/guide <tema>) e tour interativo (/tour)
"""

import difflib

CATEGORY_ORDER = (
    ("sistema", "SISTEMA, HARDWARE, REDE & OFFICE"),
    ("arquivos", "ARQUIVOS, BUSCA & PLAN 9 (9P)"),
    ("onix-ia", "ONIX IA 16D, TIME-TRAVEL & MCP"),
    ("defesa", "DEFESA ATIVA, IPS, COFRE & FORENSE"),
    ("kali", "KALI SECOPS & DFIR"),
    ("linux", "LINUX, UNIX/BSD, KERNEL & CONTAINERS"),
    ("prompts", "PROMPTS AVANCADOS & MACROS"),
    ("console", "COMANDOS INTERNOS DO CONSOLE"),
)

HELP_ENTRIES = [
    # --- Sistema, Hardware, Rede & Office ---
    {
        "cmd": "sistema",
        "category": "sistema",
        "safety": "somente leitura",
        "summary": "Exibe telemetria da maquina, snapshot declarativo SHA-256 ou System Doctor.",
        "syntax": "sistema [snapshot | doctor] | status | sysinfo",
        "examples": ["sistema", "sistema snapshot", "sistema doctor"],
        "tags": ["cpu", "ram", "memoria", "host", "so", "info", "snapshot", "doctor"],
    },
    {
        "cmd": "doctor",
        "category": "sistema",
        "safety": "somente leitura",
        "summary": "Executa o System Doctor (11 pilares: runtime, RBAC, auditoria, FFI, Veriexec, TCB, Time-Travel/MCP).",
        "syntax": "doctor | sistema doctor",
        "examples": ["doctor", "sistema doctor"],
        "tags": ["diagnostico", "saude", "pilares", "check", "auditoria"],
    },
    {
        "cmd": "memoria",
        "category": "sistema",
        "safety": "somente leitura",
        "summary": "Le uso em tempo real de Memoria RAM, Swap e Armazenamento em Disco.",
        "syntax": "memoria | ram | disco | armazenamento",
        "examples": ["memoria", "disco"],
        "tags": ["ram", "swap", "disco", "storage", "uso", "telemetria"],
    },
    {
        "cmd": "hub",
        "category": "sistema",
        "safety": "somente leitura",
        "summary": "Consulta o Hub Unificado do Onix OS (10 subsistemas integrados em texto ou JSON).",
        "syntax": "hub [json] | ecossistema",
        "examples": ["hub", "hub json"],
        "tags": ["hub", "unificado", "subsistemas", "integracao"],
    },
    {
        "cmd": "v7",
        "category": "ia",
        "safety": "somente leitura (prova Merkle imutavel)",
        "summary": "Motor Cognitivo ONIX v7.0: System 1<->2 adaptativo, SU(2) 16D, SAT/Bhaskara, Debate 4 Papeis e Merkle Proof Ledger.",
        "syntax": "v7 [status | json | pensar <q> | orcamento <q> | provas] | pensar-v7 <q> | tautologia <expr> | bhaskara <a> <b> <c> | provas | quantico",
        "examples": ["v7 status", "v7 pensar verifique tautologia ((A -> B) & A) -> B", "v7 provas", "orcamento projete arquitetura OWASP"],
        "tags": ["v7", "merkle", "system2", "tautologia", "sat", "bhaskara", "su2", "provas", "ledger"],
    },
    {
        "cmd": "sre",
        "category": "sistema",
        "safety": "leitura (preflight/metrics/verify) | confirmacao s/N (backup)",
        "summary": "SRE Production Readiness v7.0: Preflight Gate (SQLite/AST/cadeias), Backup Online Atomico SHA-256 e Prometheus /metrics.",
        "syntax": "sre [preflight [json] | metrics | backup [pasta] | verify <zip>] | preflight | metrics | office guard <arq|texto>",
        "examples": ["sre preflight", "sre metrics", "sre backup", "office guard README.md"],
        "tags": ["sre", "preflight", "backup", "prometheus", "metrics", "lgpd", "guard"],
    },
    {
        "cmd": "watchdog",
        "category": "sistema",
        "safety": "somente leitura (auto-cura controlada)",
        "summary": "Executa ciclo do SystemWatchdog (6 invariantes de seguranca + auto-cura SMF).",
        "syntax": "watchdog | vigia",
        "examples": ["watchdog"],
        "tags": ["vigia", "autoheal", "invariantes", "smf", "saude"],
    },
    {
        "cmd": "abrir",
        "category": "sistema",
        "safety": "lista fechada",
        "summary": "Abre um aplicativo permitido pela lista fechada config.known_apps (sujeito a dominio/TCC).",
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
        "tags": ["ps", "pid", "processo", "cgroups", "psi", "portas"],
    },
    {
        "cmd": "hardware",
        "category": "sistema",
        "safety": "somente leitura",
        "summary": "Audita CPU/volumes, USB, energia/termica, discos, audio, Bluetooth e pilha GPU/Gaming.",
        "syntax": "hardware [inventario | usb | energia | discos | audio | bluetooth] | gaming",
        "examples": ["hardware", "hardware usb", "hardware energia", "hardware audio", "gaming"],
        "tags": ["hw", "usb", "badusb", "bateria", "energia", "disco", "audio", "bluetooth", "gpu"],
    },
    {
        "cmd": "rede",
        "category": "sistema",
        "safety": "somente leitura",
        "summary": "Diagnostica interfaces, rotas IPv4, DNS/DoH, firewall, VPN/Wi-Fi, Kill-Switch e Firewall L7.",
        "syntax": "rede [interfaces | rotas | dns | doh | firewall | vpn | wifi | killswitch | l7]",
        "examples": ["rede", "rede rotas", "rede doh", "rede firewall", "rede killswitch"],
        "tags": ["network", "net", "ip", "rotas", "dns", "doh", "firewall", "vpn", "wifi"],
    },
    {
        "cmd": "office",
        "category": "sistema",
        "safety": "leitura (calc/stats/pivot/ia) | confirmacao s/N (criacao/exportacao)",
        "summary": "Onix Office Pro: Writer (DOCX/PDF/enc), Calc (formulas financeiras/XLSX/Pivot/IA) e Slides (PPTX/HTML/PDF).",
        "syntax": "office [status | calc <expr|arq> | pivot <arq> [G V] | ia <pedido> | stats <arq> | doc <arq> [tpl] | docx/xlsx/slides/pptx/pdf/html ...]",
        "examples": ["office", "office calc =VPL(0.1,1000,1500,2000)", "office pivot planilha.onixsheet H G", "office ia media coluna G"],
        "tags": ["writer", "calc", "slides", "docx", "xlsx", "pptx", "pdf", "planilha", "pivot", "financeiro"],
    },
    {
        "cmd": "pacotes",
        "category": "sistema",
        "safety": "leitura (backends/listar/catalogo/tcc) | confirmacao s/N (instalar/tcc set)",
        "summary": "Gerencia pacotes, Onix Sandbox Store e permissoes TCC/Flatseal por aplicativo.",
        "syntax": "pacotes [backends | listar [q] | catalogo | plano <app> | instalar <app> | tcc [app] | tcc set <app> <perm> <on|off>]",
        "examples": ["pacotes backends", "pacotes catalogo", "pacotes tcc", "tcc"],
        "tags": ["pkg", "loja", "store", "tcc", "flatseal", "permissoes", "sandbox"],
    },
    {
        "cmd": "geracoes",
        "category": "sistema",
        "safety": "leitura (listar/audit/diff) | confirmacao s/N (criar/rollback)",
        "summary": "Gerencia imutabilidade A/B e geracoes verificadas do sistema (estilo NixOS/OSTree).",
        "syntax": "geracoes [listar | audit | criar [label] | diff <a b> | rollback <id>] | imutabilidade",
        "examples": ["geracoes", "imutabilidade", "geracoes criar pre-upgrade"],
        "tags": ["generations", "imutabilidade", "ab", "nixos", "bootc"],
    },
    {
        "cmd": "ferramentas",
        "category": "sistema",
        "safety": "somente leitura",
        "summary": "Lista o Ecossistema Universal de 25+ ferramentas (NATIVE + fallback STDLIB) e portabilidade Multi-SO.",
        "syntax": "ferramentas | plataforma | nu [tabela] [filtro] | voz [texto]",
        "examples": ["ferramentas", "plataforma", "nu tools", "voz Onix operacional"],
        "tags": ["tools", "ecosystem", "compat", "multi-so", "nushell", "voice", "tts"],
    },
    {
        "cmd": "mitre",
        "category": "defesa",
        "safety": "somente leitura",
        "summary": "Gera correlacao e Heatmap MITRE ATT&CK (text, json ou svg) da defesa ativa IDS/IPS.",
        "syntax": "mitre [text | json | svg] | heatmap",
        "examples": ["mitre", "mitre json", "mitre svg"],
        "tags": ["mitre", "attack", "heatmap", "soc", "ips"],
    },
    {
        "cmd": "sigma",
        "category": "defesa",
        "safety": "somente leitura",
        "summary": "Avalia regras SigmaHQ sobre eventos recentes da trilha de auditoria SHA-256.",
        "syntax": "sigma [limite] | sigmahq [limite]",
        "examples": ["sigma", "sigma 100"],
        "tags": ["sigma", "sigmahq", "siem", "regras", "deteccao"],
    },
    {
        "cmd": "chaos-drill",
        "category": "defesa",
        "safety": "somente leitura (sandbox isolada)",
        "summary": "Executa Purple Team Chaos Security Drill com metricas MTTD/MTTR e cobertura MITRE ATT&CK.",
        "syntax": "chaos-drill | purple-team",
        "examples": ["chaos-drill"],
        "tags": ["redteam", "purpleteam", "mttd", "mttr", "simulacao"],
    },
    {
        "cmd": "quarentena",
        "category": "defesa",
        "safety": "leitura (status) | confirmacao s/N (isolar/liberar)",
        "summary": "Isola ou libera cirurgicamente um agente ou caminho sem acionar lockdown global.",
        "syntax": "quarentena [status | isolar <agent|path> <alvo> [motivo] | liberar <agent|path> <alvo>]",
        "examples": ["quarentena", "quarentena isolar agent apps teste", "quarentena liberar agent apps"],
        "tags": ["quarantine", "ips", "isolamento", "contencao"],
    },
    {
        "cmd": "replay-matrix",
        "category": "onix-ia",
        "safety": "somente leitura (dry-run)",
        "summary": "Executa Replay Deterministico em matriz completa (5 dominios x 4 papeis RBAC) para um passo.",
        "syntax": "replay-matrix <step_id> | rollback-burst [n]",
        "examples": ["replay-matrix step-0001", "rollback-burst 5"],
        "tags": ["timetravel", "replay", "matrix", "rollback", "burst"],
    },
    {
        "cmd": "merkle",
        "category": "onix-ia",
        "safety": "somente leitura",
        "summary": "Emite ancora criptografica Merkle SHA-256 assinada em Ed25519 sobre AuditLog e Timeline.",
        "syntax": "merkle | slsa | pqc | a2a [json] | plugins | politicas",
        "examples": ["merkle", "slsa", "pqc", "a2a json", "plugins", "politicas"],
        "tags": ["merkle", "slsa", "in-toto", "pqc", "a2a", "spiffe", "plugins", "opa"],
    },
    {
        "cmd": "branch",
        "category": "onix-ia",
        "safety": "leitura (listar) | isolado (criar/stage/descartar) | confirmacao s/N (merge)",
        "summary": "Gerencia branches efemeros Time-Travel (Git para o SO) com merge atomico sob File Jail.",
        "syntax": "branch [listar | criar <nome> [arqs...] | stage <nome> <arq> <texto> | merge <nome> | descartar <nome>]",
        "examples": ["branch listar", "branch criar exp1 README.md", "branch merge exp1"],
        "tags": ["timetravel", "branch", "git", "overlay", "snapshot"],
    },
    {
        "cmd": "shamir",
        "category": "defesa",
        "safety": "vault (redigido no historico)",
        "summary": "Divide e reconstroi chaves mestras com Shamir's Secret Sharing (M-de-N) sobre GF(256) + SHA-256.",
        "syntax": "shamir dividir <M> <N> <passphrase> | shamir recuperar <frag1> <frag2> ... | cofre shamir <M> <N> <passphrase>",
        "examples": ["shamir dividir 3 5 MinhaChaveMestra", "cofre shamir 2 3 Segredo"],
        "tags": ["shamir", "sss", "cofre", "vault", "criptografia", "gf256"],
    },
    {
        "cmd": "sandbox",
        "category": "defesa",
        "safety": "somente leitura",
        "summary": "Inspeciona backends de isolamento multi-camada (MicroVM / WASI / Bubblewrap / Stdlib).",
        "syntax": "sandbox | wasi | microvm",
        "examples": ["sandbox"],
        "tags": ["sandbox", "wasi", "wasm", "microvm", "firecracker", "libkrun", "bwrap"],
    },
    {
        "cmd": "hwkey",
        "category": "defesa",
        "safety": "somente leitura (teste efemero opcional)",
        "summary": "Inspeciona Hardware Keystore (Windows DPAPI / TPM 2.0 / Keychain) e Confidential Computing TEE.",
        "syntax": "hwkey [test] | tee | tpm | dpapi",
        "examples": ["hwkey", "hwkey test"],
        "tags": ["tpm", "dpapi", "tee", "sev-snp", "tdx", "hardware", "keystore"],
    },
    {
        "cmd": "formal-verify",
        "category": "defesa",
        "safety": "somente leitura",
        "summary": "Executa verificacao formal exaustiva das 5 invariantes Zero-Trust (estilo seL4 / TLA+).",
        "syntax": "formal-verify | verificar-formal",
        "examples": ["formal-verify"],
        "tags": ["formal", "sel4", "tla", "invariantes", "rbac", "pledge"],
    },
    {
        "cmd": "llm",
        "category": "onix-ia",
        "safety": "loopback-only + DLP + D8 obrigatorios",
        "summary": "Conecta o Onix OS a modelos locais (Ollama / llama.cpp / Whisper / Kokoro) com DLP e D8 ativos.",
        "syntax": "llm [status | perguntar <texto>]",
        "examples": ["llm", "llm perguntar Explique Zero-Trust"],
        "tags": ["llm", "ollama", "llama", "whisper", "kokoro", "ia", "dlp"],
    },
    {
        "cmd": "p2p-sync",
        "category": "sistema",
        "safety": "somente leitura (status/SAS)",
        "summary": "Exibe identidade Ed25519 e codigo SAS para sincronizacao P2P LAN E2EE sem servidor central.",
        "syntax": "p2p-sync [peer_pubkey_hex] | amnesic",
        "examples": ["p2p-sync", "amnesic"],
        "tags": ["p2p", "sync", "lan", "sas", "e2ee", "amnesic", "tails"],
    },
    # --- Arquivos & Plan 9 ---
    {
        "cmd": "listar",
        "category": "arquivos",
        "safety": "somente leitura (respeita jail)",
        "summary": "Lista pastas e arquivos com tamanho e data de modificacao.",
        "syntax": "listar [pasta]",
        "examples": ["listar", "listar onixos", "listar $PWD"],
        "tags": ["ls", "dir", "pasta", "diretorio", "arquivos"],
    },
    {
        "cmd": "ler",
        "category": "arquivos",
        "safety": "somente leitura (respeita jail)",
        "summary": "Le o conteudo de um arquivo texto (limitado em max_read_chars).",
        "syntax": "ler <arquivo>",
        "examples": ["ler README.md", "ler onixos/config.py"],
        "tags": ["cat", "ver", "arquivo", "texto"],
    },
    {
        "cmd": "metadados",
        "category": "arquivos",
        "safety": "somente leitura (respeita jail)",
        "summary": "Exibe metadados, permissoes, SHA-256, busca por nome, indice BFS (Haiku) e regex ripgrep.",
        "syntax": "metadados <caminho> | buscar <termo> [pasta] | buscar-meta <filtro> | rg <regex> [pasta]",
        "examples": ["metadados README.md", "buscar config onixos", "buscar-meta ext=py", "rg Zero-Trust onixos"],
        "tags": ["stat", "sha256", "buscar", "find", "bfs", "ripgrep", "rg", "jail"],
    },
    {
        "cmd": "escrever",
        "category": "arquivos",
        "safety": "confirmacao s/N + guarda Anti-Ransomware + checkpoint Time-Travel",
        "summary": "Grava texto em um arquivo de forma atomica (protegido por Anti-Ransomware e Time-Travel).",
        "syntax": "escrever <arquivo> : <conteudo>",
        "examples": ["escrever nota.txt : reuniao amanha"],
        "tags": ["gravar", "salvar", "criar", "arquivo", "atomico"],
    },
    {
        "cmd": "criar pasta",
        "category": "arquivos",
        "safety": "confirmacao s/N",
        "summary": "Cria um diretorio local respeitando o File Jail.",
        "syntax": "criar pasta <nome>",
        "examples": ["criar pasta relatorios"],
        "tags": ["mkdir", "diretorio", "pasta", "nova"],
    },
    {
        "cmd": "copiar",
        "category": "arquivos",
        "safety": "confirmacao s/N + guarda Anti-Ransomware + protecao de arquivos criticos",
        "summary": "Copia ou recorta/move arquivos de forma atomica com protecao de trilhas de auditoria.",
        "syntax": "copiar <origem> -> <destino> | mover <origem> -> <destino>",
        "examples": ["copiar nota.txt -> backup/nota.txt", "mover rascunho.txt -> docs/"],
        "tags": ["copy", "cp", "mover", "move", "recortar", "colar", "clipboard"],
    },
    {
        "cmd": "9p",
        "category": "arquivos",
        "safety": "somente leitura",
        "summary": "Le o namespace virtual unificado Plan 9 (/onix/hub, /onix/timeline, /onix/mcp, /onix/compliance, /onix/ips).",
        "syntax": "9p [/onix | /onix/hub | /onix/timeline | /onix/mcp | /onix/compliance | /onix/ips]",
        "examples": ["9p /onix", "9p /onix/ips", "9p /onix/compliance"],
        "tags": ["plan9", "virtualfs", "vfs", "namespace", "telemetria"],
    },
    # --- Onix IA 16D, Time-Travel & MCP ---
    {
        "cmd": "onix-ia",
        "category": "onix-ia",
        "safety": "somente leitura + imunidade D8 anti-injection",
        "summary": "Consulta o motor cognitivo Onix IA (16D / 512 camadas, memoria hibrida 64D, NER e sono REM).",
        "syntax": "onix-ia | cerebro | brain",
        "examples": ["onix-ia", "cerebro"],
        "tags": ["ia", "ai", "cerebro", "brain", "connectoma", "16d", "512", "memoria"],
    },
    {
        "cmd": "timeline",
        "category": "onix-ia",
        "safety": "somente leitura",
        "summary": "Exibe a linha do tempo encadeada SHA-256 de acoes (Agentic Time-Travel).",
        "syntax": "timeline [n] | linha-do-tempo [n]",
        "examples": ["timeline", "timeline 20"],
        "tags": ["timetravel", "historico", "passos", "checkpoints", "sha256"],
    },
    {
        "cmd": "diff",
        "category": "onix-ia",
        "safety": "somente leitura",
        "summary": "Gera Unified Diff linha a linha pre/pos de um passo gravado na Timeline.",
        "syntax": "diff <step_id> | time-diff <step_id>",
        "examples": ["diff step-0001"],
        "tags": ["timetravel", "diferenca", "auditoria", "step"],
    },
    {
        "cmd": "proof",
        "category": "onix-ia",
        "safety": "somente leitura",
        "summary": "Emite prova criptografica Ed25519 (RFC 8032) verificavel de um passo da Timeline.",
        "syntax": "proof <step_id> | prova <step_id>",
        "examples": ["proof step-0001"],
        "tags": ["ed25519", "assinatura", "prova", "timetravel", "auditoria"],
    },
    {
        "cmd": "rollback",
        "category": "onix-ia",
        "safety": "confirmacao s/N",
        "summary": "Desfaz atomicamente mutacoes de arquivo ate o estado exato anterior ao passo indicado.",
        "syntax": "rollback <step_id> | desfazer <step_id>",
        "examples": ["rollback step-0003"],
        "tags": ["desfazer", "restaurar", "timetravel", "undo", "atomico"],
    },
    {
        "cmd": "replay",
        "category": "onix-ia",
        "safety": "somente leitura (simulacao deterministica)",
        "summary": "Reexecuta deterministicamente um passo sob outro dominio ou papel RBAC sem alterar o disco.",
        "syntax": "replay <step_id> [dominio] [papel]",
        "examples": ["replay step-0002 untrusted", "replay step-0002 work viewer"],
        "tags": ["reexecutar", "simulacao", "timetravel", "rbac", "what-if"],
    },
    {
        "cmd": "mcp",
        "category": "onix-ia",
        "safety": "somente leitura (padrao) | mutacoes opt-in via --mcp-allow-writes",
        "summary": "Exibe status e estatisticas do Servidor MCP nativo (JSON-RPC 2.0 2024-11-05, 19 ferramentas).",
        "syntax": "mcp  (ou CLI: python main.py --mcp)",
        "examples": ["mcp"],
        "tags": ["jsonrpc", "protocolo", "agentes", "ferramentas", "server"],
    },
    # --- Defesa Ativa, IPS, Cofre & Forense ---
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
        "cmd": "compliance",
        "category": "defesa",
        "safety": "somente leitura",
        "summary": "Executa auditoria internacional NIST SP 800-207, OWASP LLM/Agentic, ISO 27001 e CIS v8.",
        "syntax": "compliance [json] | conformidade [json]",
        "examples": ["compliance", "compliance json", "@auditoria-executiva"],
        "tags": ["nist", "owasp", "iso27001", "cis", "conformidade", "auditoria"],
    },
    {
        "cmd": "escudo",
        "category": "defesa",
        "safety": "isca/liberar: confirmacao s/N | demais: leitura",
        "summary": "Motor IDS/IPS ativo (DEFCON 5..1, Auto-Lockdown, Anti-Ransomware, canarios, anti-evasao D8+, persistencia e exfiltracao).",
        "syntax": "escudo [matriz | ips | lockdown [motivo] | liberar | isca [pasta] | verificar | analisar <texto> | persistencia | exfiltracao]",
        "examples": ["escudo ips", "escudo matriz", "escudo analisar teste", "escudo lockdown", "escudo liberar"],
        "tags": ["shield", "ips", "ids", "defcon", "lockdown", "ransomware", "canario", "honeytoken", "injection"],
    },
    {
        "cmd": "forense-pack",
        "category": "defesa",
        "safety": "confirmacao s/N (disponivel mesmo em DEFCON 1)",
        "summary": "Exporta Pacote Forense IR em ZIP assinado com Ed25519 + SHA-256 (cadeia de custodia).",
        "syntax": "forense-pack [arquivo.zip] | ir-pack [arquivo.zip]",
        "examples": ["forense-pack incidente.zip"],
        "tags": ["forense", "ir", "incidente", "ed25519", "zip", "custodia", "evidencias"],
    },
    {
        "cmd": "forense-verificar",
        "category": "defesa",
        "safety": "somente leitura",
        "summary": "Valida assinatura Ed25519, hashes SHA-256 e protecao anti-ZipBomb/ZipSlip de um Pacote Forense IR.",
        "syntax": "forense-verificar <arquivo.zip> | ir-verify <arquivo.zip>",
        "examples": ["forense-verificar incidente.zip"],
        "tags": ["forense", "verificar", "custodia", "ed25519", "integridade"],
    },
    {
        "cmd": "cofre",
        "category": "defesa",
        "safety": "selar: confirmacao s/N | status/listar/abrir: autenticado (anti-brute-force)",
        "summary": "Cofre criptografico PBKDF2-HMAC-SHA256 + Encrypt-then-MAC com bloqueio anti-forca-bruta, SOPS/age e Sync E2EE.",
        "syntax": "cofre [status | listar | selar <chave> <valor> <senha> | abrir <chave> <senha>] | sops <k v pw> | sync <exportar|importar> <arq> <pw>",
        "examples": ["cofre status", "cofre listar", "cofre selar api_key valor123 SenhaForte!", "sync exportar bk.onixsync.enc Senha!"],
        "tags": ["vault", "criptografia", "hmac", "pbkdf2", "sops", "age", "sync", "e2ee"],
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
        "summary": "Calcula entropia de Shannon para sinalizar arquivos anomalos, cifrados ou ofuscados.",
        "syntax": "entropia [pasta]",
        "examples": ["entropia .", "entropia onixos"],
        "tags": ["shannon", "anomalia", "binario", "ofuscacao"],
    },
    {
        "cmd": "auditoria",
        "category": "defesa",
        "safety": "somente leitura",
        "summary": "Verifica a cadeia SHA-256 anti-adulteracao, lista eventos ou exporta SIEM CEF / OpenTelemetry.",
        "syntax": "auditoria [verificar | log [n] | siem [n]] | otel [n]",
        "examples": ["auditoria", "auditoria log 10", "auditoria siem 20", "otel 15"],
        "tags": ["audit", "log", "cadeia", "sha256", "siem", "cef", "otel"],
    },
    {
        "cmd": "relatorio",
        "category": "defesa",
        "safety": "somente leitura (html: confirmacao s/N)",
        "summary": "Gera relatorio executivo consolidado (texto, JSON, HTML ou SBOM assinado).",
        "syntax": "relatorio [json | html [arq] | sbom] | sbom [json]",
        "examples": ["relatorio", "relatorio json", "relatorio html exec.html", "sbom"],
        "tags": ["report", "executivo", "html", "sbom", "json", "auditoria"],
    },
    {
        "cmd": "nativos",
        "category": "defesa",
        "safety": "somente leitura",
        "summary": "Exibe status da ponte FFI poliglota (Rust onix_guard, C11 onix_sandbox, C# WinGuard).",
        "syntax": "nativos | native | motores",
        "examples": ["nativos"],
        "tags": ["rust", "c", "c11", "csharp", "ffi", "poliglota"],
    },
    {
        "cmd": "fwl7",
        "category": "defesa",
        "safety": "status/check: leitura | set: confirmacao s/N",
        "summary": "Firewall aplicacional outbound L7 (estilo Little Snitch) com regras por app/destino/porta.",
        "syntax": "fwl7 [status | check <app> [dest] [porta] | set <app> <allow|deny> [dest] [porta]]",
        "examples": ["fwl7", "fwl7 check curl example.com 443"],
        "tags": ["firewall", "l7", "outbound", "little-snitch", "rede"],
    },
    {
        "cmd": "identidade",
        "category": "defesa",
        "safety": "somente leitura",
        "summary": "Audita identidade, PAM/FIDO2, portao hardware-key, conformidade de frota e atestacao Ed25519.",
        "syntax": "identidade | fido2-gate | frota | atestar",
        "examples": ["identidade", "fido2-gate", "frota", "atestar"],
        "tags": ["pam", "fido2", "fleet", "attestation", "grapheneos", "ed25519"],
    },
    {
        "cmd": "pledge",
        "category": "defesa",
        "safety": "somente leitura",
        "summary": "Audita garantias de microkernel/BSD: OpenBSD pledge/unveil, Capsicum, NetBSD Veriexec, seL4 caps e TCB.",
        "syntax": "pledge | veriexec | caps | tcb",
        "examples": ["pledge", "veriexec", "caps", "tcb"],
        "tags": ["openbsd", "freebsd", "netbsd", "sel4", "asterinas", "capsicum", "unveil"],
    },
    {
        "cmd": "telemetria",
        "category": "defesa",
        "safety": "somente leitura",
        "summary": "Executa telemetria SOC/eBPF, Runtime Watch (canarios/integridade) e auditoria supply-chain Trivy.",
        "syntax": "telemetria | watch | trivy [pasta]",
        "examples": ["telemetria", "watch", "trivy ."],
        "tags": ["ebpf", "soc", "watch", "trivy", "supply-chain", "iac"],
    },
    {
        "cmd": "simular",
        "category": "defesa",
        "safety": "somente leitura",
        "summary": "Simula a decisao da PermissionPolicy para um agente e verbo sem executar.",
        "syntax": "simular <agente> <verbo>",
        "examples": ["simular files delete", "simular files write"],
        "tags": ["politica", "permissao", "dry-run", "rbac"],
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
    # --- Kali SecOps & DFIR ---
    {
        "cmd": "kali",
        "category": "kali",
        "safety": "somente leitura (anti-SSRF e restrito a loopback em portas)",
        "summary": "Suite Kali SecOps & DFIR: status, hashid, triagem forense, YARA-X, portas loopback, HTTP headers e TLS.",
        "syntax": "kali [status | hash <amostra> | triage <arq> | yara <arq> | ports [127.0.0.1] | http <url> | tls <host> [porta]]",
        "examples": ["kali", "kali hash 5d41402abc4b2a76b9719d911017c592", "kali triage main.py", "kali yara main.py", "kali ports"],
        "tags": ["secops", "dfir", "hashid", "yara", "http", "tls", "ssl", "ports"],
    },
    {
        "cmd": "hashid",
        "category": "kali",
        "safety": "somente leitura",
        "summary": "Atalho rapido para identificar algoritmos de hash (MD5, SHA-1, SHA-256, bcrypt, Argon2).",
        "syntax": "hashid <amostra>",
        "examples": ["hashid 5d41402abc4b2a76b9719d911017c592"],
        "tags": ["kali", "hash", "dfir", "secops"],
    },
    # --- Base Linux, Unix/BSD & Containers ---
    {
        "cmd": "linux",
        "category": "linux",
        "safety": "somente leitura",
        "summary": "Diagnostico defensivo Linux/Debian (distro, servicos, kernel, forense, privacidade, recursos, systemd, compat, isolamento).",
        "syntax": "linux [info | servicos | kernel | forense | privacidade | recursos | systemd | compat | isolamento]",
        "examples": ["linux info", "linux servicos", "linux kernel", "linux forense", "linux isolamento"],
        "tags": ["debian", "kernel", "sysctl", "portas", "servicos", "privacidade", "systemd", "posix", "isolamento"],
    },
    {
        "cmd": "smf",
        "category": "linux",
        "safety": "somente leitura",
        "summary": "Grafo de servicos SMF & Reincarnation Server (illumos/MINIX 3), sondas DTrace, auditoria Unix/BSD, Ignition e conteineres.",
        "syntax": "smf | dtrace | unix | ignition | conteineres | isolamento",
        "examples": ["smf", "dtrace", "unix", "ignition", "conteineres"],
        "tags": ["illumos", "minix", "dtrace", "bsd", "flatcar", "containers", "microvm"],
    },
    # --- Prompts avancados ---
    {
        "cmd": "@template",
        "category": "prompts",
        "safety": "conforme acoes do plano",
        "summary": "Executa planos multi-acao pre-definidos e encadeamento com ';' e variaveis seguras ($PWD, $HOME, $USER).",
        "syntax": "@<template> [arg]  |  /run <template> [arg]  |  cmd1 ; cmd2",
        "examples": ["@auditoria-completa", "@auditoria-executiva", "@auditoria-unix", "@diagnostico-enterprise", "@sistema-completo", "@triagem-pasta ."],
        "tags": ["macro", "plano", "template", "automacao", "encadeamento"],
    },
    # --- Console interno ---
    {
        "cmd": "/help",
        "category": "console",
        "safety": "interno",
        "summary": "Central de ajuda pesquisavel, lista completa de comandos (/commands), guias (/guide) e tour (/tour).",
        "syntax": "/help [termo|comandos] | /commands [cat] | comandos [cat] | /guide [tema] | /tour",
        "examples": ["/help", "comandos", "/commands defesa", "/help compliance", "/guide auditoria"],
        "tags": ["ajuda", "comandos", "commands", "lista", "guia", "tour", "manual"],
    },
    {
        "cmd": "/health",
        "category": "console",
        "safety": "interno",
        "summary": "Mostra saude, latencia media, eventos EventBus, agentes, status e reset do Circuit Breaker.",
        "syntax": "/health | /events [n] | /agents | /status | /audit | /doctor | /reset [agente]",
        "examples": ["/health", "/events 5", "/agents", "/status", "/reset"],
        "tags": ["supervisor", "circuit", "breaker", "latencia", "eventos", "eventbus"],
    },
    {
        "cmd": "/mode",
        "category": "console",
        "safety": "interno",
        "summary": "Alterna o modo de prompt (padrao, defesa, linux, conciso) e consulta historico/templates.",
        "syntax": "/mode [padrao|defesa|linux|conciso] | /templates | /history | /exit",
        "examples": ["/mode defesa", "/mode linux", "/templates", "/history"],
        "tags": ["perfil", "prompt", "modo", "historico", "sair"],
    },
    {
        "cmd": "/theme",
        "category": "console",
        "safety": "interno",
        "summary": "Alterna a paleta visual do terminal (cyber, obsidian, emerald, amber, mono) ou abra Desktop GUI com --gui.",
        "syntax": "/theme [cyber|obsidian|emerald|amber|mono]",
        "examples": ["/theme cyber", "/theme emerald", "python main.py --gui"],
        "tags": ["visual", "tema", "cor", "ansi", "gui", "desktop", "hud"],
    },
]

HELP_GUIDES = {
    "inicio": (
        "GUIA RAPIDO: Primeiros passos no Onix OS\n"
        "  1. Liste todos os comandos      : comandos  (ou /help comandos)\n"
        "  2. Veja telemetria e 11 pilares : sistema ; doctor\n"
        "  3. Confira a saude dos agentes  : /health ; watchdog\n"
        "  4. Avalie postura e compliance  : hardening ; compliance\n"
        "  5. Busque ajuda de um comando   : /help <palavra>"
    ),
    "auditoria": (
        "GUIA RAPIDO: Auditoria Defensiva & Compliance Completa\n"
        "  1. Rode o plano completo        : @auditoria-completa\n"
        "  2. Conformidade NIST/OWASP/ISO  : compliance  (ou @auditoria-executiva)\n"
        "  3. Crie um baseline FIM         : fim baseline .\n"
        "  4. Verifique alteracoes depois  : fim verificar .\n"
        "  5. Escaneie segredos e entropia : @triagem-pasta .\n"
        "  6. Valide a trilha SHA-256      : auditoria"
    ),
    "defesa": (
        "GUIA RAPIDO: Defesa Ativa IPS, Anti-Ransomware & Resposta a Incidentes\n"
        "  1. Status DEFCON / IPS Ativo    : escudo ips\n"
        "  2. Acionar Lockdown emergencial : escudo lockdown motivo\n"
        "  3. Exportar Pacote IR Ed25519   : forense-pack incidente.zip\n"
        "  4. Validar Cadeia de Custodia   : forense-verificar incidente.zip\n"
        "  5. Liberar Lockdown (com s/N)   : escudo liberar"
    ),
    "timetravel": (
        "GUIA RAPIDO: Agentic Time-Travel & MCP Zero-Trust\n"
        "  1. Ver linha do tempo SHA-256   : timeline 15\n"
        "  2. Ver diff de um passo         : diff step-0001\n"
        "  3. Emitir prova Ed25519         : proof step-0001\n"
        "  4. Simular em outro dominio     : replay step-0001 untrusted\n"
        "  5. Desfazer atomicamente (s/N)  : rollback step-0001\n"
        "  6. Status do servidor MCP       : mcp"
    ),
    "forense": (
        "GUIA RAPIDO: Triagem Forense & Kali DFIR Somente Leitura\n"
        "  1. Snapshot do host em JSON     : linux forense\n"
        "  2. Triagem DFIR / YARA-X        : kali triage <arquivo> ; kali yara <arquivo>\n"
        "  3. Inspecione magic bytes/ELF/PE: cabecalho <arquivo>\n"
        "  4. Veja bytes em hexadecimal    : hexdump <arquivo> 128\n"
        "  5. Detecte arquivos anomalos    : entropia <pasta>"
    ),
    "prompts": (
        "GUIA RAPIDO: Prompts Avancados\n"
        "  - Trocar modo de prompt         : /mode defesa\n"
        "  - Encadear comandos com ';'     : sistema ; hardening ; compliance\n"
        "  - Variaveis seguras de contexto : listar $PWD | eco $OS $HOST\n"
        "  - Repetir historico             : /history | !! | !1"
    ),
    "instalacao": (
        "GUIA RAPIDO: Instalacao WSL2 / Standalone / Disco\n"
        "  1. Instalador WSL2 (Windows)    : scripts/instalar_onix_wsl.bat\n"
        "  2. Instalador Standalone Multi  : python -m onixos.core.standalone_installer\n"
        "  3. Midia de instalacao em disco : OnixDiskCreator.bat (ou python onix-disk-creator.pyz)\n"
        "  4. Disco dedicado UEFI + defesa : sudo bash onix-installer/onix-install.sh --disk /dev/sdX --blue-team"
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

    def list_commands(self, category: str = "") -> str:
        """Exibe a lista completa de comandos do Onix OS agrupada por categoria."""
        cat_filter = (category or "").strip().lower()
        by_cat = {}
        for e in self.entries:
            by_cat.setdefault(e["category"], []).append(e)

        lines = [
            "========================================================================",
            "  LISTA COMPLETA DE COMANDOS DO ONIX OS (%d grupos de comandos)" % len(self.entries),
            "========================================================================",
        ]
        matched_any = False
        for cat_key, cat_title in CATEGORY_ORDER:
            if cat_filter and cat_filter not in cat_key and cat_filter not in cat_title.lower():
                continue
            items = by_cat.get(cat_key, [])
            if not items:
                continue
            matched_any = True
            lines.append("")
            lines.append("[%s] %s" % (cat_key.upper(), cat_title))
            for e in items:
                lines.append("  %-18s %s" % (e["cmd"], e["summary"]))
                lines.append("  %-18s Sintaxe: %s" % ("", e["syntax"]))

        if not matched_any:
            cats = ", ".join(k for k, _ in CATEGORY_ORDER)
            return "Categoria '%s' nao encontrada. Categorias disponiveis: %s" % (cat_filter, cats)

        lines.extend([
            "",
            "------------------------------------------------------------------------",
            "Dicas: '/help <comando>' abre o cartao completo com exemplos.",
            "       'comandos <categoria>' filtra por categoria (%s)." % ", ".join(k for k, _ in CATEGORY_ORDER),
            "       '/guide <tema>' abre guias rapidos (%s)." % ", ".join(sorted(self.guides)),
            "========================================================================",
        ])
        return "\n".join(lines)

    def overview(self, active_mode: str = "padrao") -> str:
        by_cat = {}
        for e in self.entries:
            by_cat.setdefault(e["category"], []).append(e["cmd"])

        lines = [
            "=== Central de Ajuda do Onix OS (modo ativo: %s) ===" % active_mode,
            "Use 'comandos' (ou '/help comandos') para a lista completa com sintaxe,",
            "ou '/help <comando ou termo>' para detalhes e busca inteligente.",
            "",
        ]
        for cat_key, _ in CATEGORY_ORDER:
            cmds = by_cat.get(cat_key, [])
            if cmds:
                lines.append("  %-10s: %s" % (cat_key.upper(), ", ".join(cmds)))

        lines.extend([
            "",
            "Comandos do console: /help [tema] | /commands [cat] | /guide [tema] | /tour | /status | /agents | /health | /events | /audit | /doctor | /mode | /theme | /templates | /history | /exit",
            "Guias rapidos (/guide): %s" % ", ".join(sorted(self.guides)),
        ])
        if active_mode == "defesa":
            lines.append("Dica [defesa]: experimente 'escudo ips', 'compliance', '@auditoria-completa' ou '/guide defesa'.")
        elif active_mode == "linux":
            lines.append("Dica [linux]: experimente 'linux compat ; linux kernel ; smf' ou '/guide forense'.")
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

        # 0. Lista completa de comandos (com filtro opcional de categoria)
        q_parts = q.split(None, 1)
        if q_parts[0] in ("comandos", "commands", "lista", "todos", "all"):
            cat_arg = q_parts[1].strip() if len(q_parts) > 1 else ""
            return self.list_commands(cat_arg)

        # 1. Correspondencia exata de comando
        exact = self._by_cmd(q)
        if exact is not None:
            return self.format_card(exact)

        # 2. Correspondencia exata de categoria
        for cat_key, _ in CATEGORY_ORDER:
            if q == cat_key:
                return self.list_commands(cat_key)

        # 3. Correspondencia exata de guia
        if q in self.guides:
            return self.guides[q]

        # 4. Busca por substring ou tag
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
                lines.append("  %-16s [%-8s] %s" % (e["cmd"], e["category"], e["summary"]))
            lines.append("Dica: use '/help <comando>' para ver sintaxe e exemplos ou 'comandos' para a lista completa.")
            return "\n".join(lines)

        # 5. Sugestao fuzzy
        sugg = self.suggest(q)
        if sugg:
            return "Nenhum topico exato para '%s'. Voce quis dizer: %s?" % (q, ", ".join(sugg))
        return "Nenhum topico encontrado para '%s'. Digite '/help' ou 'comandos' para ver todas as categorias." % q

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
            "  1. Interfaces      : Console REPL (temas ANSI), Desktop HUD (--gui) e Web Spatial Shell (Node.js).\n"
            "  2. Nucleo Onix IA  : Motor cognitivo 16D/512L com memoria hibrida 64D, NER e imunidade D8.\n"
            "  3. Zero-Trust/IPS  : RBAC, dominios Qubes/OpenBSD, DEFCON 5..1, Anti-Ransomware e Pacote Forense Ed25519.\n"
            "  4. Time-Travel/MCP : Timeline SHA-256 com diff/proof/rollback/replay + Servidor MCP nativo (19 tools).\n"
            "  5. Agentes & Office: 13 agentes confinados, Onix Office Pro (Writer/Calc/Slides) e Kali SecOps/DFIR.\n"
            "Digite 'comandos' para a lista completa ou '/guide inicio' para comecar."
        )
