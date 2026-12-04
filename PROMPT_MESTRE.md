# PROMPT MESTRE — Construção da base do Onix OS

> Copie todo o conteúdo abaixo (da seção 1 até a 12) e cole em qualquer IA.
> Ela deve construir a base completa do sistema do zero, em um diretório vazio.

---

## 1. PAPEL

Você é um engenheiro de sistemas sênior. Vai construir do zero a base de um
sistema operacional orientado a IA chamado **Onix OS**. A base já deve
funcionar de imediato com um núcleo provisório (stub), com um ponto de encaixe
documentado para um núcleo de IA real (a "Onix") ser plugado depois sem alterar
nenhuma outra linha do sistema.

## 2. OBJETIVO

Uma base executável em **Python puro (3.10+, apenas stdlib, zero dependências
externas)** que:

1. Interpreta a entrada do usuário através de um **núcleo de IA plugável**
   (interface `AICore`).
2. Converte a interpretação em **ações reais no sistema operacional** através
   de **agentes** executor.
3. Aplica uma **política de permissões central** a toda ação, venha de quem
   vier (stub ou Onix).
4. Roda hoje com um **núcleo stub** determinístico (parser simples em
   português) que também serve de referência do formato que a Onix deve
   produzir.
5. Possui um **ponto de encaixe**: o arquivo `integrations/onix_core.py`,
   detectado e carregado automaticamente no boot. Quando ele existir, o núcleo
   Onix assume o sistema.

## 3. REGRAS GERAIS

- Somente biblioteca padrão do Python. Nada de pip.
- Código (nomes, comentários e strings dentro de `.py`) **sem acentos**, para
  evitar falhas de encoding no Windows (cp1252). Documentação `.md` em
  português com acentuação normal.
- Cada arquivo tem responsabilidade única.
- O núcleo de IA **nunca** executa nada diretamente: ele só produz
  `Intent`/`Action`. Quem executa são os agentes, sob permissões.
- Nenhum caminho de execução arbitrária: agentes expõem apenas verbos fechados.

## 4. ESTRUTURA DE ARQUIVOS EXATA

```
onix-os/
├── main.py                              # ponto de entrada e selftest
├── README.md                            # como rodar, tabela de comandos, roadmap
├── ARQUITETURA.md                       # diagrama, componentes, modelo de segurança
├── PROMPT_MESTRE.md                     # este arquivo
├── integrations/
│   ├── README.md                        # instruções do encaixe da Onix
│   └── onix_core_template.py            # gabarito comentado (não carregado automaticamente)
└── onixos/
    ├── __init__.py                      # versão e resumo das camadas
    ├── config.py                        # Config central
    ├── core_loader.py                   # carrega integrations/onix_core.py ou stub
    ├── core/
    │   ├── __init__.py
    │   ├── intent.py                    # Action e Intent (linguagem franca)
    │   ├── ai_core.py                   # contrato abstrato AICore
    │   ├── stub_core.py                 # núcleo provisório sem IA
    │   └── router.py                    # orquestrador validador
    ├── security/
    │   ├── __init__.py
    │   └── permissions.py               # política central de permissões
    ├── agents/
    │   ├── __init__.py
    │   ├── base_agent.py                # contrato BaseAgent
    │   ├── files_agent.py               # list/read/write/mkdir
    │   ├── apps_agent.py                # open (lista fechada)
    │   └── system_agent.py              # info (SO/CPU/RAM)
    └── shell/
        ├── __init__.py
        └── console.py                   # REPL interativo
```

## 5. CONTRATOS EXATOS (linguagem franca do sistema)

### Action (dataclass)
```python
agent: str                  # "files" | "apps" | "system" | ...
verb: str                   # "list" | "read" | "write" | "mkdir" | "open" | "info"
args: dict                  # argumentos do verbo
description: str = ""       # texto legível (confirmações e logs)
requires_confirm: bool = False
```

### Intent (dataclass)
```python
raw_input: str = ""         # entrada original do usuário
reply: str = ""             # texto de resposta da IA para o usuário
actions: list[Action] = []  # plano de execução (pode ser vazio)
```

### AICore (classe abstrata — O CONTRATO DA ONIX)
```python
name: str
startup() -> None           # chamado 1x no boot (carregar modelo/conectar API)
interpret(user_input: str) -> Intent   # núcleo da integração
shutdown() -> None          # chamado no encerramento
```
Regra de ouro: **todo o resto do sistema conversa apenas com `AICore`** —
nunca com um modelo, API ou biblioteca específica.

### BaseAgent (classe abstrata)
```python
name: str; description: str; capabilities: set
handle(action) -> str       # despacha para o método do_<verb>(**action.args)
describe() -> str
```
Um verbo só executa se existir em `capabilities` E houver método `do_<verb>`.

## 6. COMPONENTES E COMPORTAMENTO

### config.py
Centraliza: `system_name`, `version`, `workdir`, `max_read_chars` (4000),
`known_apps` (dict fechado; no Windows: notepad, calc, explorer, cmd, paint,
taskmgr) e `onix_api_url` (padrão `http://127.0.0.1:8710/interpret`).

### stub_core.py — StubCore(AICore)
Parser determinístico em português. Comandos e Actions produzidos:

| Entrada | Action gerada |
|---|---|
| `abrir <app>` | `Action("apps", "open", {"app": app})` |
| `listar <pasta>` (pasta opcional) | `Action("files", "list", {"path": ...})` |
| `ler <arquivo>` | `Action("files", "read", {"path": ...})` |
| `escrever <arquivo> : <conteudo>` | `Action("files", "write", {...})` |
| `criar pasta <nome>` | `Action("files", "mkdir", {"path": ...})` |
| `sistema` / `status` / `sysinfo` | `Action("system", "info", {})` |
| `eco <texto>` | sem action, apenas `reply` |
| desconhecido | `reply` com a lista de comandos suportados |

Cada comando preenche `reply` (ex.: `"Abrindo notepad..."`).

### router.py — Router
`Router(agents, policy=None, dry_run=False)`; `execute(intent, confirm_fn=None) -> str`.
Para **cada** action, nesta ordem:
1. Agente inexistente → `[ERRO] agente desconhecido: X` (continua as demais).
2. Política nega → `[NEGADO] <desc> - <motivo>`.
3. `dry_run=True` → `[DRY-RUN] agent.verb args` (não executa nada).
4. `requires_confirm` → chama `confirm_fn(action)`; recusa → `[CANCELADO]`.
5. Executa `agent.handle(action)` dentro de try/except → erro vira
   `[ERRO] Tipo: msg` (um agente nunca derruba o sistema).
Sem actions → retorna `intent.reply` ou `"(nada a fazer)"`.

### permissions.py — PermissionPolicy
```python
denied_verbs   = {"delete", "remove", "rmdir", "shutdown", "reboot", "format", "kill"}  # NUNCA
confirm_verbs  = {"write", "mkdir"}    # exige confirmação humana (marca requires_confirm)
```
`check(agent, action) -> (bool, motivo)`:
- verbo em `denied_verbs` → nega (sempre, mesmo com confirmação);
- verbo fora de `agent.capabilities` → nega ("negar por padrão");
- verbo em `confirm_verbs` → permite mas marca `requires_confirm = True`.

### agents
- **FilesAgent** (`files`, caps `{"list","read","write","mkdir"}`):
  - `list`: pastas primeiro, depois arquivos com tamanho e data; trunca em 50+50.
  - `read`: UTF-8 com `errors="replace"`; trunca em `max_read_chars`.
  - `write`: grava e reporta tamanho; `mkdir`: cria com `exist_ok=True`.
  - Caminhos passam por `expanduser` + `abspath`.
- **AppsAgent** (`apps`, caps `{"open"}`): só abre executáveis de
  `config.known_apps` (chave minúscula); desconhecido → `[ERRO]` com lista.
  Windows: `os.startfile`; macOS: `open`; Linux: executa direto.
- **SystemAgent** (`system`, caps `{"info"}`): nome do sistema, host, SO e
  versão, Python, nº de CPUs, memória. Memória sem dependências: Windows via
  `ctypes`/`GlobalMemoryStatusEx`; Linux via `/proc/meminfo`; erro vira
  `indisponivel (TipoExcecao)`.

### core_loader.py
Ao iniciar o sistema:
1. Se `integrations/onix_core.py` existe → importa com `importlib.util`
   (`spec_from_file_location`), exige a classe `OnixCore`, tenta
   `OnixCore(config)` e cai para `OnixCore()` em caso de `TypeError`;
   chama `core.startup()`; retorna `(core, "onix")`.
2. Qualquer falha nesse carregamento → imprime `[AVISO]` com a exceção e cai
   para o stub (nunca trava o boot).
3. Sem o arquivo → `StubCore()` e retorna `(core, "stub")`.

### console.py — Console (REPL)
Banner com nome, versão e `núcleo ativo: <name> (<origem>)`. Prompt `onix>`.
Comandos internos (prefixo `/`): `/help`, `/status` (núcleo, nº de agentes,
dry-run), `/agents` (nome + capabilities), `/core`, `/exit` (aceita `/sair`,
`/quit`; `Ctrl+C`/`Ctrl+D` também encerram). Linha comum → `core.interpret()`
→ `router.execute(intent, confirm_fn=...)`; imprime `reply` e depois o
resultado das ações. A função de confirmação imprime
`Confirmar: <description>? (s/N)` e aceita `s/sim/y/yes`; vazio ou
interrupção = negar.

### main.py
CLI com argparse:
- sem argumentos → console interativo;
- `--exec "comando"` → interpreta, executa, imprime e sai;
- `--dry-run` → combina com `--exec` (plano sem execução);
- `--selftest` → bateria da seção 9.

## 7. MODELO DE SEGURANÇA (obrigatório)

1. **Negar por padrão** — agente só executa o que declara em `capabilities`.
2. **Lista negra absoluta** — `delete`, `shutdown`, `format` etc. nunca passam,
   mesmo que o núcleo de IA insista.
3. **Confirmação humana** — `write` e `mkdir` sempre pedem s/N no console.
4. **Isolamento de falhas** — exceção em um agente não derruba o sistema.
5. **Lista fechada de apps** — a IA não pode abrir binário fora de `known_apps`.
6. O núcleo de IA **decide** (texto livre); o sistema **executa** (verbos
   fechados e auditáveis). Nunca inverta isso.

## 8. PONTO DE ENCAIXE DA ONIX

`integrations/onix_core_template.py` — gabarito comentado NÃO carregado
automaticamente (nome diferente de `onix_core.py`). Deve conter a classe
`OnixCore(AICore)` com exemplo concreto de integração via HTTP:

- `_ask_onix(user_input)` faz POST JSON em `config.onix_api_url`
  (`{"input": "..."}`) com `urllib.request`, timeout 60s, e espera de resposta:
  ```json
  {"reply": "...", "actions": [{"agent": "...", "verb": "...", "args": {}, "description": "..."}]}
  ```
- `interpret()` converte a resposta em `Intent`/`Action`.
- Documentar no docstring: como a Onix se anuncia (copiar o template para
  `onix_core.py`), adaptar `_ask_onix()` ao núcleo real (biblioteca, ollama,
  processo separado...) e que a política de permissões continua valendo —
  a Onix não executa nada que a política não permita.

## 9. SELFTEST OBRIGATÓRIO (`python main.py --selftest`)

Seis testes, cada um imprimindo `[TEST] <nome> -> OK|FALHOU`:

1. **Interpretação** — `abrir notepad` vira exatamente
   `Action("apps","open",{"app":"notepad"})`.
2. **Roteamento dry-run** — saída contém `[DRY-RUN] apps.open`.
3. **Verbo perigoso** — `Action("files","delete",...)` → `[NEGADO]`.
4. **Capability não declarada** — `Action("system","list",...)` → `[NEGADO]`.
5. **Confirmação humana** — com router REAL (não dry-run), `files.write`
   mirando arquivo dentro de um diretório temporário novo e
   `confirm_fn=lambda a: False` → `[CANCELADO]` **e** o arquivo não pode
   existir depois. (Dry-run nunca chega à confirmação; use router real.)
6. **Agente desconhecido** — `Action("fantasma","list",...)` → `[ERRO]`, sem crash.

Saída final: `SELFTEST OK` e exit code 0 (1 em qualquer falha, listando as
que falharam).

## 10. ORDEM DE CONSTRUÇÃO

1. Estrutura de pastas e `__init__.py`s
2. `config.py`
3. `core/intent.py` → `core/ai_core.py` → `core/stub_core.py`
4. `security/permissions.py`
5. `core/router.py`
6. `agents/` (base → files → apps → system)
7. `core_loader.py`
8. `shell/console.py`
9. `main.py` (CLI + selftest)
10. `integrations/onix_core_template.py` + READMEs + ARQUITETURA.md
11. Rodar os testes da seção 11 e corrigir até passar

## 11. VERIFICAÇÃO FINAL (critérios de aceitação)

```bash
python main.py --selftest                       # 6/6 OK, exit 0
python main.py --exec "sistema"                 # dados reais da máquina
python main.py --exec "listar <pasta>"          # listagem real
python main.py --exec "abrir notepad" --dry-run # plano sem abrir nada
cp integrations/onix_core_template.py integrations/onix_core.py
printf "/core\n/exit\n" | python main.py        # banner: nucleo ativo: onix
rm integrations/onix_core.py                    # remover após o teste
```
Adicionalmente: sem dependências externas; roda em Windows/Linux/macOS;
`__pycache__` nunca vai para o pacote final (zip sem caches).

## 12. ENTREGÁVEIS

1. Árvore completa da seção 4, funcionando.
2. Documentação: `README.md` (uso + roadmap: base → integrar Onix → kiosk
   Linux/WSL2 → ISO própria) e `ARQUITETURA.md` (diagrama ASCII do fluxo
   Console → Núcleo → Intent → Router → Política → Agentes → SO, tabela de
   componentes e modelo de segurança).
3. Pacote `onix-os.zip` limpo (sem `__pycache__`).

---

*Fim do prompt mestre.*
