# Arquitetura do Onix OS v1.0.0

## Visão Geral e Princípio Inviolável

O **Onix OS** implementa separação estrita entre **decisão cognitiva** e **execução determinística**:

> O núcleo de IA **decide** (texto livre → `Intent { reply, actions[] }`);
> O sistema **executa** (verbos fechados, validados e auditados).
> Essa direção **nunca** é invertida.

## Fluxo Completo (Zero-Trust + Poliglota)

```
 ┌────────────────────────────────────────────────────────────────────┐
 │ Interfaces: Console REPL (ANSI) | OnixDesktop HUD | Web HUD (Node) │
 └──────────────────────────────────┬─────────────────────────────────┘
                                    │ entrada do operador / API loopback
                                    ▼
                       ┌──────────────────────────┐
                       │      PromptEngine        │ sanitizacao Trojan Source,
                       │ modos / @templates / ';' │ redacao de senhas, vars
                       └────────────┬─────────────┘
                                    ▼
                       ┌──────────────────────────┐
                       │      Núcleo de IA        │ contrato AICore
                       │     stub   |   onix      │ carregado por core_loader
                       └────────────┬─────────────┘
                                    │ Intent { reply, actions[] }
                                    ▼
                       ┌──────────────────────────┐   registro SHA-256 + fsync
                       │          Router          ├────────────────► ┌──────────┐
                       └─────┬──────────────┬─────┘                  │ AuditLog │
                             │              │ eventos                └──────────┘
                             │              └──────────────────────► ┌──────────┐
                             ▼                                       │ EventBus │
                   ┌──────────────────┐                              └──────────┘
                   │ PermissionPolicy │ nega / exige confirmacao s/N / permite
                   └────────┬─────────┘
                            ▼
                   ┌──────────────────┐
                   │ AgentSupervisor  │ Circuit Breaker + telemetria de latencia
                   └────────┬─────────┘
                            ▼
 ┌─────────┬──────────┬──────────┬───────────┬────────────┬──────────────┐
 │  Files  │   Apps   │  System  │  Defense  │   Linux    │    Shield    │
 │ atomic  │  lista   │  SO/CPU  │ FIM/secr. │  kernel/   │ honeytokens/ │
 │ write   │ fechada  │   RAM    │ relatorio │  forense   │ prompt_shield│
 └────┬────┴────┬─────┴────┬─────┴─────┬─────┴─────┬──────┴──────┬───────┘
      └─────────┴──────────┴───────────┴───────────┴─────────────┘
                                    ▼
                   ┌──────────────────────────────────┐
                   │        NativeBridge (FFI)        │
                   │ Rust | C11 | C#/.NET | Fallback  │
                   └────────────────┬─────────────────┘
                                    ▼
                   ┌──────────────────────────────────┐
                   │   Sistema Operacional / Kernel   │
                   │ Win | Linux/Debian | macOS | UEFI│
                   └──────────────────────────────────┘
```

## Mapa de Componentes

| Caminho | Linguagem | Responsabilidade |
|---|---|---|
| `main.py` | Python | CLI (`--exec`, `--json`, `--strict`, `--config`, `--dry-run`, `--gui`, `--version`, `--selftest`) e boot |
| `onixos/config.py` | Python | Configuração central (`Config.from_file`, variáveis de ambiente, `to_public_dict`) |
| `onixos/core_loader.py` | Python | Carrega `integrations/onix_core.py` ou realiza fallback resiliente para `StubCore` |
| `onixos/core/intent.py` | Python | `Action` e `Intent` — linguagem franca entre IA e sistema |
| `onixos/core/ai_core.py` | Python | Contrato abstrato `AICore` |
| `onixos/core/stub_core.py` | Python | Núcleo determinístico em português com cobertura completa dos 6 agentes |
| `onixos/core/prompt_engine.py` | Python | Sanitização *Trojan Source*, redação de senhas no histórico, modos, `@templates`, encadeamento `;` |
| `onixos/core/router.py` | Python | Orquestrador: agente → política → dry-run → circuit breaker → confirmação → execução + auditoria + EventBus |
| `onixos/core/supervisor.py` | Python | `AgentSupervisor`: *Circuit Breaker* (HEALTHY / DEGRADED / OPEN / HALF_OPEN) e métricas por agente |
| `onixos/core/event_bus.py` | Python | Barramento de eventos desacoplado com ring-buffer em memória |
| `onixos/core/help_system.py` | Python | Central de ajuda pesquisável com sugestão *fuzzy*, guias e tour |
| `onixos/security/permissions.py` | Python | `PermissionPolicy`: negação por padrão, lista negra absoluta e confirmação obrigatória |
| `onixos/security/audit.py` | Python | `AuditLog`: cadeia SHA-256 encadeada com `fsync`, `chmod 600` e `summary()` |
| `onixos/security/native_bridge.py` | Python (ctypes) | Ponte FFI poliglota para Rust, C11 e C#/.NET com fallback transparente |
| `onixos/agents/files_agent.py` | Python | `list`, `read`, `write` (atômico + travas em arquivos críticos e `.git/hooks`), `mkdir` |
| `onixos/agents/apps_agent.py` | Python | `open` restrito à lista fechada `config.known_apps` |
| `onixos/agents/system_agent.py` | Python | `info` (SO, CPU, memória nativa sem dependências) |
| `onixos/agents/defense_agent.py` | Python | FIM atômico, scanner de segredos redigido, entropia, auditoria, hardening, `policy_sim`, senha, hexdump, bin_header + Authenticode, `security_report`, `native_status` |
| `onixos/agents/linux_agent.py` | Python | Hardening de kernel (`sysctl`), portas TCP, privacidade, recursos, `systemd`, compatibilidade e snapshot forense |
| `onixos/agents/shield_agent.py` | Python | Honeytokens/canários atômicos, Prompt Shield, auditoria de persistência/hijack, anti-exfiltração e matriz de contra-medidas |
| `onixos/shell/console.py` | Python | REPL interativo, `readline` POSIX com remoção de senhas, confirmação `s/N`, comandos `/` |
| `onixos/shell/theme.py` | Python | 5 paletas ANSI (com suporte nativo Windows VT e `NO_COLOR`) |
| `onixos/shell/gui.py` | Python (tkinter) | `OnixDesktop` HUD escuro com execução assíncrona em thread dedicada e confirmação modal |
| `native/onix-guard-rs/` | Rust | Biblioteca C-ABI *memory-safe*: SHA-256, entropia de Shannon, `const_time_eq`, detecção *Trojan Source* |
| `native/onix-sandbox-c/` | C11 | Biblioteca C-ABI de kernel: `PR_SET_NO_NEW_PRIVS`, `PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`, `onix_secure_zero` |
| `native/onix-win-guard-cs/` | C# / .NET x64 | Guarda nativo Windows: UAC, Firewall, Defender, RDP, privilégio e verificação Authenticode |
| `web-dashboard/` | Node.js ESM + HTML5 + CSS3 | Executive Web Security HUD em loopback `127.0.0.1`, token efêmero 192-bit, CSP estrita e API JSON |
| `scripts/onix_win_hardening.ps1` | PowerShell | Auditoria defensiva somente leitura de hosts Windows |
| `linux/` | Docker + Bash + sysctl | Container multi-stage Debian (compila C11 + runtime não-root) e scripts de endurecimento |
| `onix-installer/` | Bash estrito | Instalador bare-metal UEFI/BIOS e Dual-Boot seguro com testes automatizados |
| `onix-disk-creator/` | Python (zipapp) | Gerador GUI/CLI de mídia de instalação com `MANIFEST.json` e `SHA256SUMS.txt` |
| `integrations/onix_core_template.py` | Python | Gabarito HTTP/JSON com suporte a Bearer Token (`ONIX_API_TOKEN`) para conectar a IA real |

## Ordem de Validação no Router

Para cada `Action`:

1. **Agente inexistente** → `[ERRO] agente desconhecido: X` (registra `ERROR` no `AuditLog` e `EventBus`, segue para a próxima ação)
2. **Política nega** → `[NEGADO] <desc> - <motivo>` (registra `DENY`)
3. **`dry_run=True`** → `[DRY-RUN] agent.verb args` (registra `DRY_RUN`, nada é executado)
4. **Circuit Breaker aberto** → `[ISOLADO] <desc> - <motivo>` (registra `ISOLATED`)
5. **`requires_confirm=True`** → `confirm_fn(action)`; recusa → `[CANCELADO]` (registra `CANCEL`)
6. **Execução isolada** (`try/except`) → sucesso registra `ALLOW` + atualiza latência no `Supervisor`; exceção vira `[ERRO] Tipo: msg`, incrementa contador de falhas do `Supervisor` e registra `ERROR`

## Modelo de Segurança (10 Garantias)

1. **Negar por padrão** — um agente só executa verbos declarados em `capabilities` **e** implementados como `do_<verb>`.
2. **Lista negra absoluta** — `delete`, `remove`, `rmdir`, `shutdown`, `reboot`, `format`, `kill` nunca passam, mesmo que a IA insista ou com confirmação.
3. **Confirmação humana soberana** — `write`, `mkdir`, `fim_baseline` e `canary_deploy` sempre exigem confirmação `s/N` (ou modal na GUI), marcada exclusivamente pela `PermissionPolicy`.
4. **Trilha de auditoria anti-adulteração** — cadeia SHA-256 em `.onix_audit.jsonl` com `fsync`, `chmod 600` e bloqueio dinâmico de sobrescrita.
5. **Escrita atômica e proteção de arquivos críticos** — `files.write`, FIM e Canários usam arquivo temporário + `fsync` + `os.replace`; escrita em logs de auditoria, baselines, `.git/hooks/` e caminhos críticos do SO é negada.
6. **Higiene de credenciais** — comandos `senha`/`password` nunca exibem a senha e são redigidos automaticamente tanto no histórico em memória quanto no `readline` (`~/.onix_history`).
7. **Proteção anti-injection e *Trojan Source*** — sanitização de caracteres Bidi/Zero-Width/Null/ANSI no `PromptEngine`, inspeção dedicada via `shield.prompt_shield` e aceleração *memory-safe* em Rust.
8. **Isolamento de falhas e anti-cascata** — `AgentSupervisor` com *Circuit Breaker* isola agentes instáveis automaticamente.
9. **Sem execução arbitrária de shell** — não existe verbo de shell/eval nos agentes; o Web Dashboard usa `execFile` estritamente em `127.0.0.1` com token efêmero de 192 bits e CSP estrita.
10. **Boot resiliente** — qualquer falha ao carregar `integrations/onix_core.py` ou bibliotecas nativas FFI gera aviso/fallback seguro sem interromper o sistema.
