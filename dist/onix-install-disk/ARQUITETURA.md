# Arquitetura do Onix OS

## Fluxo

```
 ┌──────────────┐   texto livre
 │   Console    │ ───────────────┐
 │ (shell/REPL) │                │
 └──────────────┘                ▼
                       ┌───────────────────┐
                       │  Núcleo de IA     │  AICore (contrato)
                       │  stub  |  onix    │  carregado por core_loader
                       └─────────┬─────────┘
                                 │ Intent { reply, actions[] }
                                 ▼
                       ┌───────────────────┐     registro SHA-256
                       │      Router       │ ─────────────────────► ┌────────────┐
                       └─────────┬─────────┘                        │  AuditLog  │
                                 │ check(agent, action)             └────────────┘
                                 ▼
                       ┌───────────────────┐
                       │ PermissionPolicy  │  nega / exige confirmação / permite
                       └─────────┬─────────┘
                                 │ (confirmação humana s/N se necessário)
                                 ▼
       ┌──────────────┬──────────────┬──────────────┬───────────────────────┐
       │  FilesAgent  │  AppsAgent   │ SystemAgent  │     DefenseAgent      │
       │ list/read/   │ open (lista  │ info         │ fim / secret_scan /   │
       │ write/mkdir  │ fechada)     │              │ entropy / audit /     │
       │              │              │              │ hardening / policy_sim│
       └──────┬───────┴──────┬───────┴──────┬───────┴───────────┬───────────┘
              ▼              ▼              ▼                   ▼
       ┌────────────────────────────────────────────────────────────────────┐
       │               Sistema Operacional (Win/Linux/Mac)                  │
       └────────────────────────────────────────────────────────────────────┘
```

O núcleo de IA **decide** (texto livre → `Intent`); o sistema **executa**
(verbos fechados e auditáveis). Essa direção nunca é invertida.

## Componentes

| Arquivo | Responsabilidade |
|---|---|
| `main.py` | CLI (`--exec`, `--dry-run`, `--selftest`) e boot |
| `onixos/config.py` | Configuração central (`known_apps`, `max_read_chars`, `onix_api_url`, caminhos de auditoria/FIM) |
| `onixos/core_loader.py` | Carrega `integrations/onix_core.py` ou cai para o stub |
| `onixos/core/intent.py` | `Action` e `Intent` — linguagem franca do sistema |
| `onixos/core/ai_core.py` | Contrato abstrato `AICore` (o contrato da Onix) |
| `onixos/core/stub_core.py` | Núcleo provisório determinístico em português |
| `onixos/core/prompt_engine.py` | Prompts avançados: modos, templates multi-ação, encadeamento `;`, variáveis e histórico |
| `onixos/core/router.py` | Orquestrador: agente → política → dry-run → confirmação → execução + auditoria |
| `onixos/security/permissions.py` | Política central de permissões |
| `onixos/security/audit.py` | Trilha de auditoria encadeada por SHA-256 (anti-adulteração) |
| `onixos/agents/base_agent.py` | Contrato `BaseAgent` (`capabilities` + `do_<verb>`) |
| `onixos/agents/files_agent.py` | Arquivos: `list`, `read`, `write`, `mkdir` |
| `onixos/agents/apps_agent.py` | Apps: `open` (somente `known_apps`) |
| `onixos/agents/system_agent.py` | Sistema: `info` (SO, CPU, memória) |
| `onixos/agents/defense_agent.py` | Defesa local: FIM, scanner de segredos, entropia, auditoria, hardening, simulação |
| `onixos/agents/linux_agent.py` | Base Linux/Debian: hardening de kernel, auditoria de serviços locais, privacidade e forense |
| `linux/` | Blueprints Debian endurecidos (`Dockerfile`, `debian_hardening.sh`, `sysctl-onix-hardening.conf`) |
| `onixos/shell/console.py` | REPL interativo, confirmação s/N e `/audit` |
| `integrations/onix_core_template.py` | Gabarito do núcleo Onix (via HTTP) |

## Ordem de validação no Router

Para cada `Action`:

1. Agente inexistente → `[ERRO] agente desconhecido: X` (registra `ERROR` e segue)
2. Política nega → `[NEGADO] <desc> - <motivo>` (registra `DENY`)
3. `dry_run` → `[DRY-RUN] agent.verb args` (registra `DRY_RUN`, nada é executado)
4. `requires_confirm` → `confirm_fn(action)`; recusa → `[CANCELADO]` (registra `CANCEL`)
5. `agent.handle(action)` em `try/except` → sucesso registra `ALLOW`; falha vira `[ERRO] Tipo: msg` e registra `ERROR`

## Modelo de segurança

1. **Negar por padrão** — um agente só executa verbos declarados em `capabilities`
   **e** implementados como `do_<verb>`.
2. **Lista negra absoluta** — `delete`, `remove`, `rmdir`, `shutdown`, `reboot`,
   `format`, `kill` nunca passam, mesmo que o núcleo de IA insista e mesmo com confirmação.
3. **Confirmação humana** — `write`, `mkdir` e `fim_baseline` sempre pedem `s/N`. Vazio ou interrupção = não.
   A marcação `requires_confirm` é feita pela política, nunca confiada ao núcleo.
4. **Trilha de auditoria anti-adulteração** — todo evento do `Router` é gravado com encadeamento SHA-256 em `.onix_audit.jsonl`, verificável via `auditoria` ou `/audit`.
5. **Isolamento de falhas** — exceção em um agente vira `[ERRO]`, o sistema continua.
6. **Lista fechada de apps** — só abre executáveis de `config.known_apps`.
7. **Sem execução arbitrária** — não existe verbo de shell/eval; o núcleo de IA nunca
   chama o SO diretamente.
8. **Boot resiliente** — falha ao carregar a Onix gera `[AVISO]` e volta ao stub.
