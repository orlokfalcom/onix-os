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
                       ┌───────────────────┐
                       │      Router       │  valida e despacha cada Action
                       └─────────┬─────────┘
                                 │ check(agent, action)
                                 ▼
                       ┌───────────────────┐
                       │ PermissionPolicy  │  nega / exige confirmação / permite
                       └─────────┬─────────┘
                                 │ (confirmação humana s/N se necessário)
                                 ▼
             ┌───────────────┬───────────────┬───────────────┐
             │  FilesAgent   │   AppsAgent   │  SystemAgent  │  verbos fechados
             │ list/read/    │ open (lista   │ info          │
             │ write/mkdir   │ fechada)      │               │
             └───────┬───────┴───────┬───────┴───────┬───────┘
                     ▼               ▼               ▼
              ┌─────────────────────────────────────────────┐
              │        Sistema Operacional (Win/Linux/Mac)  │
              └─────────────────────────────────────────────┘
```

O núcleo de IA **decide** (texto livre → `Intent`); o sistema **executa**
(verbos fechados e auditáveis). Essa direção nunca é invertida.

## Componentes

| Arquivo | Responsabilidade |
|---|---|
| `main.py` | CLI (`--exec`, `--dry-run`, `--selftest`) e boot |
| `onixos/config.py` | Configuração central (`known_apps`, `max_read_chars`, `onix_api_url`) |
| `onixos/core_loader.py` | Carrega `integrations/onix_core.py` ou cai para o stub |
| `onixos/core/intent.py` | `Action` e `Intent` — linguagem franca do sistema |
| `onixos/core/ai_core.py` | Contrato abstrato `AICore` (o contrato da Onix) |
| `onixos/core/stub_core.py` | Núcleo provisório determinístico em português |
| `onixos/core/router.py` | Orquestrador: agente → política → dry-run → confirmação → execução |
| `onixos/security/permissions.py` | Política central de permissões |
| `onixos/agents/base_agent.py` | Contrato `BaseAgent` (`capabilities` + `do_<verb>`) |
| `onixos/agents/files_agent.py` | Arquivos: `list`, `read`, `write`, `mkdir` |
| `onixos/agents/apps_agent.py` | Apps: `open` (somente `known_apps`) |
| `onixos/agents/system_agent.py` | Sistema: `info` (SO, CPU, memória) |
| `onixos/shell/console.py` | REPL interativo e confirmação s/N |
| `integrations/onix_core_template.py` | Gabarito do núcleo Onix (via HTTP) |

## Ordem de validação no Router

Para cada `Action`:

1. Agente inexistente → `[ERRO] agente desconhecido: X` (segue com as demais)
2. Política nega → `[NEGADO] <desc> - <motivo>`
3. `dry_run` → `[DRY-RUN] agent.verb args` (nada é executado)
4. `requires_confirm` → `confirm_fn(action)`; recusa → `[CANCELADO]`
5. `agent.handle(action)` em `try/except` → falha vira `[ERRO] Tipo: msg`

## Modelo de segurança

1. **Negar por padrão** — um agente só executa verbos declarados em `capabilities`
   **e** implementados como `do_<verb>`.
2. **Lista negra absoluta** — `delete`, `remove`, `rmdir`, `shutdown`, `reboot`,
   `format`, `kill` nunca passam, mesmo que o núcleo de IA insista e mesmo com confirmação.
3. **Confirmação humana** — `write` e `mkdir` sempre pedem `s/N`. Vazio ou interrupção = não.
   A marcação `requires_confirm` é feita pela política, nunca confiada ao núcleo.
4. **Isolamento de falhas** — exceção em um agente vira `[ERRO]`, o sistema continua.
5. **Lista fechada de apps** — só abre executáveis de `config.known_apps`.
6. **Sem execução arbitrária** — não existe verbo de shell/eval; o núcleo de IA nunca
   chama o SO diretamente.
7. **Boot resiliente** — falha ao carregar a Onix gera `[AVISO]` e volta ao stub.
