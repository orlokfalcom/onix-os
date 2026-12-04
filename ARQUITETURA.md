# Arquitetura — Onix OS base

## Principio central

O sistema NUNCA conversa com um modelo de IA especifico. Tudo conversa
com a interface `AICore`. A Onix, quando existir, implementa essa
interface — e o resto do codigo permanece intocado.

```
+--------------------------------------------------------------+
|                        Console (shell)                       |
|  entrada do usuario -> interpret() -> Intent -> execute()    |
+--------------------------------------------------------------+
                             |
                +------------+------------+
                |     NUCLEO (AICore)     |
                |  stub  ...ou...  ONIX   |
                +------------+------------+
                             |
                     Intent { reply,
                              actions[Action] }
                             |
                +------------+------------+
                |  Router (orquestrador)  |
                |  1. agente existe?      |
                |  2. politica permite?   |
                |  3. confirmacao humana? |
                +------------+------------+
                             |
        +--------------------+--------------------+
        |                    |                    |
   FilesAgent           AppsAgent           SystemAgent
   list/read/           open (lista         info (SO, CPU,
   write/mkdir          fechada)            memoria)
        |                    |                    |
        +--------------------+--------------------+
                             |
                    Sistema operacional real
```

## Componentes

| Camada | Arquivo | Papel |
|---|---|---|
| Contrato | `onixos/core/ai_core.py` | interface `AICore` (startup/interpret/shutdown) |
| Dados | `onixos/core/intent.py` | `Intent` e `Action` — linguagem franca do sistema |
| Nucleo provisorio | `onixos/core/stub_core.py` | parser deterministico, prova o pipeline |
| Orquestrador | `onixos/core/router.py` | valida e despacha acoes; isolamento de erros |
| Seguranca | `onixos/security/permissions.py` | deny list, confirm list, capabilities |
| Maos | `onixos/agents/` | execucao real: arquivos, apps, sistema |
| Shell | `onixos/shell/console.py` | REPL, comandos `/`, confirmacoes |
| Encaixe | `onixos/core_loader.py` | carrega `integrations/onix_core.py` se existir |
| Encaixe | `integrations/onix_core_template.py` | gabarito da integracao da Onix |

## Modelo de seguranca

Com uma IA no comando, o risco e a acao errada bem-intencionada. Por isso:

1. **Negar por padrao** — agente so executa verbs declarados em `capabilities`.
2. **Lista negra absoluta** — `delete`, `shutdown`, `format`, `kill` etc. nunca
   passam, mesmo que a Onix insista.
3. **Confirmacao humana** — `write` e `mkdir` pedem s/N no console.
4. **Isolamento de falhas** — erro em um agente nao derruba o sistema; o Router
   captura e reporta.
5. **Lista fechada de apps** — `AppsAgent` so abre executaveis de
   `config.known_apps`; a Onix nao pode abrir qualquer binario.

## Por que Intent/Action e a linguagem franca

A Onix decide (texto livre, LLM); o sistema executa (verbos fechados e
auditaveis). Isso separa:

- **poder de decisao** (a Onix) — pode evoluir livremente;
- **superficie de execucao** (agents) — pequena, auditavel, testavel.

E a mesma divisao que SOs reais usam: politica (kernel) vs mecanismo (drivers).

## Caminho para um OS "de verdade"

1. Esta base (userspace Python) — funciona no Windows hoje.
2. Migrar para Linux (WSL2/VM) + daemon no boot + interface kiosk.
3. Distribuicao propria minimalista (buildroot/Arch) com auto-login no Onix.
4. (Opcional, longo prazo) microkernel proprio em Rust; a Onix continua em
   userspace como orquestradora — LLMs nao rodam no ring 0.
