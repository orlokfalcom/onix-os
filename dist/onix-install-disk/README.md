# ONIX OS v1.0.0

### O Sistema Operacional Orientado a IA com Arquitetura Zero-Trust, Segurança Poliglota e Auditoria Criptográfica Nativa

> **"A IA Decide. O Sistema Executa. A Política Governa."**

![Versão](https://img.shields.io/badge/vers%C3%A3o-1.0.0-0ea5e9?style=flat-square)
![Arquitetura](https://img.shields.io/badge/arquitetura-Poliglota%20(7%20Linguagens)-8b5cf6?style=flat-square)
![Segurança](https://img.shields.io/badge/seguran%C3%A7a-Zero--Trust%20%2B%20SHA--256-10b981?style=flat-square)
![Dependências](https://img.shields.io/badge/depend%C3%AAncias%20externas-ZERO-22c55e?style=flat-square)
![Plataformas](https://img.shields.io/badge/plataformas-Windows%20%7C%20Linux%20%7C%20macOS%20%7C%20Bare--Metal%20UEFI-334155?style=flat-square)

---

## Sumário Executivo para Investidores

### O Problema de Mercado
A adoção corporativa de agentes autônomos de Inteligência Artificial esbarra hoje em um gargalo crítico: **conectar LLMs diretamente a shells do sistema operacional (`bash`, `powershell`, `eval`) cria riscos inaceitáveis** de *Prompt Injection*, comandos destrutivos irreversíveis, vazamento de credenciais, persistência maliciosa e ausência de rastreabilidade auditável. Setores altamente regulados — finanças, defesa, saúde, governo e infraestrutura crítica — exigem **governança determinística** antes de permitir que a IA opere máquinas reais.

### A Solução: Onix OS
O **Onix OS** é uma plataforma operacional orientada a IA construída **desde a primeira linha sob o paradigma Zero-Trust**. Em vez de conceder acesso livre ao sistema operacional, o Onix OS impõe uma fronteira arquitetural inviolável:

1. **Núcleo Cognitivo Plugável (`AICore`)**: interpreta linguagem natural e **apenas propõe intenções estruturadas** (`Intent` / `Action`), sem jamais tocar diretamente no sistema operacional. Funciona imediatamente com núcleo determinístico local (`stub`) e aceita qualquer IA real (LLM local, Ollama, API corporativa ou motor proprietário) via encaixe modular em `integrations/onix_core.py`.
2. **Orquestrador Blindado (`Router` + `PermissionPolicy` + `AgentSupervisor`)**: valida cada ação contra política *negar-por-padrão*, lista negra absoluta, isolamento de falhas por *Circuit Breaker* e confirmação humana obrigatória.
3. **Executores Fechados + Aceleração Poliglota (`NativeBridge`)**: 6 agentes auditáveis executam apenas verbos estritamente declarados, acelerados por módulos nativos em **Rust**, **C11** e **C#/.NET x64**, com fallback transparente para biblioteca padrão.
4. **Trilha Criptográfica Anti-Adulteração (`AuditLog`)**: cada evento é gravado com encadeamento **SHA-256** e `fsync` em disco — qualquer tentativa de alteração posterior é detectada instantaneamente.

---

## Características Cruciais do Sistema

| Pilar Estratégico | Capacidade Entregue no Onix OS v1.0.0 | Impacto de Negócio e Segurança |
|---|---|---|
| **Zero-Trust por Construção** | Política central *deny-by-default*, lista negra absoluta (`delete`, `remove`, `rmdir`, `shutdown`, `reboot`, `format`, `kill`), lista fechada de aplicativos e confirmação humana `s/N` para escrita/FIM/canários. | Elimina execução arbitrária e neutraliza falhas ou alucinações do modelo de IA. |
| **Auditoria Criptográfica SHA-256** | Log encadeado tipo ledger (`.onix_audit.jsonl`) com `fsync`, `chmod 600`, verificação de integridade integral e bloqueio dinâmico contra sobrescrita pelo próprio sistema. | Conformidade auditável pronta para SOC, ISO 27001, SOC 2 e LGPD. |
| **Contra-Espionagem & Defesa Ativa** | **FIM SHA-256**, scanner de segredos com saída redigida, análise de entropia de Shannon, **Honeytokens/Canários** (`ShieldAgent`), **Prompt Shield** (anti-Prompt Injection e *Trojan Source* Unicode) e auditoria de persistência/exfiltração. | Proteção ativa contra espionagem local, vazamento de chaves e ataques de cadeia de suprimentos. |
| **Arquitetura Poliglota de Alto Nível** | Integração nativa em **7 linguagens** (Python, Rust, C11, C#/.NET x64, Node.js/JS+HTML5/CSS3, Bash e PowerShell) com **zero dependências externas** (`pip`/`npm`/`cargo crates`). | Máxima segurança de memória, desempenho nativo e risco mínimo de *supply-chain attack*. |
| **Resiliência Estilo Microkernel** | `AgentSupervisor` com **Circuit Breaker** automático, `EventBus` em memória para telemetria em tempo real, escrita atômica (`temp + fsync + os.replace`) e boot resiliente. | Um agente com falha nunca derruba o sistema operacional nem corrompe dados. |
| **Pronto para SIEM & Automação** | CLI com `--json`, `--strict`, `--dry-run`, `--config <json>`, `relatorio json` e **Web Dashboard Executivo** em loopback `127.0.0.1` com token efêmero e CSP estrita. | Integração imediata com pipelines DevSecOps, SIEMs e centros de operações (SOC). |
| **Do Desktop ao Bare-Metal UEFI** | Console REPL com 5 temas ANSI, Desktop HUD (`--gui`), Container Docker multi-stage endurecido, VM QEMU/UEFI, Instalador Bare-Metal/Dual-Boot (`onix-installer`) e **Onix Disk Creator** com `SHA256SUMS.txt`. | Escalabilidade real: roda em qualquer estação hoje e evolui para appliance/SO dedicado em hardware real. |

---

## Arquitetura Poliglota — Cada Linguagem Onde É Superior

O Onix OS foi engenheirado de forma poliglota para unir **segurança de memória**, **acesso direto ao kernel**, **integração nativa de sistema operacional** e **portabilidade universal**, sem depender de pacotes de terceiros:

| Camada / Módulo | Linguagem | Caminho no Repositório | Função Crítica de Segurança e Performance |
|---|---|---|---|
| **Orquestração, Política Zero-Trust, Agentes & Desktop HUD** | **Python 3.10+ (stdlib)** | `main.py`, `onixos/` | Router, PermissionPolicy, AuditLog SHA-256, 6 agentes fechados, PromptEngine, Supervisor, EventBus, ThemeEngine e OnixDesktop HUD. |
| **Motor Criptográfico & Anti-Injection Memory-Safe** | **Rust (C-ABI FFI)** | `native/onix-guard-rs/` | SHA-256 FIPS 180-4, entropia de Shannon, comparação em tempo constante (anti-timing attack) e detecção de *Trojan Source* sem *buffer overflow* e sem crates externos. |
| **Sandbox de Kernel & Higiene de Memória** | **C11 (Kernel FFI)** | `native/onix-sandbox-c/` | `prctl(PR_SET_NO_NEW_PRIVS)`, `PR_SET_DUMPABLE=0`, `RLIMIT_CORE=0`, zeragem segura de memória (`SecureZeroMemory` / `volatile`) e compilação multi-stage no `linux/Dockerfile`. |
| **Guarda Nativo Windows x64** | **C# / .NET** | `native/onix-win-guard-cs/` | Auditoria nativa Win32/.NET de UAC, Firewall (Domínio/Privado/Público), Defender, RDP, menor privilégio e verificação de assinatura digital **Authenticode** + SHA-256. |
| **Executive Web Security HUD & Local Gateway** | **Node.js (ESM) + HTML5 + CSS3** | `web-dashboard/` | Painel executivo em tempo real estritamente em `127.0.0.1`, token efêmero de 192 bits (`timingSafeEqual`), headers CSP/`X-Frame-Options: DENY` e execução sem shell (`execFile`). |
| **Instalador Bare-Metal UEFI / Dual-Boot & Hardening Linux** | **Bash Estrito** | `onix-installer/`, `linux/` | Particionamento GPT/UEFI/BIOS, `debootstrap`, GRUB, dual-boot seguro com Windows, travas anti-destruição e hardening `sysctl`/UFW/Blue Team. |
| **Auditoria de Postura Windows & Launchers** | **PowerShell + Batch** | `scripts/onix_win_hardening.ps1`, `*.bat` | Diagnóstico nativo somente leitura de hosts Windows e inicialização de 1 clique (Desktop HUD, Web Dashboard, Disk Creator, VM QEMU). |

> **Ponte Automática com Fallback Zero-Downtime (`onixos/security/native_bridge.py`):** os binários nativos são carregados automaticamente quando compilados (`python native/build_native.py`). Caso algum compilador não esteja presente no host, o Onix OS opera imediatamente via fallback auditado em biblioteca padrão sem interrupção.

---

## Fluxo Arquitetural Zero-Trust

```mermaid
flowchart LR
    U["Usuário / SOC / CI-CD"] --> UI["Interfaces<br/>Console REPL | Desktop HUD | Web HUD (Node.js) | CLI --json"]
    UI --> PE["PromptEngine<br/>Sanitização Trojan Source | Redação de Senhas | @Templates | ;"]
    PE --> CORE["AICore Plugável<br/>Stub Determinístico ou IA Real (integrations/onix_core.py)"]
    CORE -->|Intent + Actions| R["Router Orquestrador"]
    R --> POL["PermissionPolicy<br/>Deny-by-Default + Lista Negra + Confirmação s/N"]
    R --> SUP["AgentSupervisor<br/>Circuit Breaker + Latência"]
    R --> AUD["AuditLog SHA-256<br/>Cadeia Imutável + fsync"]
    R --> BUS["EventBus<br/>Telemetria em Tempo Real"]
    POL --> AG["6 Agentes Fechados<br/>files | apps | system | defense | linux | shield"]
    AG --> NB["NativeBridge FFI<br/>Rust | C11 | C#/.NET | Fallback Stdlib"]
    NB --> OS["Sistema Operacional<br/>Windows | Linux/Debian | macOS | Bare-Metal UEFI"]
```

---

## Demonstração Imediata para Investidores (Due Diligence em 60 Segundos)

Qualquer investidor ou auditor técnico pode validar o sistema inteiro localmente em menos de 1 minuto — **sem instalar pacotes externos (`pip` ou `npm`)**:

```bash
# 1. Bateria completa de validação automatizada (20 testes ponta a ponta)
python main.py --selftest

# 2. Relatório Executivo de Segurança (texto e JSON pronto para SIEM)
python main.py --exec "relatorio"
python main.py --exec "relatorio json" --json

# 3. Verificação dos motores nativos poliglotas (Rust / C11 / C#/.NET)
python native/build_native.py
python main.py --exec "nativos"

# 4. Comprovação Zero-Trust: tentativa de ação destrutiva bloqueada + dry-run seguro
python main.py --exec "simular files delete"
python main.py --exec "abrir notepad" --dry-run

# 5. Contra-espionagem e defesa ativa (matriz de ameaças + auditoria completa)
python main.py --exec "escudo matriz"
python main.py --exec "@auditoria-completa"

# 6. Validação do Executive Web Security Dashboard (Node.js ESM)
node web-dashboard/server.mjs --selftest

# 7. Validação do Gerador de Disco de Instalação + Integridade SHA-256
python onix-disk-creator.pyz --selftest
```

### Abrir Interfaces Visuais (1 Clique ou Terminal)
- **Console Interativo (5 temas ANSI):** `python main.py` (ou `python main.py --mode defesa --theme cyber`)
- **Desktop HUD Nativo (`tkinter`):** `python main.py --gui` (ou duplo clique em `OnixDesktop.bat`)
- **Executive Web Security Dashboard (Browser):** `node web-dashboard/server.mjs` (ou `OnixDashboard.bat` → `http://127.0.0.1:8787`)
- **Gerador de Disco Bootável / USB:** `OnixDiskCreator.bat` (Windows) ou `./OnixDiskCreator.sh` (Linux/macOS)
- **Máquina Virtual UEFI (QEMU):** `RunOnixVM.bat`

---

## Catálogo de Capacidades (6 Agentes Fechados)

| Agente | Verbos Fechados | Principais Comandos |
|---|---|---|
| **`system`** | `info` | `sistema`, `status`, `sysinfo` |
| **`files`** | `list`, `read`, `write` *(s/N)*, `mkdir` *(s/N)* | `listar [pasta]`, `ler <arq>`, `escrever <arq> : <texto>`, `criar pasta <nome>` |
| **`apps`** | `open` *(lista fechada)* | `abrir <app>` (`config.known_apps`) |
| **`defense`** | `fim_baseline` *(s/N)*, `fim_verify`, `secret_scan`, `entropy_scan`, `audit_verify`, `audit_tail`, `hardening_check`, `policy_sim`, `password_audit`, `hexdump`, `bin_header`, `security_report`, `native_status` | `relatorio [json]`, `nativos`, `hardening`, `fim baseline/verificar`, `segredos`, `entropia`, `auditoria [log n]`, `simular`, `senha`, `hexdump`, `cabecalho` |
| **`shield`** | `canary_deploy` *(s/N)*, `canary_check`, `prompt_shield`, `persistence_audit`, `net_exfil_audit`, `threat_matrix` | `escudo isca/verificar/analisar/persistencia/exfiltracao/matriz` |
| **`linux`** | `distro_info`, `services_audit`, `kernel_hardening`, `forensic_snapshot`, `privacy_check`, `resources`, `systemd_check`, `env_compat` | `linux info/servicos/kernel/forense/privacidade/recursos/systemd/compat` |

### Prompts Avançados, Automação & Comandos Internos
- **Templates Multi-Ação (`@`):** `@auditoria-completa`, `@contra-espionagem`, `@relatorio-executivo`, `@triagem-pasta <pasta>`, `@saude-sistema`, `@snapshot-defensivo`.
- **Encadeamento Seguro (`;`):** `sistema ; hardening ; nativos` (cada etapa validada individualmente pela `PermissionPolicy` e registrada na cadeia SHA-256).
- **Variáveis Determinísticas:** `$PWD`, `$HOME`, `$USER`, `$OS`, `$HOST` (expansão sem shell).
- **Modos & Temas:** `/mode <padrao|defesa|linux|conciso>`, `/theme <cyber|obsidian|emerald|amber|mono>`, `/health`, `/events`, `/reset`, `/audit`, `/help <termo>`, `/guide <tema>`, `/tour`.
- **Configuração Corporativa & Automação:** `python main.py --config empresa.json --exec "relatorio json" --json --strict`, além de leitura via pipe Unix (`echo "sistema ; hardening" | python main.py --exec -`).

---

## Ecossistema de Implantação e Integração de IA

### 1. Plug-in de Núcleo de IA Real (`integrations/`)
O sistema desacopla completamente o motor de IA da infraestrutura operacional. Para conectar qualquer LLM proprietário, servidor local (Ollama/vLLM) ou motor **Onix IA**:
- Copie `integrations/onix_core_template.py` para `integrations/onix_core.py` e configure `ONIX_API_URL` + `ONIX_API_TOKEN` (suporte nativo a *Bearer Auth*).
- No próximo boot, o `core_loader` ativa o núcleo real automaticamente; em caso de falha, realiza fallback seguro para o `stub` sem travar o boot. Veja [integrations/README.md](integrations/README.md).

### 2. Container Multi-Stage Endurecido (`linux/Dockerfile`)
Compila automaticamente o módulo de kernel **C11 (`libonix_sandbox.so`)** em estágio intermediário e gera imagem mínima `debian:bookworm-slim` sem compiladores, rodando como usuário não-root `onix` e **zero portas expostas**.

### 3. Instalação Bare-Metal UEFI / Dual-Boot & Mídia Verificada (`onix-installer/` e `onix-disk-creator/`)
- **Gerador de Mídia Portátil:** gera pendrive USB ou pacote ZIP com `AUTORUN_ONIX.sh`, `MANIFEST.json` e `SHA256SUMS.txt` verificável (`python onix-disk-creator.pyz --verify <pasta>`).
- **Instalador Debian Endurecido:** instala em disco dedicado UEFI/BIOS ou **Dual-Boot com Windows/Linux** (`--dual-boot --windows-rtc --blue-team`) com travas anti-destruição e testes automatizados (`onix-installer/tests/verify-install.sh --unit`). Veja [onix-installer/docs/README.md](onix-installer/docs/README.md).

---

## Documentação Técnica Complementar

- [ARQUITETURA.md](ARQUITETURA.md) — Diagramas detalhados, modelo de ameaças, ordem de validação e mapa completo de componentes.
- [integrations/README.md](integrations/README.md) — Contrato `AICore` para integração de núcleos de IA reais.
- [onix-installer/docs/README.md](onix-installer/docs/README.md) e [onix-installer/docs/DUAL_BOOT.md](onix-installer/docs/DUAL_BOOT.md) — Instalação bare-metal UEFI/BIOS e dual-boot seguro.

---

## Roadmap Estratégico & Escalabilidade Comercial

1. **Fase 1 — Core Zero-Trust Poliglota v1.0.0 *(Concluída)***: arquitetura completa com 6 agentes fechados, auditoria SHA-256 encadeada, contra-espionagem (`ShieldAgent`), aceleradores nativos (Rust/C11/C#), Console ANSI, Desktop HUD, Executive Web Dashboard (Node.js), Docker multi-stage, Instalador Bare-Metal/Dual-Boot e Disk Creator com validação ponta a ponta.
2. **Fase 2 — Ecossistema Cognitivo Corporativo *(Em andamento)***: conectores prontos para LLMs locais/privados (Onix IA, Ollama, vLLM, modelos *air-gapped*) com políticas RBAC/ABAC por perfil de operador e assinatura digital das políticas.
3. **Fase 3 — Telemetria Enterprise & Compliance Contínuo**: integração nativa com SIEMs (Splunk, Elastic, Sentinel, Wazuh), exportação OCSF/SARIF, gestão centralizada de frotas de endpoints e criptografia completa de disco LUKS2 + TPM 2.0 no instalador bare-metal.
4. **Fase 4 — Distribuição Onix OS ISO Appliance**: imagem inicializável assinada (Secure Boot) voltada a estações de trabalho seguras, laboratórios Blue Team/SOC e operações críticas assistidas por IA.
