# ONIX OS v6.0.0

### A Plataforma Operacional AI-Native, Reversível, Local-First e Zero-Trust para Computação Soberana e Corporativa

> **"A IA Decide. A Política Governa. O Sistema Executa com Prova Criptográfica — e Reverte em 1 Comando."**

![Versão](https://img.shields.io/badge/vers%C3%A3o-6.0.0-0ea5e9?style=flat-square)
![Licença](https://img.shields.io/badge/licen%C3%A7a-Dual%20AGPLv3%20%2B%20Enterprise-6366f1?style=flat-square)
![Arquitetura](https://img.shields.io/badge/arquitetura-AI--Native%20Zero--Trust-8b5cf6?style=flat-square)
![Time-Travel](https://img.shields.io/badge/execu%C3%A7%C3%A3o-Time--Travel%20Undo%20%26%20Replay-f59e0b?style=flat-square)
![Protocolo](https://img.shields.io/badge/protocolo-MCP%20Zero--Trust%20Nativo-ec4899?style=flat-square)
![Dependências](https://img.shields.io/badge/depend%C3%AAncias%20externas-ZERO-10b981?style=flat-square)
![Operação](https://img.shields.io/badge/opera%C3%A7%C3%A3o-100%25%20Local--First%20%7C%20Offline-22c55e?style=flat-square)
![Plataformas](https://img.shields.io/badge/plataformas-Windows%20%7C%20Linux%20%7C%20macOS%20%7C%20BSD%20%7C%20Standalone-334155?style=flat-square)

---

## Visão Executiva

O **Onix OS** nasce para resolver o maior obstáculo da próxima década na computação empresarial: **como colocar Inteligência Artificial para operar estações de trabalho, documentos, redes e ambientes críticos sem perder controle, sem risco de ações irreversíveis, sem vazar dados para nuvens de terceiros e sem criar custos imprevisíveis por token**.

Enquanto soluções tradicionais conectam agentes de IA diretamente ao sistema operacional — expondo empresas a comandos destrutivos, *prompt injection* e perda de soberania — o **Onix OS v6.0.0** entrega um **ecossistema operacional unificado, local-first, governado por Zero-Trust, equipado com Execução Reversível (*Time-Travel Undo & Replay*) e compatível nativamente com o padrão global MCP (*Model Context Protocol*)**.

---

## O Problema de Mercado & Nossa Proposta de Valor

| Dor Crítica do Mercado | Como o Onix OS v6.0.0 Resolve |
| :--- | :--- |
| **Medo de agentes autônomos causarem danos irreversíveis** | **Execução Reversível (*Time-Travel*):** toda operação crítica gera automaticamente um ponto de restauração verificado, permitindo desfazer mudanças atomicamente em 1 comando e simular cenários (*Replay Determinístico*) para auditoria. |
| **Insegurança ao conectar agentes externos (IDEs, copilotos, agentes corporativos)** | **Kernel MCP Zero-Trust Nativo:** transforma o Onix OS em uma camada de execução blindada para qualquer cliente compatível com *Model Context Protocol*, operando em modo somente-leitura por padrão e protegido contra *prompt injection*. |
| **Vazamento de dados e *vendor lock-in* em nuvem** | Operação **100% local-first e offline**, com inteligência proprietária embarcada e suporte opcional a motores locais — preservando conformidade com **LGPD, GDPR, ISO 27001 e ambientes *air-gapped***. |
| **Explosão de OpEx em APIs e licenças fragmentadas** | Unifica em uma única plataforma leve o ambiente operacional, suíte Office completa, inteligência artificial local, defesa cibernética e governança — com **zero dependências externas obrigatórias**. |
| **Complexidade de implantação em parques heterogêneos** | Empacotamento **standalone independente** e portável: instala e executa em Windows, Linux, macOS, BSD, WSL2/Kali e ambientes corporativos sem exigir infraestrutura pesada. |

---

## Recursos Implantados

### Novidades da Versão `v6.0.0`
- [x] **Padrões Mundiais 2026 (MCP Streamable HTTP + A2A + SPIFFE + SLSA/in-toto + Pós-Quântico):** gateway MCP com validação estrita de `Origin`, metadados **RFC 9728** (`/.well-known/oauth-protected-resource`), modo SSE em `POST /mcp`, **Agent Card A2A** (`/.well-known/agent.json`) assinado em Ed25519, identidades efêmeras **SPIFFE JWT-SVID**, atestação **in-toto Statement v1 + SLSA Provenance v1.0 (DSSE)**, ponte híbrida **Pós-Quântica (NIST FIPS 203 ML-KEM / FIPS 204 ML-DSA)** e **Secret Injection Broker** (padrão Microsandbox/libkrun).
- [x] **Conformidade OWASP Agentic Top 10 (ASI01–ASI10), SigmaHQ & Defesa Cirúrgica:** auditoria completa dos 10 controles oficiais **OWASP ASI**, proteção **Anti-Memory-Poisoning (ASI06)** no Hipocampo D10, motor **SigmaHQ** sobre logs, correlação e **Heatmap MITRE ATT&CK** (Texto/JSON/SVG), **Quarentena Cirúrgica IPS** por agente/caminho e **Purple Team Chaos Drill** com MTTD/MTTR.
- [x] **Criptografia Avançada, Time-Travel v6 & Sandbox Linux/Rust/C#:** **Shamir's Secret Sharing (M-de-N)** sobre $GF(256)$, **Árvore de Merkle SHA-256 + Ed25519**, **Motor de Políticas Declarativas (OPA/Rego-lite)**, segredos efêmeros com **TTL** no Cofre, **Time-Travel Branches** (*Git para o SO*), compressão `zlib`, **Matrix Replay** (5 domínios × 4 papéis), **Burst Rollback**, **Landlock ABI v4–v6** (C11) e acelerador **PBKDF2-HMAC-SHA256** (Rust).
- [x] **Cérebro 16D v6, Onix Office Pro v6, Plugin SDK & Spatial Web Shell `<15ms`:** Explicabilidade 16D, **Knowledge Graph Local**, **Workspace RAG Híbrido**, filtro **DLP**, **ZeroTrustSwarm** multi-agente com SVIDs/seL4, **Calc cross-sheet + PT-BR `;` + `TIR`/`CORREL`/`FILTRAR`/`ORDENAR`/`SPARKLINE` + Gráficos SVG interativos no Web Office**, **Writer com tabelas/código/Typst (`.typ`)/Ed25519**, **Slides com notas/cronômetro e deck executivo automático**, **Signed Plugin SDK (Ed25519 + WASI)**, **Worker API Persistente (`--worker`)**, stream **SSE** (`/api/stream`), UI viva de **Aprovações HITL** (`/api/approvals`) e **Tokens MCP com escopo + revogação** (`/api/mcp-tokens`), **32 ferramentas MCP** e **Fuzzer Determinístico Contínuo**.
- [x] **Isolamento de Silício, Verificação Formal, IA Local Real, P2P E2EE & Modo Amnésico:** **Onix Sandbox Runtime** multi-camada (MicroVM `libkrun`/`firecracker` → **WASI/Wasmtime** → `bwrap`/OS Jail → Subprocesso isolado), **Hardware Keystore nativo** (Windows **DPAPI `crypt32.dll`** real + detector TPM 2.0 / AMD SEV-SNP / Intel TDX / ARM CCA), **Formal Policy Model Checker** (prova exaustiva de 5 invariantes Zero-Trust estilo seL4), **Local AI Bridge** loopback-only (Ollama / llama.cpp / Whisper / Kokoro sob DLP + D8), **P2P LAN Sync Daemon** E2EE (challenge-response Ed25519 + SAS + anti-replay), **Modo Amnésico (`--amnesic`)** estilo Tails com wipe 3-passos, **eBPF CO-RE v2** (exec + connect + unlinkat), ISO Live imutável `dm-verity` e workflow de release nativo multi-SO (`.github/workflows/release-native.yml`).

### Recursos da Versão `v5.5.0`
- [x] **Detecção Comportamental Anti-Ransomware em Tempo Real:** identifica e bloqueia preventivamente rajadas anômalas de alteração de arquivos e gravações com assinatura de alta entropia típica de cifragem maliciosa, acionando contenção imediata enquanto preserva recuperação via *Time-Travel Rollback*.
- [x] **Pacote Forense de Resposta a Incidentes Assinado (Cadeia de Custódia):** exportação em 1 comando de dossiê consolidado de evidências com manifesto assinado digitalmente e verificador integrado capaz de comprovar autenticidade e detectar qualquer adulteração posterior.
- [x] **Telemetria DEFCON ao Vivo no Painel Web & Expansão MCP:** indicador contínuo do nível de alerta na barra executiva e verificação forense de pacotes disponível também via protocolo MCP Zero-Trust.

### Recursos da Versão `v5.4.0`
- [x] **Defesa Ativa IDS/IPS & Contenção Automática (*Auto-Lockdown*):** pontuação contínua de ameaças em tempo real com escalonamento automático de alerta (DEFCON 5 → 1) e bloqueio proativo de operações críticas sob tentativa de intrusão repetida, com liberação restrita à confirmação humana autorizada.
- [x] **Inspeção Profunda Anti-Evasão (10 Famílias de Ataque):** neutralização de payloads ofuscados (caracteres invisíveis Unicode, *URL-encoding* e *Base64*) com detecção ativa contra *Reverse Shells*, execução remota de comandos, *SQL Injection*, *XSS*, *SSRF*, *Path Traversal*, *SSTI*, exfiltração de credenciais e *Prompt Injection*.
- [x] **Blindagem Anti-SSRF, Anti-Força-Bruta & Integridade Contínua de Iscas:** bloqueio de ataques SSRF contra metadados em nuvem e redes internas em auditorias HTTP/TLS, proteção exponencial contra força bruta e *downgrade* criptográfico no cofre local, e monitoramento em tempo real contra remoção ou adulteração de *honeytokens*.

### Recursos da Versão `v5.3.0`
- [x] **Gateway MCP de Ultrabaixa Latência & Proteção de Carga:** execução persistente do servidor MCP com respostas em milissegundos (`< 5 ms`), controle de concorrência e proteção contra sobrecarga (*rate-limiting*).
- [x] **Recibos Criptográficos Persistentes & Gestão de Armazenamento:** persistência segura de chaves de assinatura entre sessões para verificação duradoura de provas digitais, acompanhada de limpeza automatizada de artefatos órfãos.
- [x] **Memória Híbrida Vetorial & Persistência Automática na Onix IA:** recuperação semântica aprimorada para sinônimos/paráfrases e salvamento automático de aprendizado ao encerrar a sessão.
- [x] **Estabilidade de Interface, Modularidade & Validação Integral:** proteção anti-travamento em confirmações modais, modularização da camada gráfica e suíte automatizada verificando todos os **11 aplicativos nativos do Desktop**.

### Recursos da Versão `v5.2.0`
- [x] **Motor de Conformidade Internacional em Tempo Real:** avaliação automatizada da postura operacional contra **NIST SP 800-207 (Zero-Trust)**, **OWASP Top 10 para IA Agêntica/LLM**, **ISO/IEC 27001:2022** e **CIS Controls v8**, com pontuação executiva exportável em relatório, API local e ferramenta MCP dedicada.
- [x] **Inteligência Local Expandida para Operação Reversível & Governança:** comandos em linguagem natural agora acionam diretamente auditoria de conformidade, inspeção de linha do tempo, comparação pré/pós (*diff*), emissão de recibos digitais e reversão assistida.
- [x] **Onix Office Calc Financeiro Corporativo:** inclusão de cálculos financeiros de mercado (**VPL/NPV**, **VF/FV**, **VP/PV**, **PGTO/PMT** e **CAGR**) operando 100% offline.
- [x] **Pacote Executivo de Auditoria em 1 Comando:** consolidação automatizada de conformidade, diagnóstico completo de prontidão, integridade contínua, linha do tempo e status MCP no Terminal, Desktop e Painel Web.
- [x] **Verificação Estática Contínua de Qualidade:** trava automatizada integrada à suíte de testes e à esteira de CI multiplataforma para prevenir falhas de escopo em tempo de desenvolvimento.

### Recursos da Versão `v5.1.0`
- [x] **Auditoria Criptográfica Contínua da Linha do Tempo & *Diff* Visual Pré/Pós:** verificação anti-adulteração da cadeia Time-Travel integrada ao diagnóstico de saúde e ao *watchdog* contínuo, acompanhada de comparação linha a linha (*Unified Diff*) e emissão instantânea de recibos assinados digitalmente antes de reverter mudanças.
- [x] **Expansão do Kernel MCP Zero-Trust & Inspetor ao Vivo:** ampliação do catálogo de ferramentas MCP (incluindo *diff* e prova criptográfica sob demanda), suporte a *Resource Templates* dinâmicos e teste interativo ao vivo diretamente no Painel Executivo Web.
- [x] **Identidade Visual Exclusiva (*Onix Prism*) & Licenciamento Duplo Corporativo:** ambiente Desktop com emblema e papel de parede 100% proprietários, política formal de proteção de marca e modelo profissional *Dual License* pronto para adoção comunitária e contratos Enterprise.

### Recursos da Versão `v5.0.0`
- [x] **Execução Reversível (*Agentic Time-Travel*):** captura automática de pontos de restauração antes de modificações críticas, linha do tempo encadeada criptograficamente e **Rollback Atômico** em 1 comando sob confirmação humana e confinamento de diretórios.
- [x] **Replay Determinístico & Prova Criptográfica:** reexecução simulada de passos históricos sob diferentes políticas/domínios de segurança para auditoria forense, com emissão de recibos assinados digitalmente.
- [x] **Protocolo Universal MCP Zero-Trust Nativo (*Model Context Protocol*):** servidor e sandbox padrão da indústria (via fluxo local e gateway HTTP loopback autenticado) permitindo que copilotos, IDEs e agentes externos operem ferramentas do Onix OS com proteção anti-injeção, modo somente-leitura por padrão e reversão automática.

### Inteligência Artificial Local-First & Automação
- [x] **Núcleo Cognitivo Embarcado 100% Local:** compreensão de linguagem natural, raciocínio estruturado, memória semântica persistente, contexto conversacional multi-turno e busca semântica vetorial operando totalmente offline em milissegundos.
- [x] **Camada de Voz & Síntese Offline:** suporte híbrido a síntese de voz local sem dependência de serviços em nuvem.
- [x] **Planos Multi-Ação e Encadeamento Seguro:** execução orquestrada de diagnósticos, auditorias e fluxos corporativos com validação centralizada.

### Segurança Zero-Trust, Integridade & Cibersegurança
- [x] **Governança *Deny-by-Default* & RBAC:** controle granular por papéis, compartimentação em múltiplos domínios de segurança, restrição monotônica de privilégios e bloqueio absoluto de operações destrutivas não autorizadas.
- [x] **Confinamento de Arquivos & Proteção contra Payloads Maliciosos:** isolamento estrito de diretórios (*File Jail*) e proteção nativa contra ataques de *Prompt Injection*, *Zip Bomb*, *Zip Slip* e *XXE*.
- [x] **Auditoria Criptográfica & Auto-Cura Contínua:** trilha de auditoria à prova de adulteração segura para acesso concorrente, verificação de integridade de execução, assinatura digital de artefatos, SBOM verificável e *watchdog* contínuo com auto-recuperação de serviços.
- [x] **Suíte SecOps, DFIR & Contra-Espionagem:** triagem forense, detecção por regras defensivas, auditoria de cadeia de suprimentos, firewall aplicacional de saída, detecção de segredos/entropia, canários (*honeytokens*), exportação SIEM/OpenTelemetry e relatórios executivos HTML offline.
- [x] **Cofre Criptográfico & Sincronização E2EE:** armazenamento cifrado e autenticado de segredos locais com proteção contra adulteração.

### Experiência Desktop, Spatial Web Shell & Onix Office Pro
- [x] **Ambiente Desktop Completo:** gerenciador de janelas moderno com temas selecionáveis, busca instantânea (*Spotlight*) e **11 aplicativos nativos integrados** (Terminal Zero-Trust, Estúdio Neural, Explorador de Arquivos, Monitor de Memória/Disco em Tempo Real, Centro de Segurança, Laboratório SecOps, Gerenciador de Permissões e mais).
- [x] **Onix Office Pro Integrado com IA Local:** editor de documentos, planilhas profissionais (fórmulas, tabelas dinâmicas e gráficos) e apresentações com leitura/exportação em formatos padrão de mercado (incluindo DOCX, XLSX, PPTX e PDF).
- [x] **Painel Executivo Web (Loopback Seguro):** interface moderna em navegador com telemetria ao vivo, alternância dinâmica de domínios/papéis, console protegido por token efêmero e gateway MCP local.

### Independência Tecnológica, Confiabilidade & Implantação
- [x] **Ecossistema Universal Híbrido (20+ Capacidades):** integração transparente com ferramentas modernas de IA, segurança e produtividade com fallback 100% embutido quando executadas em ambientes sem binários extras.
- [x] **Zero Dependências Externas Obrigatórias:** operação limpa em Windows, Linux, macOS, BSD e WSL2/Kali sem exigir pacotes externos para iniciar ou validar o sistema.
- [x] **Implantação Standalone, Pacote Portável Único & Imutabilidade A/B:** instalador independente multi-SO, geração de executável único portável, gerações imutáveis com rollback e instalador corporativo com atualização limpa para WSL2/WSLg.

---

## Mercados-Alvo & Modelos de Adoção

- **Empresas B2B & Setores Regulados:** bancos, jurídico, saúde, energia, defesa e setor público que precisam de produtividade assistida por IA sob soberania total de dados e reversibilidade auditável.
- **Equipes de Cibersegurança (SOC / Blue Team / DFIR):** estação padronizada com auditoria criptográfica, triagem local, replay forense, relatórios executivos e integração pronta para SIEM/OpenTelemetry.
- **Infraestrutura para Agentes de IA (AI Governance & MCP Gateway):** camada segura para empresas conectarem agentes de mercado aos seus ambientes sem expor o sistema operacional a execuções descontroladas.
- **Edge AI & Ambientes Isolados (*Air-Gapped*):** operação contínua em campo, indústrias ou redes restritas sem conexão obrigatória à internet.

---

## Demonstração Rápida (Validação Local em 60 Segundos)

Qualquer avaliador técnico ou investidor pode verificar o sistema funcionando localmente sem instalar pacotes de terceiros:

```bash
# Diagnóstico profissional de prontidão do sistema
python3 main.py --doctor

# Bateria automatizada completa de validação
python3 main.py --selftest

# Abrir o Ambiente Desktop completo
python3 main.py --gui

# Iniciar o Kernel MCP Zero-Trust nativo (Model Context Protocol)
python3 main.py --mcp

# Abrir o Painel Executivo Web local (127.0.0.1 + gateway MCP)
node web-dashboard/server.mjs

# Verificar instalação standalone independente em qualquer sistema operacional
python3 install_onix_standalone.py --check
```

---

## Licenciamento, Proteção de Marca & Relações com Investidores

O **Onix OS v6.0.0** adota o modelo profissional de **Licenciamento Duplo (*Dual Licensing*)**:
- **Open Source (`GNU AGPL v3.0+`):** disponível para avaliação, pesquisa e projetos abertos em conformidade com o copyleft de rede ([LICENSE](LICENSE)).
- **Licença Comercial Enterprise:** obrigatória para uso proprietário fechado, distribuição OEM/appliance, frotas corporativas com SLA e operação comercial SaaS/MCP ([COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md)).
- **Proteção de Marca:** o nome **Onix OS** e o emblema exclusivo **Onix Prism** são protegidos conforme o documento [NOTICE](NOTICE).

> **Aviso de Confidencialidade e Propriedade Intelectual:** Por razões estratégicas e de proteção de propriedade intelectual, detalhes internos de implementação, topologia cognitiva proprietária, mecanismos internos de segurança, métricas comerciais e roadmap detalhado não são expostos nesta apresentação pública.

Materiais executivos completos — incluindo **demonstração guiada ao vivo, arquitetura aprofundada, modelo formal de ameaças, relatórios de auditoria e plano comercial** — são disponibilizados a investidores qualificados e parceiros corporativos mediante **Acordo de Confidencialidade (NDA)**.

---

© **ONIX OS v6.0.0**. Todos os direitos reservados.
