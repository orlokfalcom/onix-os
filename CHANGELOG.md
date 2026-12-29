# Changelog — Onix OS

Todas as mudanças relevantes deste projeto seguem [Semantic Versioning](https://semver.org/).

## [6.0.0] — Padrões Mundiais 2026 (MCP Streamable HTTP, A2A, SPIFFE, SLSA/in-toto, PQC, OWASP ASI01–10, SigmaHQ, MITRE, Time-Travel v6, Office v6 & Bugfix Hardening)
### Corrigido (Auditoria de Bugs & Hardening)
- **Seccomp-BPF C11 (`native/onix-sandbox-c/onix_sandbox.c`):** corrigido retorno de mismatch de arquitetura de `SECCOMP_RET_ALLOW` para `SECCOMP_RET_ERRNO | EPERM`, fechando bypass via syscalls 32-bit (`int 0x80`).
- **ForensicBundle (`onixos/security/forensic_bundle.py`):** corrigida leitura da chave pública (`public_key` vs `public_key_hex`) e adicionada detecção de entradas duplicadas em `.zip`.
- **CapabilityBroker (`onixos/security/capabilities.py`):** corrigido bypass de limite de diretório em `startswith`, bloqueio de `..` e adição de `threading.RLock` contra TOCTOU.
- **SecretVault & age/SOPS (`vault.py`, `toolchain_ecosystem.py`, `file_lock.py`):** fechada race condition em `seal()`/`rotate_passphrase()`, limite `MAX_ITERATIONS` anti-DoS, autenticação de iterações no HMAC `ONIX-AGE-V1` e reentrância por thread em `InterProcessFileLock`.
- **Router / Pledge / Unveil / FilesAgent / Time-Travel / Calc / Web MCP:** enforcement vivo de `unveil(2)` no `Router`, mapa completo de `pledge(2)`, proteção contra symlink/self-copy em `FilesAgent`, validação SHA-256 em `_read_blob()`, rollback de `move` em diretório, curto-circuito em `SE`/`SECONJUNTO`/`SEERRO` no Calc, parsing IPv6 e anti-DNS-rebinding em `kali_suite.py`, e correção de deadlock em notificações MCP no `server.mjs`.
### Adicionado
- **Padrões Mundiais 2026 (`onixos/security/standards_2026.py`):** A2A Signed Agent Card (`/.well-known/agent.json`), SPIFFE JWT-SVIDs, in-toto Statement v1 + SLSA Provenance v1.0 (DSSE PAE), ponte híbrida Pós-Quântica (NIST FIPS 203/204 + Ed25519/SHA3-512) e `SecretInjectionBroker` (padrão Microsandbox).
- **Criptografia Avançada & OPA-lite (`onixos/security/crypto_advanced.py`):** Shamir's Secret Sharing (M-de-N em GF(256)), Árvore de Merkle SHA-256 + Ed25519, `DeclarativePolicyEngine` (OPA/Rego-lite), segredos efêmeros com TTL no Cofre e rotação assinada no `AuditLog`.
- **Defesa Ativa v6:** OWASP Agentic Top 10 (**ASI01–ASI10**) + proteção **ASI06** no Hipocampo D10, motor **SigmaHQ** (YAML-lite), correlação e **Heatmap MITRE ATT&CK** (Texto/JSON/SVG), **Quarentena Cirúrgica IPS**, Honeycreds e **Purple Team Chaos Drill** (MTTD/MTTR).
- **Time-Travel v6, Brain 16D v6 & Office Pro v6:** compressão `zlib`, Branches efêmeros, Matrix Replay (5 domínios × 4 papéis), Burst Rollback, Explicabilidade 16D, `LocalKnowledgeGraph`, `WorkspaceRAGIndex`, DLP, `ZeroTrustSwarm`, Calc cross-sheet + `TIR`/`CORREL`/`FILTRAR`/`ORDENAR`/`SPARKLINE` + Gráficos SVG, Writer Typst (`.typ`) + assinatura Ed25519, Slides com notas/cronômetro e deck executivo automático.
- **Ecossistema, Nativo & Web Spatial Shell v6:** `SignedPluginRegistry` (Ed25519 + WASI), **Sandbox Runtime Multi-Camada** (`sandbox_runtime.py`: MicroVM/WASI/bwrap/stdlib), **Hardware Keystore & TEE** (`hw_keystore.py`: Windows DPAPI `crypt32.dll` real + TPM/SEV-SNP/TDX/CCA), **Formal Policy Model Checker** (`policy_verifier.py`: 5 invariantes estilo seL4), **Local AI Bridge** (`local_llm_bridge.py`: Ollama/llama.cpp/Whisper/Kokoro loopback-only sob DLP + D8), **P2P LAN Sync Daemon** (`p2p_sync_daemon.py`: Ed25519 challenge-response + SAS + anti-replay), **Modo Amnésico (`--amnesic`)** (`amnesic_mode.py`: RAM/tmpfs + wipe 3-passos), **eBPF CO-RE v2** (`exec` + `connect` + `unlinkat`), Landlock ABI v4–v6 (C11 `v1.2.0`), `onix-guard-rs v1.1.0`, `OnixWinGuard v1.1.0`, workflow `.github/workflows/release-native.yml`, modo `--worker` (`<15ms`), stream SSE (`/api/stream`), UI viva de **Aprovações HITL** + **Tokens MCP com escopo/revogação** + **Gráfico SVG sanitizado no Web Office**, MCP Streamable HTTP (`Origin` 403, RFC 9728, SSE em `POST /mcp`), **32 ferramentas MCP**, **93 testes unitários**, **Fuzzer Determinístico** e **55º selftest**.

## [5.5.0] — Detector Comportamental Anti-Ransomware & Pacote Forense de Resposta a Incidentes Assinado (Ed25519)
### Adicionado
- **Detector Comportamental Anti-Ransomware (`onixos/security/active_defense.py` + `onixos/core/router.py`):**
  - Monitora em tempo real rajadas anômalas de mutações de arquivo (`>= 6` em `10s`) e gravações com entropia de Shannon típica de cifragem (`>= 7.5 bits/byte`), bloqueando preventivamente com `[LOCKDOWN-RANSOMWARE]` e elevando para **DEFCON 1**.
- **Pacote Forense IR com Cadeia de Custódia Ed25519 (`onixos/security/forensic_bundle.py`):**
  - `forense-pack <arq.zip>` (`defense.export_incident_bundle`, sob `s/N` + `File Jail` e liberado mesmo em `DEFCON 1`) gera dossiê `.zip` assinado contendo `ips_status`, `compliance`, `watchdog`, `hub_snapshot`, `audit_tail`, `timeline_tail` e `manifest_signed.json`.
  - `forense-verificar <arq.zip>` (`defense.verify_incident_bundle` + 19ª ferramenta MCP `onix_verify_ir_pack`) valida assinatura **Ed25519**, SHA-256 de cada arquivo e bloqueia ZipSlip/ZipBomb.
- **Spatial Web Shell `GET /api/ips` + Badge `DEFCON` ao Vivo & 54º Selftest:**
  - Indicador `DEFCON 5..1` em tempo real na barra superior do Web Shell + testes Red-Team de ransomware comportamental e adulteração de pacote forense.

## [5.4.0] — Defesa Ativa IDS/IPS (DEFCON + Auto-Lockdown), Anti-Evasão (10 Famílias), Anti-SSRF, Fix Canários eBPF & Anti-Brute-Force no Cofre
### Corrigido (Bugs de Segurança)
- **Bug de Detecção de Canários no Runtime Watch (`onixos/security/ebpf_watch.py`):** corrigido mismatch `dict` vs `list` em `db["canaries"]` e adicionada validação SHA-256 para detectar tanto remoção quanto adulteração de honeytokens.
- **Proteção Anti-SSRF & Anti-Redirect (`onixos/security/kali_suite.py`):** `http_headers_audit` e `tls_cert_audit` agora bloqueiam esquemas não-HTTP (`file://`, `gopher://`), Cloud Metadata (`169.254.169.254`, `metadata.google.internal`), IPs privados RFC1918 não-loopback e redirecionamentos SSRF (`_NoRedirectHandler`).
- **Anti-Brute-Force & Anti-Downgrade PBKDF2 no Cofre (`onixos/security/vault.py`):** lockout exponencial após 5 falhas em `unseal()`, `InterProcessFileLock` no `_save()` e verificação mínima de iterações PBKDF2.
### Adicionado
- **Motor de Defesa Ativa IDS/IPS (`onixos/security/active_defense.py`):**
  - Camada **Anti-Evasão** (remove Zero-Width/Bidi, normaliza NFKC, decodifica URL-encoding e inspeciona Base64) + detecção de **10 famílias de ataques hackers** (Reverse Shell, RCE, SQLi, XSS, SSRF, Path Traversal, SSTI, Credential Exfil, Prompt Injection, Trojan Source).
  - Escala **DEFCON 5 → 1** e **Auto-Lockdown** automático no `Router` e `OnixMCPServer` (18ª ferramenta `onix_ips_status`, nó `9p /onix/ips`, comandos `escudo ips` / `escudo lockdown` / `escudo liberar` sob `s/N`).
  - Suíte Red-Team dedicada `tests/test_cyber_defense_redteam.py` e 53º selftest em `onixos/selftest.py`.

## [5.3.0] — Endurecimento de Produção: Ed25519 Persistente, Worker MCP `< 5ms`, Memória Híbrida 64D, Modularização GUI & Smoke Test 11 Apps
### Adicionado & Aprimorado
- **Time-Travel Ed25519 Persistente & GC de Blobs (`onixos/core/time_travel.py`):**
  - Par de chaves Ed25519 persistido atomicamente com permissão `0600` (`ed25519_key.json`) permitindo verificação cruzada de recibos entre sessões + `prune_orphan_blobs()` para limpeza segura de blobs órfãos.
- **Worker MCP Persistente (`< 5 ms`), Semáforo de Concorrência & Rate-Limit (`web-dashboard/server.mjs`):**
  - Processo `main.py --mcp` mantido quente sobre `stdio` com auto-reinício, fila FIFO, semáforo (`MAX_CONCURRENT_EXEC=4`) e rate-limit HTTP `429` (`Retry-After`).
- **Onix IA — Memória Semântica Híbrida 64D & Auto-Save REM (`offline_cortex.py`, `integrations/onix_core.py`):**
  - Gravação de vetores 64D na memória D10 + expansão semântica por sinônimos + consolidação automática da plasticidade Hebbiana no `shutdown()`.
- **Blindagem Anti-Deadlock GUI, Modularização (`desktop_widgets.py`), Logging Estruturado & Smoke Test 11 Apps:**
  - `modal_confirm` protegido contra deadlock na main thread e timeout seguro; extração de widgets/emblemas para `onixos/shell/desktop_widgets.py`; substituição de `except Exception: pass` silenciosos nos módulos centrais; `tests/test_v53_production_and_gui.py` testando a abertura real de todos os **11 apps do Desktop** + 52º selftest.

## [5.2.0] — Motor de Conformidade Internacional (NIST/OWASP/ISO/CIS), Calc Financeiro, Brain NER v5.2 & Plano `@auditoria-executiva`
### Adicionado & Aprimorado
- **Motor de Conformidade Internacional (`onixos/security/compliance_engine.py`):**
  - Avaliação ao vivo contra **NIST SP 800-207 (Zero-Trust)**, **OWASP Top 10 for LLM/Agentic AI**, **ISO/IEC 27001:2022 Annex A** e **CIS Controls v8**, com score global e nota (`A+`..`D`) em texto/JSON (`compliance [json]`, `9p /onix/compliance`, Web API `GET /api/compliance` e 17ª ferramenta MCP `onix_compliance_audit`).
- **Cérebro Onix IA 16D v5.2 (`semantic_router.py` + `offline_cortex.py`):**
  - Roteamento semântico e extração NER local de `step-XXXX` em linguagem natural para **Time-Travel** (`desfazer`, `diff`, `prova`, `replay`), **MCP** e **Conformidade**, além de expansão da base nativa de conhecimento.
- **Onix Office Calc Financeiro Enterprise (`onixos/office/engine.py`):**
  - Novas funções financeiras nativas: **`VPL`/`NPV`**, **`VF`/`FV`**, **`VP`/`PV`**, **`PGTO`/`PMT`** (Tabela Price) e **`CAGR`**.
- **Plano Executivo `@auditoria-executiva`, GUI/Web v5.2 & 50º Selftest:**
  - Novo plano multi-ação `@auditoria-executiva` (Compliance + Doctor 11 + Watchdog 6 + Timeline + MCP), atalhos `COMP` no Dock/Rail/GUI e 50ª verificação automatizada em `onixos/selftest.py`.

## [5.1.0] — Time-Travel Integrity/Diff/Proof, MCP 16 Tools, Watchdog 6 Invariantes, Identidade Onix Prism & Dual License
### Adicionado & Aprimorado
- **Time-Travel v5.1 (`verify_chain()`, `diff <step_id>`, `proof <step_id>`):**
  - Verificação criptográfica completa da cadeia SHA-256 de `timeline.jsonl` com detecção de adulteração integrada ao **SystemWatchdog (6º invariante)**, **System Doctor (11º pilar)** e **OnixSystemHub**.
  - Geração de **Unified Diff pré/pós** (`diff <step_id>`) respeitando `check_file_jail` e emissão de **prova criptográfica assinada Ed25519** via CLI (`proof <step_id>`) e MCP.
- **MCP Zero-Trust v5.1 (16 Ferramentas + Resource Templates + Teste Live no Web Shell):**
  - Novas ferramentas MCP `onix_time_diff` e `onix_time_proof`, suporte ao método padrão `resources/templates/list` (`onix:///onix/{node}`) e contadores internos de telemetria (`requests`, `tool_calls`, `blocked_d8`, `errors`).
  - Botões **TIME** e **MCP Live (`POST /mcp`)** adicionados ao Spatial Web Shell (`web-dashboard/`).
- **Identidade Visual Exclusiva Onix Prism & Licenciamento Duplo Corporativo:**
  - Remoção total de referências à marca "Windows 10" e substituição do botão Iniciar/papel de parede pelo emblema exclusivo **Onix Prism** (`onix_dark` — *Onix Fluent Dark*).
  - Arquitetura **Dual License (`AGPL-3.0-or-later` + `COMMERCIAL-LICENSE.md` + `NOTICE` + exceção `Dual BSD/GPL` no módulo eBPF)**.

## [5.0.0] — Execução Reversível (*Time-Travel Checkpoint, Rollback & Replay*) & Kernel MCP Zero-Trust Nativo
### Adicionado
- **Agentic Time-Travel & Deterministic Replay (`onixos/core/time_travel.py`):**
  - Captura automática de *snapshots* delta atômicos (blobs deduplicados por SHA-256 sob `InterProcessFileLock`) antes de qualquer operação mutável de arquivo no `Router`.
  - Linha do tempo encadeada criptograficamente (`timeline [n]`, `9p /onix/timeline`), reversão atômica (`rollback <step_id>` protegida por `s/N`, `File Jail`, `RBAC` e `pledge`), simulação determinística sob outras políticas/domínios (`replay <step_id> [dominio] [papel]`) e recibo criptográfico verificável em **Ed25519**.
- **Servidor & Sandbox MCP Zero-Trust Nativo (`onixos/core/mcp_server.py` + `main.py --mcp` + `POST /mcp`):**
  - Implementação nativa **JSON-RPC 2.0 / Model Context Protocol (`2024-11-05`)** com zero dependências externas, compatível com Claude Desktop, Cursor, VS Code, Windsurf, Gemini CLI e agentes locais/corporativos.
  - Expõe **14 ferramentas Zero-Trust**, recursos virtuais 9P (`onix:///onix/*`) e planos multi-ação, operando em modo **somente-leitura por padrão** (mutações apenas com `--mcp-allow-write` e auto-checkpoint Time-Travel) e blindado por varredura anti-injeção D8 + `Router` Zero-Trust + `AuditLog` SHA-256.
  - Gateway HTTP autenticado `POST /mcp` adicionado ao Spatial Web Shell (`web-dashboard/server.mjs`) e validado no `--selftest`.
- **Hub Unificado Expandido para 10 Subsistemas (`onix-system-hub/5.0`), Desktop GUI & Testes:**
  - Atalhos nativos para **Time-Travel Timeline** e **MCP Zero-Trust** no Centro de Segurança, Neural Studio, Spotlight e Web Dashboard.
  - Nova suíte modular `tests/test_time_travel_and_mcp.py` e 48º teste de integração em `onixos/selftest.py`.
  - `README.md` atualizado para `v5.0.0` com seção dedicada de **Recursos Implantados**.

## [4.1.0] — Endurecimento de Produção, Concorrência Segura, Anti-ZipBomb/XXE, Fuzzing & STRIDE
### Aprimorado & Endurecido
- **Concorrência Segura Multi-Processo (`onixos/core/file_lock.py` + `onixos/security/audit.py`):**
  - `InterProcessFileLock` (`fcntl.flock` POSIX + `msvcrt.locking` Windows + `RLock`) integrado ao `AuditLog`, eliminando *race conditions* na cadeia SHA-256 sob acesso simultâneo.
- **Logger Estruturado com Redação de Segredos (`onixos/core/logging_core.py`):**
  - `OnixStructuredLogger` e `log_recoverable()` substituindo blocos silenciosos `except Exception: pass` no núcleo (`router.py`, `system_hub.py`, `audit.py`), redigindo automaticamente tokens, senhas e chaves privadas.
- **Hardening Anti-ZipBomb / Anti-ZipSlip / Anti-XXE (`onixos/office/engine.py`):**
  - Limites rígidos (`<= 20 MB`, `<= 200` entradas, bloqueio de `../` e `<!DOCTYPE`/`<!ENTITY`) em `import_docx`, `import_xlsx` e `import_pptx`.
- **Refatoração Estrutural & Governança Internacional:**
  - `main.py` reduzido de `2.100` linhas para **`~235` linhas** extraindo os 47 selftests para `onixos/selftest.py`.
  - Adicionados `docs/THREAT_MODEL.md` (STRIDE formal + transparência arquitetural), `CONTRIBUTING.md`, configuração `[tool.ruff]`/`[tool.mypy]` em `pyproject.toml` e matriz CI multi-SO (`Linux + Windows + macOS + Rust + Standalone .pyz`).
- **Novas Suítes Modulares de Testes (`tests/test_security_hardening.py` + `tests/test_standalone_and_c11.py`):**
  - Concorrência multi-thread no `AuditLog`, ataques simulados ZipBomb/XXE/ZipSlip, fuzzing de 100+ entradas hostis e benchmark quantitativo de acurácia do Cérebro 16D (`>= 95%`).

## [4.0.0] — Onix OS Universal & Independente (Ecossistema de 20 Ferramentas + Multi-SO + Instalador Standalone `.pyz`)
### Adicionado
- **Camada de Portabilidade Universal Multi-SO (`onixos/core/platform_compat.py`):**
  - Detecção e resolução automática de diretórios para **Windows (`LOCALAPPDATA`), Linux/BSD/Solaris (XDG), macOS (`Application Support`) e Modo Portátil (`--prefix`)**, sem depender de nenhum outro SO (`plataforma`, `9p /onix/platform`).
- **Ecossistema Unificado das 20 Ferramentas com Fallback 100% Stdlib (`onixos/core/toolchain_ecosystem.py`):**
  - Integração híbrida `NATIVE_BIN` + `STDLIB_BUILTIN` cobrindo **Ollama, llama.cpp, sqlite-vec (VectorMemoryIndex 64D), whisper.cpp, Piper/Kokoro TTS (WAV PCM 16-bit stdlib), Tetragon, Falco, Bubblewrap, Firecracker, OpenSnitch, YARA-X (`kali yara`), Trivy (`trivy`), Lynis, age + SOPS (`sops`), Typst, Pandoc, ripgrep (`rg`), Nushell (`nu`), bootc, Wayland/Sway/COSMIC e btop++** (`ferramentas`, `9p /onix/ecosystem`).
- **Instalador & Empacotador Standalone Independente (`install_onix_standalone.py`):**
  - Instala o Onix OS completo em qualquer SO (`--prefix <pasta>`) gerando launchers nativos POSIX e Windows + `onix.json` portátil, ou empacota em um **executável único portável `.pyz` (`--build-zipapp`)** sem depender de WSL, Docker, apt, pip ou npm.

## [3.2.0] — Onix IA 16D Neural Studio (11º App Desktop), SystemWatchdog Auto-Cura & Relatório HTML
### Adicionado
- **SystemWatchdog (`onixos/core/watchdog.py` + `system.watchdog` + `9p /onix/watchdog`):**
  - Ciclo contínuo de 5 invariantes (`audit_sha256`, `smf_reincarnator` com auto-cura automática, `host_resources`, `veriexec_security`, `brain_16d`) em `< 30 ms`.
- **Cérebro Onix IA 16D Multi-Turno & Consolidação REM (`onixos/brain/` + `integrations/onix_core.py`):**
  - Consolidação persistente da plasticidade Hebbiana (`consolidar` → `.onix_brain_plasticity.json`), histórico conversacional (`contexto`), follow-up anafórico (`explique melhor`) e NER expandido (`triagem forense`, `auditar tls`, `auditar http`, `ler arquivo`).
- **Relatório Executivo HTML Offline (`defense.export_html_report` / `relatorio html <arq>`):**
  - Exportação HTML Dark Glassmorphism 100% offline/inline CSS com KPIs do Hub, 16D, TCB, SMF e Watchdog sob **File Jail** e confirmação humana `s/N`.
- **11º App Nativo do Desktop — `Onix IA 16D Neural Studio` (`BRAIN` em `onixos/shell/gui.py`):**
  - Chat natural 16D, atalhos para `Consolidar REM`, `Working Memory`, `Watchdog`, `Hub v3.2`, `Memorizar/Lembrar` e `Relatório HTML`.

## [3.1.0] — Precisão Cognitiva do Cérebro 16D (Stop-Words/BM25, AST Composto, NER, Hebbiano) & Otimização de Performance
### Aprimorado
- **Cérebro Onix IA 16D (`onixos/brain/` + `integrations/onix_core.py`):**
  - **Filtro de Stop-Words PT/EN + Ranking de Título/BM25 (`offline_cortex.py`):** corrigiu falsos positivos no FTS5 (`"o que e linux?"` e `"o que e criptografia?"` agora retornam conhecimento exato de Linux/Criptografia em vez de ruído).
  - **Base de Conhecimento Nativa do Onix OS (`ONIX_OS_KB`):** respostas precisas sobre Onix OS, Zero-Trust, 16D, Linux, Criptografia, OpenBSD `pledge`/`unveil`, NetBSD Veriexec, illumos SMF, MINIX 3, Plan 9 9P e Kali SecOps.
  - **Avaliador Matemático AST Composto (`extract_and_eval_math`):** resolve expressões compostas completas (ex.: `"calcule (25 * 4) + sqrt(144)"` → `112`), sem poluir respostas exatas (matemática, sequências D1 e resumos) com artigos irrelevantes.
  - **NER Local no Roteador Semântico (`semantic_router.py`):** extrai automaticamente entidades em frases naturais — hashes (`"identifique o hash ..."` → `secops.hash_id`), apps (`"abra o bloco de notas"` → `apps.open("notepad")`), pastas (`"listar arquivos da pasta docs"` → `files.list("docs")`), filtros BFS (`"buscar arquivos python"`) e resumos (`"resuma: ..."`).
  - **Plasticidade Hebbiana Online + Working Memory (`connectome_16d.py`, `brain/__init__.py`):** atualiza `session_passes`, pesos Hebbianos com homeostase e mantém memória de trabalho dos últimos 12 turnos.
- **Performance & Spatial Web Shell:**
  - Cache TTL de 30s em `kali_tools_inventory()`, `compute_tcb_metrics()` e `system.unix_audit`, acelerando drasticamente consultas repetidas de `kali`, `unix`, `hub` e `doctor`.
  - Spatial Web Shell (`app.js` / `index.html`) conectado ao vivo em `GET /api/hub`, exibindo o badge **`16D/512L | RAM X% | DSK Y%`** na barra superior.

## [3.0.0] — Integração Total do Ecossistema (`OnixSystemHub` + Brain 16D + Office + Unix/BSD + Kali + Web `/api/hub`)
### Adicionado
- **Barramento Central Unificado (`onixos/core/system_hub.py` — `OnixSystemHub`):**
  - Fonte única de boot em `main.py` interligando os **8 subsistemas** (`OnixCore 16D`, `13 Agentes + Router`, `Unix/BSD Runtime`, `GitHub OS Patterns`, `Onix Office Pro + IA 16D`, `Kali SecOps & DFIR`, `Motores Nativos FFI`, `Recursos + Auditoria SHA-256`) com assinatura `EventBus` para alertas de segurança (`action.deny` / `smf.maintenance`).
  - Novos comandos **`hub`** / **`hub json`** (`system.hub_status`), nó Plan 9 **`9p /onix/hub`** e plano multi-ação **`@sistema-completo`**.
- **Integração `Onix Office Pro <-> Cérebro Onix IA 16D` (`onixos/office/ai_assistant.py`):**
  - `summarize_writer_doc()` agora integra síntese extrativa TF-IDF + dimensão dominante 16D do `OnixBrain`; `nl_to_calc_formula()` resolve expressões matemáticas via avaliador AST seguro do Onix IA.
- **API Unificada `GET /api/hub` no Spatial Web Shell (`web-dashboard/server.mjs`) & GUI v3.0.0:**
  - Rota autenticada por token Zero-Trust validada no `server.mjs --selftest`, além de atalhos `Hub Unificado v3.0` e `@sistema-completo` no Desktop GUI e Web Dashboard.

## [2.6.0] — Importação Oficial do Cérebro Onix IA v6.0 (Connectoma 16D / 512 Camadas) como `OnixCore`
### Adicionado
- **Pacote Cerebral Autocontido (`onixos/brain/`):**
  - Importação dos bancos cognitivos reais do **Onix IA v6.0** (`neural_100_state.json`, `semantic_memory.db` com 22 memórias, `wikipedia_knowledge.db` FTS5 com 55 artigos e `learned_patterns.json`) em `onixos/brain/memory/` (sem credenciais sensíveis).
  - **`Connectome16D` (`onixos/brain/connectome_16d.py`):** 16 dimensões cerebrais D0..D15, 512 camadas Hiper-Tesseracto 4D, neuromoduladores DA/ACh/NE, vigilância imunológica D8 e mielinização P-FIT.
  - **`SemanticIntentRouter` (`onixos/brain/semantic_router.py`):** roteador vetorial IDF-cosseno convertendo linguagem natural em português diretamente em `Intent`/`Action` Zero-Trust para os 13 agentes fechados do Onix OS.
  - **`OfflineCortex` (`onixos/brain/offline_cortex.py`):** avaliador matemático AST seguro, resolvedor determinístico de sequências lógicas (PA/PG/Fibonacci/2ª ordem), detector de falácias, resumidor extrativo TF-IDF, Memória Semântica SQLite D10, Enciclopédia FTS5 e Ciber-Imunidade D8.
- **Núcleo Oficial `OnixCore` (`integrations/onix_core.py`):**
  - Detectado automaticamente pelo `core_loader.py` no boot (`origin = 'onix'`), preservando 100% dos comandos determinísticos + adicionando `cerebro`, `pensar <q>`, `calcular <expr>`, `memorizar <fato>`, `lembrar <q>`, nó Plan 9 `9p /onix/brain` e interpretação em linguagem natural sob Zero-Trust.

## [2.5.0] — Enforcement Real Unificado no Router (Pledge/Capsicum + seL4 + SMF/MINIX) & Doctor 10 Pilares
### Adicionado
- **Enforcement Real em Tempo de Execução no `Router` (`onixos/core/router.py`):**
  - **OpenBSD `pledge(2)` + FreeBSD Capsicum ao vivo:** `router.pledge(...)` e `router.enter_capsicum()` restringem monotonicamente ações permitidas e bloqueiam chamadas fora das promessas em runtime com sonda DTrace `onix:pledge:check:deny`.
  - **seL4 `CapabilityBroker` no fluxo de execução:** suporte nativo a `_cap_token` em `Action.args`, validando assinatura HMAC, atenuação de prefixo, TTL/usos e revogação em cascata antes da execução.
  - **illumos SMF + MINIX 3 Reincarnation Server ao vivo:** exceções em agentes acionam automaticamente `smf.report_fault(fmri)` com auto-cura, contagem de reincarnações, transição para `maintenance` e publicação no `EventBus`.
- **System Doctor Expandido para 10 Pilares (`onixos/agents/system_agent.py`):**
  - Pilar 9: **Veriexec / SSV SHA-256** (verificação criptográfica real dos módulos do núcleo).
  - Pilar 10: **TCB Memory-Safe (Asterinas) + SMF Service Graph + OpenBSD Pledge** integrados ao diagnóstico.
- **Plan 9 9P Virtual Namespace Vivo (`onixos/core/plan9_vfs.py`):**
  - Novos nós `/onix/pledge`, `/onix/caps` e `/onix/dtrace` conectados diretamente ao estado vivo do `Router`.
- **Plano Multi-Ação `@auditoria-unix` (`onixos/core/prompt_engine.py`) + Monitor GUI (`Supervisor, SMF & DTrace`) + Instalador WSL `v2.5.0`.**

## [2.4.0] — Arquitetura de Sistemas de Base Unix / BSD / Plan 9 / illumos / MINIX 3
### Adicionado
- **Pesquisa & Matriz de Sistemas Unix no GitHub (`docs/PESQUISA_GITHUB_UNIX.md`):**
  - Estudo técnico de 10 projetos Unix/BSD no GitHub (`openbsd/src`, `freebsd/freebsd-src`, `NetBSD/src`, `DragonFlyBSD/DragonFlyBSD`, `illumos/illumos-gate`, `TritonDataCenter/smartos-live`, `openzfs/zfs`, `apple-oss-distributions/xnu`, `Stichting-MINIX-Research-Foundation/minix`, `Plan 9 / 9front`).
- **Guarda `pledge(2)` / `unveil(2)` + FreeBSD Capsicum (`onixos/security/unix_pledge.py`):**
  - `PledgeUnveilGuard` com redução estritamente monotônica de promessas (`stdio`, `rpath`, `wpath`, `cpath`, `inet`, `proc`, `secops`, `vault`, `office`, `exec`), `unveil(path, perms)` com trava irreversível `unveil_lock()` e `enter_capsicum_mode()` (`defense.pledge_status` / comando `pledge`).
- **Veriexec Criptográfico NetBSD / Darwin SSV (`onixos/security/veriexec.py`):**
  - `VeriexecEngine` com níveis `IDS_ONLY` (1), `IPS` (2) e `LOCKDOWN` (3), selando SHA-256 dos módulos e detectando instantaneamente adulterações ou arquivos não registrados (`defense.veriexec_audit` / comando `veriexec`).
- **Grafo SMF (illumos/Solaris) + Reincarnation Server (MINIX 3) (`onixos/core/smf_reincarnator.py`):**
  - `ServiceGraphManager` com FMRIs `svc:/onix/*`, ordenação topológica de dependências, auto-cura por reincarnação automática, propagação de degradação e `clear_maintenance` (`system.smf_status` / comando `smf`).
- **Namespace Virtual 9P "Everything is a File" (`onixos/core/plan9_vfs.py`):**
  - `Plan9VirtualFS` expondo `/onix/version`, `/onix/domain`, `/onix/role`, `/onix/agents`, `/onix/mem`, `/onix/disk`, `/onix/audit/status`, `/onix/smf/status` e `/onix/tcb` sob proteção anti-traversal (`files.plan9_read` / comando `9p`).
- **DTrace Dynamic Probes & `quantize()` + Auditoria Unix/BSD (`onixos/core/dtrace_probes.py`):**
  - Sondas `provider:module:func:name` integradas ao `Router`, estatísticas `AVG/P95/MAX` + histograma log2 `quantize()` (`system.dtrace_summary` / comando `dtrace`) e auditoria Unix/BSD/CoW (`system.unix_audit` / comando `unix`).

## [2.3.0] — Padrões Arquiteturais de SOs Open-Source do GitHub (seL4, Flatcar, Haiku, Asterinas, GrapheneOS & bootc)
### Adicionado
- **Pesquisa & Matriz de Arquitetura GitHub OS (`docs/PESQUISA_GITHUB_SOS.md`):**
  - Levantamento técnico de 13 repositórios reais de sistemas operacionais no GitHub (`seL4/seL4`, `flatcar/Flatcar`, `haiku/haiku`, `asterinas/asterinas`, `GrapheneOS`, `containers/bootc`, `ublue-os/bluefin`, `siderolabs/talos`, `NixOS/nixpkgs`, `QubesOS`, `SerenityOS/serenity`, `redox-os/redox`, `pop-os/cosmic-epoch`) com mapeamento de adoção no Onix OS.
- **Capabilities Delegáveis & Revogáveis estilo `seL4/seL4` (`onixos/security/capabilities.py`):**
  - `CapabilityBroker` com tokens assinados por HMAC-SHA256, delegação sob **atenuação estrita** (subcaminho, TTL e usos nunca podem ser ampliados) e revogação instantânea em cascata (`defense.cap_status` / comando `caps`).
- **Provisionamento Declarativo First-Boot estilo `flatcar/Flatcar` (`onixos/core/ignition.py`):**
  - Schema `onix-ignition/1.0` (`export_ignition_template`, `validate_ignition_spec`, `apply_ignition_spec`) validando e aplicando domínio, RBAC, políticas TCC, regras Firewall L7 e criação da geração inicial A/B (`system.ignition_template` / comando `ignition`).
- **Índice de Metadados de Arquivos estilo `haiku/haiku` BFS (`onixos/core/bfs_index.py`):**
  - `MetadataFileIndex` com consultas estruturadas por `ext=`, `cat=`, `min_size=`, `max_size=` e `name=`, exposto em `files.meta_query` (`buscar-meta <filtro>`) sob File Jail.
- **Auditoria TCB Framekernel (`asterinas/asterinas`) & Atestação Remota Ed25519 (`GrapheneOS`) (`onixos/security/attestation.py`):**
  - `compute_tcb_metrics` quantificando código memory-safe vs. TCB mínimo em C11 (`defense.tcb_audit` / comando `tcb`) e `generate_attestation_quote` / `verify_attestation_quote` com assinatura Ed25519 cobrindo SBOM SHA-256, TCB e cadeia de auditoria (`defense.attestation` / comando `atestar`).
- **Blueprint de Imagem OCI Bootável Imutável (`linux/Containerfile.bootc`):**
  - Receita compatível com `containers/bootc` e `ublue-os/bluefin` para empacotamento atômico do Onix OS como imagem de SO bootável.

## [2.2.0] — Compatibilidade Kali Linux & Suite SecOps / DFIR (13 Agentes Zero-Trust)
### Adicionado
- **Compatibilidade Real com Kali Linux (`kali-rolling`, WSL2 `kali-linux` / Win-KeX & Bare-Metal):**
  - Detecção nativa de `ID=kali`, `Win-KeX` (`kex`) e `kali-undercover` em `linux_agent.py`, `scripts/install_onix_wsl.sh`, `scripts/setup_onix_wsl.ps1` e no novo módulo `onix-installer/lib/kali_compat.sh`.
- **13º Agente Fechado Zero-Trust — `SecOpsAgent` (`onixos/security/kali_suite.py` + `onixos/agents/secops_agent.py`):**
  - **Inventário nas 8 Categorias Oficiais do Kali** (`kali`): *Information Gathering*, *Vulnerability Audit*, *Web Security*, *Password Audit*, *Wireless/RF*, *Forensics & DFIR*, *Packet Analysis* e *Reverse Engineering*.
  - **Identificador de Hash (`kali hash` / `hashid`):** detecta MD5, SHA-1, SHA-256, SHA-512, bcrypt, Argon2, yescrypt, PBKDF2, JWT e Base64 com entropia de Shannon.
  - **Triagem Forense DFIR (`kali triage <arq>`):** magic bytes (ELF, PE, Mach-O, PDF, ZIP/OOXML, SQLite), MD5/SHA-1/SHA-256, detecção de entropia elevada/packing, extração de IOCs (URLs/IPs) e Trojan Source.
  - **Auditoria de Portas Loopback (`kali ports`), Cabeçalhos HTTP (`kali http`) e TLS/SSL X.509 (`kali tls`):** auditoria de portas estritamente limitada a loopback (`127.0.0.1`/`localhost`/`::1`) sob Zero-Trust.
  - Novo modo `kali` no `PromptEngine` e plano multi-ação **`@kali-auditoria`**.
- **Tema `Kali Dragon Dark` (`kali`) + Modo `Kali Undercover` (`kali` ↔ `onix_dark`) + App Nativo `KALI` Lab:**
  - Novo app **Kali SecOps & DFIR Lab (`KALI`)** no Desktop Onix OS, Menu Iniciar, Live Tiles, Spotlight e Spatial Web Shell (`13 AGENTES`).
  - Botão **Kali Undercover** na Central de Ações e Live Tiles alternando instantaneamente entre o tema **Kali Dragon Dark** e o visual **Onix Fluent Dark**.

## [2.1.0] — Desktop Multitasking Pro, Onix Office IA Zero-Trust & PWA Service Worker
### Adicionado
- **Onix Desktop Pro (`onixos/shell/gui.py`):**
  - **Alternador de Domínio ao Vivo na Topbar (`DOM:`):** clique para alternar entre `WORK`, `VAULT`, `UNTRUSTED`, `SOC` e `GAMING` em tempo real, atualizando `PermissionPolicy`, cor do badge e bordas de janela estilo Qubes OS sem reiniciar o Desktop.
  - **Alternador Visual de Janelas (`Alt+Tab` / `Ctrl+Shift+Tab`):** overlay central mostrando todas as janelas abertas na área de trabalho atual com foco imediato.
  - **Monitor do Sistema Pro:** gráfico **Sparkline histórico de RAM em tempo real** no Canvas + nova aba **Firewall L7 & eBPF** integrada ao vivo.
  - **Explorador de Arquivos → Onix Office Pro:** duplo clique em `.onixdoc`/`.docx`/`.onixsheet`/`.xlsx`/`.csv`/`.onixdeck`/`.pptx` abre diretamente no Onix Office Pro; atalho `PKG` adicionado ao Menu Iniciar.
- **Assistente de IA Zero-Trust no Onix Office Pro (`onixos/office/ai_assistant.py`):**
  - Botão `IA Zero-Trust (Ctrl+J)` no Office GUI e verbo `office.ai_formula` (`office ia <pedido>`): gera fórmulas Calc em português natural (`SOMA`, `MEDIA`, `MEDIANA`, `DESVPAD`, `MAX`, `MIN`, `CONTSE`, `SOMASES`, `UNICO`, `DIAS`), explica erros (`#DIV/0!`, `#CIRC!`, `#REF!`), resume documentos Writer e gera apresentações Slides diretamente a partir de uma planilha Calc — 100% offline/local.
- **Spatial Web Shell v2.1 PWA:**
  - Service Worker dedicado (`web-dashboard/sw.js`) cacheando apenas assets estáticos (nunca o token HTML ou APIs Zero-Trust) + gráfico SVG ao vivo de latência de comandos (`#latency-spark`) + botão `IA: Gerar Fórmula` no Web Office.

## [2.0.0] — Flagship Zero-Trust OS (Todos os 15 Aprimoramentos P0 → P3)
### Adicionado
- **P0 — Fundação de SO de Produção:**
  - **Assinatura Assimétrica Ed25519 (RFC 8032):** implementação pura zero-dependency em `onixos/security/ed25519.py` (validada com Test Vector 1 da RFC 8032) integrada a `signing.py` (`sign_sbom_ed25519` / `verify_sbom_ed25519`), `fido2_gate.py` e `fleet_policy.py`.
  - **Isolamento Real no `AppsAgent` + TCC:** lançamento confinado via `bwrap`/`unshare` com verificação TCC prévia (`apps.launch_plan`, `apps.open`).
  - **Raiz Imutável A/B (Btrfs RO + GRUB):** `onix-installer/lib/immutable_root.sh` (`@onix-a`/`@onix-b`/`@home`/`@var`/`@snapshots` + alternância de slot e entradas GRUB A/B).
  - **Compositor Wayland com Bordas por Domínio:** `native/onix-wayland/onix-wayland-session.sh` (Sway/Cage com paleta Aether e bordas Qubes por domínio + fallback seguro).
  - **C11 Kernel RLimits:** `onix_apply_domain_rlimits` em `native/onix-sandbox-c/onix_sandbox.c`.
- **P1 — Experiência Completa & Observabilidade de Kernel:**
  - **Onix Sandbox Store Transacional:** `packages.install_plan` e `packages.install_app` (validação anti-injection, `s/N`, aplicação automática de perfil TCC restrito).
  - **Controle Interativo de Hardware:** `onixos/core/hardware_ctrl.py` + `hardware.set_volume`, `hardware.power_profile`, `network.dns_doh` e `network.vpn_killswitch`.
  - **Agente eBPF CO-RE + Runtime Watch:** `native/onix-ebpf/onix_exec_monitor.bpf.c` (`tracepoint/sched/sched_process_exec` + ringbuf) e `onixos/security/ebpf_watch.py` (`watch`).
- **P2 — Segurança Corporativa & Distribuição:**
  - **Firewall Aplicacional L7 (estilo Little Snitch / OpenSnitch):** `onixos/security/firewall_l7.py` + `network.l7_status`/`l7_rule_set`/`l7_check` (`fwl7`) com kill-switch nos domínios `vault`/`untrusted`.
  - **Portão de Aprovação FIDO2/Hardware-Key:** `onixos/security/fido2_gate.py` (`fido2-gate`) emitindo recibos criptográficos Ed25519.
  - **Gestão Corporativa de Frota Zero-Trust:** `onixos/security/fleet_policy.py` (`frota`) com políticas assinadas Ed25519 e avaliação CIS/KSPP.
  - **Gerador ISO Live & CI Atualizado:** `onix-installer/build-live-iso.sh` + `.github/workflows/ci.yml` validando toda a stack.
- **P3 — Ecossistema Global, Gaming & PWA:**
  - **Domínio `gaming` Isolado:** suporte em `SECURITY_DOMAINS`, `DOMAIN_TCC_DEFAULTS`, bordas âmbar no `WindowManager` e `hardware.gaming_check` (`gaming`).
  - **HiDPI (`100%`/`125%`/`150%`) + Perfil de Energia no Desktop**, **Sync LAN Zero-Knowledge (`lan_sync_manifest`)** e **Spatial Web Shell PWA/Touch** (`web-dashboard/manifest.webmanifest` + layout responsivo mobile/tablet).

## [1.4.0] — Paridade Profissional de Sistemas Operacionais (12 Agentes Zero-Trust)
### Adicionado
- **Gerenciador de Pacotes & Permissões TCC/Flatseal (`packages` — 12o agente fechado):**
  - `onixos/core/packages.py` + `onixos/agents/packages_agent.py`: detecção de gerenciadores reais (`apt`/`dpkg`/`dnf`/`pacman`/`flatpak`/`snap`/`nix`/`winget`/`choco`), catálogo curado Sandbox Store e matriz granular TCC por aplicativo (`camera`, `microphone`, `network`, `filesystem_rw`, `clipboard`, `usb`, `location`, `notifications`) com confirmação `s/N` e isolamento RBAC/domínio.
  - `linux.containers_audit` (`conteineres`) e `linux.isolation_plan`: auditoria de Docker, Podman, Flatpak, LXC, Firecracker, QEMU e WSL2.
- **Imutabilidade A/B & Gerações Verificadas (NixOS / Fedora Silverblue / FreeBSD BE):**
  - `onixos/security/immutability.py` + `system.immutability_audit` / `generations` / `generation_create` / `generation_diff` / `generation_rollback`: gerações numeradas (`gen-0001`, ...) com integridade SHA-256 anti-adulteração, comparação estrutural e rollback verificado sob confirmação `s/N`.
- **Identidade Multi-Usuário PAM/FIDO2 & Telemetria SOC/eBPF/OpenTelemetry:**
  - `onixos/security/identity.py` (`identidade`): auditoria de usuário, privilégios administrativos, PAM/Polkit, FIDO2/WebAuthn e TPM 2.0 mapeados ao RBAC.
  - `onixos/security/telemetry.py` (`telemetria`, `otel`): postura eBPF/tracefs/auditd/ETW, detecção de processos fileless (`(deleted)` em `/proc/*/exe`) e exportação OpenTelemetry JSON (`resourceLogs`).
- **Acessibilidade WCAG, i18n, Bordas Qubes OS, Sync E2EE & Rust Zeroize:**
  - `onixos/shell/i18n.py` (`pt-BR`, `en-US`, `es-ES`), tema `contrast` (**WCAG Alto Contraste AAA**) e bordas de janela dinâmicas por domínio de segurança em `window_manager.py`.
  - `onixos/security/sync_bundle.py` + `vault.sync_export` / `sync_import` (`sync exportar|importar`): sincronização criptografada fim-a-fim (`.onixsync.enc`) com `PBKDF2 + Encrypt-then-MAC` e redação automática de senhas no histórico.
  - `native/onix-guard-rs/src/lib.rs`: novas primitivas FFI `onix_secure_zero` (volatile zeroize + compiler fence) e `onix_hmac_sha256_hex` em Rust puro zero-dependency.
- **Onix Desktop & Spatial Web Shell v1.4:**
  - Novo app nativo **Onix Sandbox Store & Permissões TCC (`PKG`)** no Desktop, Dock e Spotlight, mais controles de Imutabilidade, PAM/FIDO2, Telemetria SOC/OTel e i18n/WCAG integrados ao Desktop e à Web Shell (`12 AGENTES`).

## [1.3.0] — Onix OS & Office Pro Suite (Paridade de Mercado + Zero-Trust Avançado)
### Adicionado
- **Onix Office Pro Engine (`onixos/office/engine.py`):**
  - Leitores nativos OpenXML (`.docx`, `.xlsx` com `sharedStrings`/multi-aba, `.pptx`) sem dependências externas.
  - Exportador nativo **PDF 1.4** multi-página (Writer, Calc e Slides) e exportador nativo **PowerPoint `.pptx`** OpenXML.
  - Documentos criptografados fim-a-fim (`.onixdoc.enc` e `.onixsheet.enc`) via PBKDF2 + Encrypt-then-MAC (`onixos.security.vault`).
  - **Calc Pro:** suporte multi-abas (`sheets` + `active_sheet`), histórico `Undo/Redo`, `AutoFilter`, Tabela Dinâmica (`pivot_summary` / `office pivot`), formatos numéricos (`R$`, `%`, inteiro) e novas fórmulas (`SOMASES`/`SUMIFS`, `CONTSES`/`COUNTIFS`, `SECONJUNTO`/`IFS`, `INDICE`/`INDEX`, `CORRESP`/`MATCH`, `UNICO`/`UNIQUE`, `DIAS`/`DAYS`, `TEXTO`/`TEXT`).
- **Onix Office Pro GUI (`onixos/office/gui_app.py`):**
  - **Writer Pro:** barra lateral de *Outline/Sumário* com salto rápido, importação `.docx`/`.enc`, exportação `.pdf` e gravação criptografada.
  - **Calc Pro:** grade virtualizada `100×26` (`A..Z`), barra de múltiplas abas (`+ Aba`), edição inline com duplo clique, `Desfazer`/`Refazer`, `Filtro`, modal `Pivot`, botões `R$`/`%` e gráficos em 4 modos (*Barras*, *Colunas*, *Linha*, *Pizza*).
  - **Slides Pro:** abertura/exportação `.pptx` e `.pdf`, e novos layouts `two_col` e `kpi`.
- **Segurança de Kernel, Supply Chain & IA Local:**
  - `onixos/security/isolation.py` + `linux.isolation_audit` (`isolamento`): auditoria de Namespaces, Bubblewrap (`bwrap`), cgroups v2, Seccomp-BPF, Landlock, AppArmor/SELinux e geração de comandos confinados por domínio.
  - `onixos/security/signing.py` + `defense.sbom` (`sbom`): geração e verificação de **SBOM determinístico SHA-256** com assinatura HMAC-SHA256 e proteção contra path-traversal.
  - `integrations/ollama_core.py` + `onixos/core_loader.py`: conector **Local LLM** 100% stdlib (Ollama `/api/chat` e OpenAI-compatible `/v1/chat/completions` via `ONIX_LLM_PROVIDER`) com fallback fail-safe ao `StubCore`.
  - `SecretVault.rotate_passphrase`: rotação atômica de chave mestra com novos salts e nonces.
  - Subsistemas de SO: **Áudio & Bluetooth** (`hardware.media_bt` / `hardware audio`) e **VPN & Wi-Fi** (`network.vpn_wifi` / `rede vpn`).
- **Spatial Web Shell & Concept Desktop v1.3:**
  - Modal **Web Onix Office Pro** integrado ao Dock (`OFFICE`) e Rail com avaliador de fórmulas Calc ao vivo e Pivot instantâneo.
  - Controles de *SBOM Assinado*, *Isolamento de Kernel*, *Áudio & Bluetooth* e *VPN & Wi-Fi* integrados ao Desktop (`SEC`, `MON`, Spotlight) e à Web Shell (`Ctrl+K`).

## [1.2.0] — Release Completo Multi-Camadas (11 Agentes)
### Adicionado
- **VaultAgent (`cofre status|listar|selar|abrir`):** 11o agente fechado expondo o cofre criptográfico PBKDF2 + Encrypt-then-MAC com confirmação `s/N`, bloqueio por RBAC/domínio (`viewer`/`auditor`/`untrusted`) e redação automática de credenciais no histórico do `PromptEngine`.
- **Templates Enterprise no PromptEngine:** `@diagnostico-enterprise` e `@office-benchmark`; atalhos `/doctor`, `/siem` e `/vault` no Console REPL.
- **Onix Desktop Concept OS v1.2:** integração direta de *System Doctor* (`Ctrl+Shift+D`), *SIEM CEF*, *Snapshot NixOS* e *Cofre Criptográfico* no Centro de Segurança, Control Center e Spotlight; exibição do papel RBAC nas Configurações.
- **Onix Office Suite v1.2:** barra de fórmulas rápidas em 1 clique no Calc, botões *Checklist* e *Tabela* no Writer, e reordenação *Subir/Descer* de slides no Impress.
- **Web Spatial Shell v1.2:** seletor ao vivo de **Papel RBAC (`ROLE: OPERATOR|AUDITOR|VIEWER|ADMIN`)** na Dynamic Island junto ao domínio, propagado para `server.mjs`, com botões rápidos `DOC`, `CEF` e `VAULT` no Dock.

## [1.1.0] — Release Profissional / Enterprise
### Adicionado
- **RBAC Zero-Trust (`--role viewer|auditor|operator|admin`):** defesa em profundidade combinada com os domínios de segurança (`--domain work|vault|untrusted|soc`).
- **Cofre Criptográfico Local (`onixos/security/vault.py`):** 100% Python stdlib com PBKDF2-HMAC-SHA256 (310k iterações), stream CTR-SHA256 e autenticação Encrypt-then-MAC (HMAC-SHA256 em tempo constante).
- **Exportação SIEM CEF (`auditoria siem` / `defense.siem_export`):** compatível com Splunk, Microsoft Sentinel, QRadar e Wazuh.
- **System Doctor (`--doctor` / `sistema doctor`):** diagnóstico automatizado de prontidão, segurança, FFI nativo, cofre e Onix Office.
- **Empacotamento & Engenharia Profissional:** `pyproject.toml`, `onixos/__main__.py` (`python -m onixos`), `Makefile`, pipeline CI/CD GitHub Actions (`.github/workflows/ci.yml`), suíte `tests/test_enterprise.py`, `SECURITY.md`, `CHANGELOG.md` e `LICENSE`.
- **Onix OS Concept Layout & Spatial Web Shell:** temas `Aether Concept` e `Titanium Neo`, Dynamic Island, Control Center (`CC`), anéis radiais de telemetria, Command Palette (`Ctrl+K`) e Dock em cápsula.
- **Onix Office Concept Suite v1.1:** fórmulas avançadas (`SOMASE`, `CONTSE`, `PROCV`, `PROCX`, `SEERRO`, `MEDIANA`, `DESVPAD`, `E`/`OU`/`NAO`), formatação condicional, ordenação `A-Z`/`Z-A`, tradução OpenXML `_xlfn.XLOOKUP`/`CONCATENATE` e planilha comparativa dos 10 melhores SOs do mundo.
- **Instalador WSL2 / WSLg v2.2.0:** Clean-Upgrade automático (remove versão antiga com backup de `/etc/onix`), início direto (`--autostart desktop|console|off`), `onix-autostart` e menu interativo em `InstallOnixWSL.bat`.

## [1.0.0] — Fundação Zero-Trust
- Arquitetura completa de 10 agentes fechados, `Router` com `AgentSupervisor` (Circuit Breaker) e `EventBus`.
- Ponte poliglota nativa FFI (C11 Seccomp-BPF + Landlock, Rust crypto, C# Windows Guard).
- Instalador bare-metal Linux com LUKS2, UEFI Secure Boot, TPM 2.0, ZRAM e Disk Creator portável.
