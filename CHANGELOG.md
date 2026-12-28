# Changelog — Onix OS

Todas as mudanças relevantes deste projeto seguem [Semantic Versioning](https://semver.org/).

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
