# Análise Competitiva de Mercado & Roadmap de Aprimoramentos — Onix OS v1.2.0 & Onix Office Suite

Documento técnico-estratégico comparando o **Onix OS v1.2.0** com os principais sistemas operacionais do mercado e o **Onix Office Concept Suite v1.2** com as principais suítes de escritório do mercado, seguido de um plano priorizado (**P0 → P3**) de aprimoramentos necessários.

---

## Parte 1 — Onix OS v1.2.0 vs. Sistemas Operacionais do Mercado

### 1.1 Matriz Comparativa Global

| Critério | **Onix OS v1.2** | **Windows 11** | **macOS Sequoia** | **Ubuntu / Debian** | **Fedora Silverblue / NixOS** | **Qubes OS** | **OpenBSD / FreeBSD** | **ChromeOS / GrapheneOS** |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **Arquitetura Base** | Camada Zero-Trust sobre Linux/WSL2/Win | Kernel NT proprietário | Kernel XNU (Darwin) | Kernel Linux monolítico | Linux imutável / declarativo | Xen Hypervisor (VMs isoladas) | Kernel BSD auditado | Linux verificado / AOSP |
| **Governança de IA Nativa** | **Líder** (11 agentes fechados, `s/N`, RBAC, SHA-256) | Copilot integrado (sem deny-by-default) | Apple Intelligence (TCC) | Via terceiros | Via terceiros | Nenhuma (manual) | Nenhuma | Gemini/isolado |
| **Isolamento & Sandbox** | C11 Seccomp-BPF + Landlock + Domínios + File Jail | VBS / HVCI / Defender | SIP + App Sandbox + TCC | AppArmor / SELinux / Flatpak | Flatpak + OSTree / Nix Store | **Referência** (Xen VM por domínio) | **Referência** (`pledge`/`unveil`, Jails) | **Referência** (dm-verity, hardened_malloc) |
| **Imutabilidade & Rollback** | Snapshot NixOS SHA-256 + `onix-rollback` (WSL) | Restauração parcial | Signed System Volume (SSV) | Snapshot via Btrfs/Timeshift | **Referência** (atômico total) | Templates imutáveis | ZFS Boot Environments (FreeBSD) | A/B Verified Boot |
| **Auditoria Criptográfica** | **Nativa** (SHA-256 encadeado + SIEM CEF + FIM + Canários) | Event Log (sem hash chain nativa) | Unified Logging | `auditd` (configuração manual) | `auditd` / geração declarativa | Logs por qube | OpenBSM / `auditd` | Logs restritos |
| **Compositor Gráfico & GPU** | `tkinter` Concept HUD + Web Spatial Shell (sem GPU 3D) | **DWM (DirectX 12)** | **WindowServer (Metal)** | **Wayland / Mutter / KWin** | Wayland nativo | GUI Domain isolado | Xorg / Wayland | Aura / SurfaceFlinger |
| **Ecossistema de Apps & Drivers** | CLI/Python/WSL + apps Linux via base Debian | **Maior do mundo** (Win32/DirectX) | Excelente (criativo/dev) | Excelente (APT/Flatpak/Snap) | Muito bom (Flatpak/Nixpkgs) | Bom (Fedora/Debian VMs) | Bom (servidores/rede) | Web/Android |
| **Criptografia de Disco & Boot** | LUKS2 + Secure Boot + TPM2 (no instalador bare-metal) | BitLocker + TPM2 + Secure Boot | FileVault + Secure Enclave | LUKS2 opcional | LUKS2 + TPM2 | LUKS + Anti-Evil-Maid | softraid / GELI | FBE + Hardware Keystore |
| **Dependências Externas** | **Zero** (Python stdlib + C11 + Rust + C# + Node) | Ecossistema gigante | Ecossistema integrado | Milhares de pacotes | Milhares de pacotes | Alto uso de RAM (16+ GB) | Base enxuta | Base enxuta |

### 1.2 Onde o Onix OS já se destaca
- **Governança de IA Zero-Trust:** nenhum SO mainstream separa estruturalmente *Decisão de IA* vs. *Execução em Agentes Fechados* com **RBAC + Domínios + Confirmação Humana `s/N` + Cadeia SHA-256 + SIEM CEF**.
- **Auditabilidade e leveza:** 100% auditável, zero dependências externas no núcleo, instalador bare-metal com LUKS2/Secure Boot e instalador WSL2/WSLg com Clean-Upgrade e `onix-rollback`.
- **Defesa ativa embutida:** FIM SHA-256, scanner de segredos, análise de entropia, canários anti-espionagem, Prompt Shield anti-Trojan-Source e cofre local PBKDF2 + Encrypt-then-MAC.

### 1.3 Gaps Críticos vs. SOs de Mercado (Lista Priorizada de Aprimoramentos)

#### P0 — Crítico (para operar como SO real de produção)
1. **Compositor Gráfico Nativo com Aceleração GPU (Wayland / wlroots / Rust ou GTK4/Qt6):**
   - *Gap atual:* o Desktop atual roda sobre `tkinter` (sem transparência real de compositor, sem Wayland/X11 window management de apps externos como Chrome/VS Code, sem aceleração GPU/60fps).
   - *Aprimoramento:* evoluir o shell desktop para um **compositor Wayland leve** (ex.: baseado em `smithay` em Rust ou `wlroots` em C) ou shell GTK4/Layer-Shell que gerencie janelas reais do Linux (navegador, VS Code, LibreOffice) com bordas coloridas por **Domínio de Segurança** (como o Qubes OS faz!).
2. **Isolamento Real por Domínio no Kernel (Namespaces + cgroups v2 + Bubblewrap/MicroVM):**
   - *Gap atual:* hoje os domínios (`work`, `vault`, `untrusted`, `soc`) restringem verbos no `PermissionPolicy`, mas não isolam processos externos em namespaces de rede/PID/mount próprios.
   - *Aprimoramento:* executar processos por domínio dentro de **Linux Namespaces + cgroups v2 + seccomp-bpf + Landlock + rede isolada** (ou microVMs Firecracker/QEMU para o domínio `untrusted`).
3. **Sistema Raiz Imutável A/B com Verified Boot (`dm-verity` / OSTree / Btrfs Snapshots):**
   - *Gap atual:* o instalador bare-metal usa `ext4` mutável e o rollback existe apenas no WSL2 (`/opt/onixos`).
   - *Aprimoramento:* adotar partição raiz Btrfs/OSTree read-only com partições A/B e rollback no GRUB, nos moldes do **Fedora Silverblue** e **macOS SSV**.
4. **Criptografia de Cofre com Primitivas AEAD Certificadas (AES-256-GCM / ChaCha20-Poly1305 + Argon2id):**
   - *Gap atual:* o cofre stdlib usa PBKDF2-HMAC-SHA256 + CTR-SHA256 + Encrypt-then-MAC (bom para stdlib, porém sem aceleração AES-NI e sem Argon2id resistente a GPU/ASIC).
   - *Aprimoramento:* mover a criptografia do cofre para o módulo nativo **Rust (`onix-crypto-rust`)** usando **Argon2id + AES-256-GCM / XChaCha20-Poly1305** + zeragem segura de memória (`zeroize` + `mlock`), mantendo o stdlib apenas como fallback.

#### P1 — Alto Impacto (Experiência de Sistema Completo)
5. **Gerenciador de Pacotes & Loja de Apps Sandbox (Flatpak / OCI / AppArmor automático):**
   - Instalar e atualizar apps de terceiros com permissões granulares estilo **macOS TCC / Flatseal** (câmera, microfone, rede, pastas) supervisionadas pelo Onix OS.
6. **Subsistema Completo de Rede, Áudio, Bluetooth e Energia:**
   - Integração nativa com **NetworkManager** (Wi-Fi, VPN WireGuard/Tailscale em 1 clique, DNS-over-HTTPS/TLS), **PipeWire** (mixer de áudio), **BlueZ** (Bluetooth) e **UPower** (perfis de bateria/térmica) direto no **Control Center (`CC`)**.
7. **Integração de IA Local Real (LLM On-Device com Privacidade Total):**
   - Conector pronto em `integrations/` para **Ollama / llama.cpp / vLLM local** + suporte a API remota com saída estrita em JSON Schema (`Intent`/`Action`), mantendo 100% da política Zero-Trust no `Router`.
8. **Assinatura Criptográfica de Releases & Binários (Ed25519 / Sigstore / SBOM):**
   - Assinar o `onix-disk-creator.pyz`, pacotes, `libonix_sandbox.so` e snapshots com chave **Ed25519** verificada no boot e no `onix-update`.

#### P2 — Maturidade Corporativa & DevOps
9. **Gerenciamento Multi-Usuário Real & Sessões PAM/Polkit:**
   - Mapear papéis RBAC (`viewer`, `auditor`, `operator`, `admin`) diretamente a grupos UNIX/PAM e tokens FIDO2/YubiKey para aprovar ações `s/N` sensíveis.
10. **Telemetria em Tempo Real via eBPF & Alertas SOC:**
    - Substituir polling de `/proc` por coletores **eBPF** de baixo overhead (execução de processos, conexões outbound suspeitas, acesso a arquivos canário em tempo real) + envio nativo Syslog TLS / OpenTelemetry.
11. **ISO Live Bootável Oficial (UEFI + BIOS) com Instalador Gráfico:**
    - Gerar automaticamente em CI uma **ISO Live** bootável do Onix OS para testar em pendrive/VM sem precisar de Linux prévio, incluindo wizard gráfico no instalador.

#### P3 — Experiência & Ecossistema
12. **Acessibilidade (WCAG / Leitor de Tela Orca / Alto Contraste) & Internacionalização (i18n PT-BR / EN / ES).**
13. **Sincronização Criptografada End-to-End (E2EE)** de configurações, cofre e snapshots entre múltiplas máquinas Onix OS.

---

## Parte 2 — Onix Office Concept Suite v1.2 vs. Suítes Office do Mercado

### 2.1 Matriz Comparativa Global

| Critério | **Onix Office v1.2** | **Microsoft 365** | **Google Workspace** | **LibreOffice** | **ONLYOFFICE** | **Apple iWork** |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **Privacidade & Offline Zero-Trust** | **Referência** (100% offline, File Jail, `s/N`, SHA-256, domínio `untrusted` RO) | Telemetria/nuvem padrão | 100% nuvem (Google) | **Excelente** (offline open-source) | Bom (self-hosted/desktop) | Bom (iCloud opcional) |
| **Processador de Texto (Writer)** | Markdown/rich básico + export `.docx`/`.html` + tabela/checklist | **Referência** (Word: estilos, revisão, comentários, sumário, mala direta) | Excelente (colaboração real-time) | Muito completo (Writer + ODT/DOCX) | Excelente fidelidade OOXML | Excelente design visual (Pages) |
| **Planilhas (Calc) — Fórmulas** | ~30 funções (PT/EN: `SOMA`, `SOMASE`, `CONTSE`, `PROCV`, `PROCX`, `SEERRO`, `MEDIANA`, `DESVPAD`) | **Referência** (500+ funções, LAMBDA, Power Query, Pivot Tables, VBA/Python) | 450+ funções, QUERY, Apps Script | 500+ funções, Tabelas Dinâmicas | 450+ funções, Pivot Tables | ~250 funções, tabelas visuais |
| **Planilhas — Escala & Visual** | Grade 18×8 (fixa), formatação condicional básica, gráficos Colunas/Barras | **1M+ linhas × 16k colunas**, Pivot, Sparklines, 30+ tipos de gráfico | 10M células, gráficos interativos | 1M+ linhas, gráficos avançados | 1M+ linhas, gráficos OOXML | Tabelas múltiplas por aba |
| **Apresentações (Slides)** | Layouts `cover`/`bullets`, 4 temas, F5 tela cheia, export `.html` | **Referência** (PowerPoint: animações, Morph, vídeos, SmartArt, `.pptx`) | Excelente colaboração + `.pptx` | Completo (Impress + `.pptx`) | Excelente fidelidade `.pptx` | **Referência visual** (Keynote) |
| **Leitura de `.docx` / `.xlsx` / `.pptx`** | **Apenas exportação** (lê `.onixdoc`, `.onixsheet`, `.csv`, `.md`) | **Nativo 100%** | Importação excelente | Muito boa (OOXML + ODF) | **Nativo OOXML** | Boa importação |
| **Exportação PDF Nativa** | Ainda não (via HTML/print) | Nativo (PDF/A) | Nativo | Nativo (PDF/A assinado) | Nativo | Nativo |
| **Colaboração em Tempo Real** | Não (foco local/offline) | **Excelente** (coautoria) | **Referência** | Via Collabora Online | **Excelente** | Excelente (iCloud) |
| **Peso & Dependências** | **< 2.000 linhas Python stdlib** (instantâneo) | 4+ GB (pago) | Navegador | ~1 GB | ~800 MB | ~1.5 GB (só Apple) |

### 2.2 Gaps Críticos do Onix Office Suite (Lista Priorizada de Aprimoramentos)

#### P0 — Crítico (Compatibilidade Real de Mercado)
1. **Leitura/Importação Real de `.docx`, `.xlsx` e `.pptx` (Round-Trip OOXML):**
   - *Gap atual:* o Onix Office exporta `.docx` e `.xlsx` válidos, mas ainda **não abre** arquivos `.docx`, `.xlsx` ou `.pptx` criados no Microsoft Office/Google Docs.
   - *Aprimoramento:* implementar parser stdlib (`zipfile` + `xml.etree.ElementTree`) para abrir `.docx`, `.xlsx` (incluindo `sharedStrings.xml`, fórmulas e múltiplas abas) e `.pptx` com preservação de conteúdo.
2. **Grade Virtual Escalável + Multi-Abas (`Sheets`) + Scroll no Onix Calc:**
   - *Gap atual:* a grade visual atual tem tamanho fixo **18×8** (sem scroll infinito, sem múltiplas abas, sem redimensionar largura de colunas, sem editar direto na célula com duplo clique).
   - *Aprimoramento:* implementar viewport virtualizado (`1000+ linhas × 52 colunas` com scroll fluido), **múltiplas abas (`Planilha1`, `Planilha2`, `+`)**, edição inline na célula (duplo clique / `F2` / setas / `Tab`), seleção de intervalos com mouse (`A1:D10`), congelar painéis (`Freeze Row 1`) e largura ajustável de colunas.
3. **Exportação PDF Nativa & Assinatura Digital SHA-256/Ed25519:**
   - Gerar arquivos **`.pdf`** diretamente (Writer, Calc e Slides) sem depender de navegador, com selo de integridade criptográfica opcional no rodapé.
4. **Exportação Real `.pptx` (OpenXML PowerPoint) no Onix Slides:**
   - Além do slideshow `.html` interativo, gerar `.pptx` nativo compatível com PowerPoint, LibreOffice Impress e Google Slides.

#### P1 — Produtividade Profissional (Nível Excel / Word / PowerPoint)
5. **Onix Calc — Motor Analítico Avançado:**
   - **Novas funções essenciais:** `INDICE`/`INDEX`, `CORRESP`/`MATCH`, `SOMASES`/`SUMIFS`, `CONTSES`/`COUNTIFS`, `SE.CONJUNTO`/`IFS`, `TEXTO`, `DATA`, `DIAS`, `PROCH`, `UNICO`/`UNIQUE`, `FILTRO`/`FILTER`, `CLASSIFICAR`/`SORT`.
   - **Tabela Dinâmica (Pivot Table)** simplificada + **Filtros por coluna (AutoFiltro)** + **Validação de Dados (dropdowns na célula)** + **Undo/Redo (`Ctrl+Z`/`Ctrl+Y`)** na planilha.
   - **Mais tipos de gráfico:** Linha (séries temporais), Pizza/Rosca, Dispersão e Área, com exportação para PNG/SVG.
   - **Formatação de célula:** Moeda (`R$`), Percentual (`%`), Data, casas decimais, alinhamento e regras customizadas de formatação condicional.
6. **Onix Writer — Editor Rich-Text Real (WYSIWYG):**
   - Imagens embutidas, tabelas editáveis visualmente, cabeçalho/rodapé com numeração de página, sumário automático (`H1`/`H2`/`H3`), comentários/revisão (Track Changes), corretor ortográfico PT-BR offline e contagem/exportação em estilo página A4 real.
7. **Onix Slides — Editor Visual Completo:**
   - Suporte a imagens, formas geométricas, gráficos vinculados do Onix Calc, notas do apresentador (*Presenter View*), mais layouts (2 colunas, comparação, KPI grande, imagem + texto) e transições suaves.

#### P2 — Diferenciais Exclusivos do Onix Office (IA Zero-Trust)
8. **Assistente de IA Zero-Trust embutido no Office (`Ctrl+J`):**
   - No **Writer:** resumir, revisar gramática, gerar relatório a partir de dados do sistema (`relatorio`, `sistema doctor`).
   - No **Calc:** gerar fórmulas a partir de português natural (*"calcule a média dos SOs nível ELITE"* → `=SOMASE(...)/CONTSE(...)`), detectar anomalias e explicar erros `#DIV/0!`/`#REF!`.
   - No **Slides:** gerar apresentação executiva automática a partir de um `.onixdoc` ou `.onixsheet` — sempre offline ou sob confirmação `s/N`.
9. **Documentos Criptografados Nativos (`.onixdoc.enc` / `.onixsheet.enc`):**
   - Salvar documentos e planilhas sensíveis diretamente cifrados pelo **SecretVault (Encrypt-then-MAC / AES-GCM)** com proteção por senha em 1 clique — algo que nenhuma suíte mainstream faz com trilha SHA-256 auditável.

#### P3 — Colaboração & Ecossistema
10. **Colaboração P2P / LAN Criptografada (CRDT sobre WebSocket Local)** para edição simultânea em rede corporativa privada sem depender de nuvem de terceiros.
11. **Interface Web Completa do Onix Office** integrada ao **Web Spatial Shell** (para editar Writer/Calc/Slides direto no navegador em sessões remotas sem WSLg).

---

## Parte 3 — Roteiro Sugerido de Execução (Próximas Releases)

| Fase | Foco | Entregas-Chave |
| :--- | :--- | :--- |
| **v1.3 (Curto Prazo — Alta Entrega)** | **Onix Office Pro** | Leitor real `.docx`/`.xlsx`, Calc virtualizado com múltiplas abas + edição inline + `Ctrl+Z` + filtros + gráfico de Linha/Pizza + `.pptx` nativo + criptografia de documentos via Vault. |
| **v1.4 (Curto/Médio Prazo)** | **Kernel & Isolamento Real** | Isolamento por domínio com Linux Namespaces + `cgroups v2` + rede isolada; cofre criptográfico no motor **Rust (Argon2id + AES-256-GCM)**; conector LLM local (Ollama/llama.cpp). |
| **v1.5 (Médio Prazo)** | **SO Completo & Distribuição** | Integração NetworkManager/PipeWire/Bluetooth no Control Center; Flatpak/AppArmor Store; assinatura Ed25519 + ISO Live bootável gerada em CI. |
| **v2.0 (Longo Prazo — Flagship)** | **Compositor Nativo & Imutabilidade** | Compositor Wayland acelerado por GPU (bordas por domínio estilo Qubes + estética Aether Concept) + sistema raiz imutável A/B (Btrfs/OSTree) + telemetria eBPF. |
