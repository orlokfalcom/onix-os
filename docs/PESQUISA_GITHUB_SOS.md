# Pesquisa de Sistemas Operacionais no GitHub & Aprimoramentos no Onix OS v2.3.0

Pesquisa técnica de **13 repositórios open-source de sistemas operacionais de referência no GitHub** e os padrões arquiteturais concretos incorporados diretamente no **Onix OS v2.3.0**.

---

## 1. Repositórios GitHub Pesquisados e Seus Diferenciais

| Repositório GitHub | Paradigma | Principal Inovação Arquitetural | Como Foi Incorporado no Onix OS v2.3.0 |
| :--- | :--- | :--- | :--- |
| **`seL4/seL4`** | Microkernel formalmente verificado | **Segurança baseada em Capabilities** com delegação atenuada e revogação instantânea | `onixos/security/capabilities.py` (`CapabilityBroker` com tokens assinados, atenuação, TTL e revogação) |
| **`flatcar/Flatcar`** | Linux imutável para clusters | **Ignition:** provisionamento declarativo e determinístico de primeiro boot via JSON | `onixos/core/ignition.py` (`onix-ignition/1.0`: valida e aplica domínio, RBAC, TCC, L7 e gera `gen-0001`) |
| **`haiku/haiku`** | Desktop responsivo (sucessor BeOS) | **BFS / OpenTracker:** busca ultrarrápida orientada a **metadados** (extensão, tamanho, SHA-256, tags) | `onixos/core/bfs_index.py` (`MetadataFileIndex` + `files.meta_query` / `buscar-meta`) |
| **`asterinas/asterinas`** | Framekernel Rust Linux-ABI | **TCB mínimo e mensurável:** isolar código unsafe/C em núcleo minúsculo e maximizar código memory-safe | `onixos/security/attestation.py` (`compute_tcb_metrics` / `tcb`: mede linhas memory-safe vs. C11 TCB) |
| **`GrapheneOS`** | Mobile Privacy/Security | **Atestação Criptográfica Remota (Auditor)** + `hardened_malloc` + toggles de sensores/USB | `onixos/security/attestation.py` (`generate_attestation_quote` assinado em **Ed25519** / `atestar`) |
| **`containers/bootc`** & **`ublue-os/bluefin`** | SO baseado em imagens OCI | **Atualizações atômicas via Containerfile/OCI** com `/usr` somente leitura e rollback limpo | `linux/Containerfile.bootc` (imagem OCI bootável imutável do Onix OS) + `immutable_root.sh` |
| **`siderolabs/talos`** | SO imutável sem SSH/shell | **Zero-SSH / API-driven** com autenticação forte e superfície mínima | API loopback autenticada `server.mjs` + `fleet_policy.py` assinado em Ed25519 |
| **`NixOS/nixpkgs`** | Declarativo funcional | **Gerações imutáveis reproduzíveis** com diff e rollback instantâneo | `GenerationStore` (`geracoes criar/diff/rollback`) + `state_snapshot` SHA-256 |
| **`QubesOS`** | Compartimentalização Xen | **Domínios de segurança isolados** com bordas coloridas por nível de confiança | Domínios `work`/`vault`/`untrusted`/`soc`/`gaming` + bordas visuais + `bwrap`/`unshare` |
| **`SerenityOS/serenity`** | UNIX desktop independente | **`pledge`/`unveil`** + suíte integrada coesa | C11 Seccomp-BPF + Landlock + File Jail + Onix Office Pro + 10 apps integrados |
| **`redox-os/redox`** & **`pop-os/cosmic-epoch`** | Ecossistema Rust + Wayland | **Memória segura em Rust** (`zeroize`, compositor Wayland isolado) | `native/onix-guard-rs` (`onix_secure_zero`, HMAC/SHA-256/entropia) + `native/onix-wayland` |

---

## 2. Novos Recursos Adicionados no Onix OS v2.3.0
1. **`CapabilityBroker` (estilo `seL4`):** emissão, delegação estritamente atenuada (nunca amplia privilégio), limite de uso (`max_uses`), expiração (`TTL`) e revogação instantânea de capabilities (`caps`).
2. **Motor `Ignition` (estilo `flatcar/Flatcar`):** provisionamento declarativo `onix-ignition/1.0` (`ignition`) validado por schema sem `eval`, configurando TCC, Firewall L7 e geração A/B atomicamente.
3. **Índice de Metadados `BFS/OpenTracker` (estilo `haiku/haiku`):** consulta estruturada de arquivos por extensão, faixa de tamanho, tipo e tags (`buscar-meta ext=py min_size=5000`).
4. **Métricas de TCB (estilo `asterinas/asterinas`) & Atestação Remota Ed25519 (estilo `GrapheneOS`):** comandos `tcb` e `atestar` gerando prova criptográfica assinada em Ed25519 do estado completo (SBOM + Auditoria SHA-256 + TCB).
5. **Blueprint `linux/Containerfile.bootc` (estilo `containers/bootc` + `ublue-os/bluefin`):** receita pronta para empacotar o Onix OS como imagem OCI bootável imutável.
