# Threat Model — Onix OS v4.1 (Metodologia STRIDE)

Este documento define o modelo formal de ameaças do **Onix OS**, suas fronteiras de confiança, controles implementados e **limitações conhecidas declaradas com transparência**.

## 1. Ativos Protegidos
1. **Trilha de Auditoria (`audit.jsonl`)**: cadeia hash SHA-256 anti-adulteração protegida por `InterProcessFileLock` (`fcntl.flock` / `msvcrt.locking`).
2. **Cofre Criptográfico (`vault.json`) e Pacotes Sync/SOPS**: segredos de usuário cifrados em modo Encrypt-then-MAC.
3. **Filesystem do Host**: protegido por **File Jail** (`check_file_jail` com `os.path.realpath` + `os.path.commonpath`) e `Landlock LSM` no Linux quando compilado (`libonix_sandbox.so`).
4. **Integridade de Código & SBOM**: verificação `VeriexecEngine` (SHA-256) e assinatura assimétrica **Ed25519 (RFC 8032)**.
5. **Gateway Local Spatial Web Shell (`127.0.0.1:8787`)**: interface HTTP loopback-only com token efêmero de 192 bits.

## 2. Fronteiras de Confiança (Trust Boundaries)
- **TB-1 (Entrada do Usuário / Linguagem Natural -> `OnixCore` / Cérebro 16D):** toda entrada livre é considerada *não confiável* e passa por Ciber-Imunidade D8 (`scan_d8_cyber_immunity`) antes do roteamento. O cérebro apenas produz `Intent`/`Action`; nunca executa comandos diretamente.
- **TB-2 (`Intent`/`Action` -> `Router` Zero-Trust):** fronteira central de política. Aplica `PermissionPolicy` (RBAC + Domínio + verbos negados + confirmação `s/N`), `PledgeUnveilGuard`, `CapabilityBroker` (seL4 `_cap_token`), `AgentSupervisor` (Circuit Breaker) e `AuditLog`.
- **TB-3 (Parsers de Arquivos Externos — OOXML `.docx`/`.xlsx`/`.pptx`, JSON, Ignition):** protegidos contra **Zip Bomb** (`<= 20 MB`, `<= 200` entradas), **Zip Slip** (`..` bloqueado), **XXE** (`<!DOCTYPE`/`<!ENTITY` rejeitados) e **zero `eval()`/`exec()`/`pickle`**.
- **TB-4 (Navegador Local -> `web-dashboard/server.mjs`):** validado por `Host` estrito (anti-DNS-rebinding), token `X-Onix-Token` com `crypto.timingSafeEqual`, CSP estrito, `X-Frame-Options: DENY` e `execFile` sem shell.

## 3. Matriz STRIDE

| Categoria | Ameaça Concreta | Mitigação Implementada | Status |
| :--- | :--- | :--- | :--- |
| **Spoofing** | Chamadas não autenticadas ao Web Dashboard ou forjamento de capabilities | Token 192-bit timing-safe + HMAC-SHA256 em `CapabilityBroker` + Ed25519 em SBOM/Frota/Atestação | Mitigado |
| **Tampering** | Adulteração da trilha de auditoria, race condition concorrente ou corrupção OOXML | Cadeia SHA-256 + `InterProcessFileLock` + `VeriexecEngine` + escrita atômica (`mkstemp` + `os.replace`) | Mitigado |
| **Repudiation** | Execução silenciosa de ações destrutivas ou ocultação de falhas | Confirmação humana `s/N` obrigatória + `AuditLog` encadeado + `OnixStructuredLogger` com redação | Mitigado |
| **Information Disclosure** | Vazamento de chaves/senhas em logs, histórico ou escape do File Jail | `redact_secrets()`, bloqueio de comandos `senha` no histórico, `check_file_jail` anti-symlink | Mitigado |
| **Denial of Service** | Zip Bomb em `.docx`/`.xlsx`/`.pptx`, recursão infinita no Calc ou agente travado | Limites OOXML (`20 MB`/`200` entradas), detector `#CIRC!` no Calc, `AgentSupervisor` + `SMF/MINIX` | Mitigado |
| **Elevation of Privilege** | Prompt injection forçando `delete`/`shutdown` ou ampliando `pledge`/`caps` | Verbos proibidos imutáveis + restrição estritamente monotônica em `pledge(2)` e `CapabilityBroker` | Mitigado |

## 4. Transparência Arquitetural & Limitações Conhecidas
Para total rigor técnico em auditorias externas:
1. **Isolamento de Kernel vs. Userspace:** no Linux com `libonix_sandbox.so` compilado, `Seccomp-BPF`, `Landlock`, `PR_SET_NO_NEW_PRIVS` e `RLimits` são aplicados no kernel real. Os motores `PledgeUnveilGuard`, `CapabilityBroker`, `ServiceGraphManager` e `Plan9VirtualFS` operam em **userspace Python** para portabilidade universal multi-SO; código Python malicioso executado *dentro* do mesmo interpretador não é isolado por esses objetos em RAM (para isolamento forte de processo, use `bwrap`/MicroVM ou subprocesso dedicado).
2. **Criptografia Portable vs. Certificada (FIPS/NIST):** a criptografia em Python stdlib (`vault.py` e `ONIX-AGE-V1`) implementa Encrypt-then-MAC (PBKDF2-HMAC-SHA256) para zero dependências externas, mas strings/bytes em Python permanecem na memória gerenciada pelo GC. Para ambientes regulados/FIPS, recomenda-se usar a camada nativa Rust (`onix_secure_zero`) / OpenSSL AES-256-GCM / Argon2id e HSM/TPM 2.0.
3. **Cérebro Onix IA 16D:** o motor embutido em `onixos/brain/` é um **sistema híbrido simbólico-vetorial determinístico** (NER + IDF-cosseno + BM25 + AST + SQLite + matriz de 16 domínios com plasticidade Hebbiana), projetado para latência `< 1 ms` offline — não substitui um LLM transformer neural denso (disponível opcionalmente via `Ollama` / `llama.cpp`).
