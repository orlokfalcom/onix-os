# Onix OS

Base de um sistema operacional orientado a IA com foco em **segurança defensiva,
auditoria local e administração controlada**. O usuário fala em linguagem natural,
um **núcleo de IA plugável** interpreta e **agentes** executam ações reais no sistema
operacional — sempre sob uma **política central de permissões** e uma **trilha de
auditoria encadeada por SHA-256**.

Hoje roda com um núcleo provisório (`stub`, parser determinístico em português).
Quando `integrations/onix_core.py` existir, o núcleo real **Onix** assume sem alterar
nenhuma outra linha do sistema.

- Python 3.10+ puro (somente biblioteca padrão, zero dependências)
- Windows, Linux e macOS

## Como rodar

```bash
python main.py                                   # console interativo
python main.py --exec "sistema"                  # executa um comando e sai
python main.py --exec "hardening"                # avalia postura defensiva local
python main.py --exec "abrir notepad" --dry-run  # mostra o plano sem executar
python main.py --selftest                        # bateria de testes (exit 0 = OK)
```

## Gerador de Disco de Instalação (`Onix Disk Creator`)

- **Interface gráfica (Windows — duplo clique):** execute `OnixDiskCreator.bat` (ou `python onix-disk-creator.pyz`).
- **Interface gráfica (Linux/macOS):** `./OnixDiskCreator.sh` (ou `python3 onix-disk-creator.pyz`).
- **Linha de comando (CLI):**
  ```bash
  python onix-disk-creator.pyz --output dist/onix-install-disk --zip dist/onix-install-disk.zip --profile dual-boot --blue-team
  python onix-disk-creator.pyz --verify dist/onix-install-disk
  ```

## Comandos do núcleo stub

### Sistema e arquivos

| Entrada | O que faz | Action gerada |
|---|---|---|
| `abrir <app>` | Abre app da lista fechada | `apps.open {"app": ...}` |
| `listar [pasta]` | Lista pasta (padrão: atual) | `files.list {"path": ...}` |
| `ler <arquivo>` | Lê arquivo texto (até 4000 caracteres) | `files.read {"path": ...}` |
| `escrever <arquivo> : <conteudo>` | Grava arquivo (pede confirmação) | `files.write {"path", "content"}` |
| `criar pasta <nome>` | Cria pasta (pede confirmação) | `files.mkdir {"path": ...}` |
| `sistema` / `status` / `sysinfo` | SO, CPU, memória | `system.info {}` |
| `eco <texto>` | Repete o texto | — |

### Ferramentas nativas de defesa e auditoria (`DefenseAgent`)

| Entrada | O que faz | Action gerada |
|---|---|---|
| `fim baseline [pasta]` | Cria snapshot SHA-256 de integridade (pede confirmação) | `defense.fim_baseline` |
| `fim verificar [pasta]` | Detecta arquivos modificados, adicionados ou removidos | `defense.fim_verify` |
| `segredos [pasta]` | Escaneia código/texto local por credenciais expostas (saída redigida) | `defense.secret_scan` |
| `entropia [pasta]` | Calcula entropia de Shannon para sinalizar arquivos anômalos | `defense.entropy_scan` |
| `auditoria` / `auditoria verificar` | Verifica a cadeia SHA-256 anti-adulteração do log | `defense.audit_verify` |
| `auditoria log [n]` | Exibe os últimos `n` eventos da trilha de auditoria | `defense.audit_tail` |
| `hardening` / `postura` | Avalia postura defensiva local e gera pontuação + recomendações | `defense.hardening_check` |
| `simular <agente> <verbo>` | Simula decisão da política de permissões sem executar nada | `defense.policy_sim` |
| `senha <candidata>` | Avalia força e entropia de senha (nunca exibe nem grava a senha) | `defense.password_audit` |
| `hexdump <arquivo> [bytes]` | Visualizador hexadecimal somente leitura (até 1024 bytes) | `defense.hexdump` |
| `cabecalho <arquivo>` | Inspeção forense de magic bytes / cabeçalhos (ELF, PE, PDF, ZIP, PNG, etc.) | `defense.bin_header` |

### Base Linux/Debian, hardening e forense (`LinuxAgent`)

Inspirado nos princípios defensivos de distribuições Debian endurecidas (serviços de rede desativados por padrão, menor privilégio, privacidade e análise forense local):

| Entrada | O que faz | Action gerada |
|---|---|---|
| `linux info` | Identifica base Linux/Debian/WSL2 ou SO hospedeiro | `linux.distro_info` |
| `linux servicos` | Audita portas TCP em escuta local (sinaliza exposição fora de loopback) | `linux.services_audit` |
| `linux kernel` | Verifica parâmetros `sysctl` de endurecimento do kernel Linux | `linux.kernel_hardening` |
| `linux forense` | Gera snapshot forense local somente leitura em JSON | `linux.forensic_snapshot` |
| `linux privacidade` | Avalia menor privilégio, proxy e higiene local | `linux.privacy_check` |
| `linux recursos` | Disco, load average (`/proc/loadavg`) e uptime (`/proc/uptime`) | `linux.resources` |
| `linux systemd` | Consulta unidades `systemd` com falha (Linux) | `linux.systemd_check` |
| `linux compat` | Matriz de compatibilidade Linux/POSIX (`readline`, TTY, WSL2, container, `ufw`) | `linux.env_compat` |

### Prompts avançados (`PromptEngine`)

- **Modos de prompt:** `/mode <padrao|defesa|linux|conciso>` (ou `--mode` na CLI).
- **Templates multi-ação:** `@auditoria-completa`, `@triagem-pasta <pasta>`, `@saude-sistema`, `@snapshot-defensivo` (ou `/templates` e `/run <tpl> [arg]`).
- **Encadeamento seguro:** `sistema ; hardening ; linux compat` — cada ação continua passando pela `PermissionPolicy` e pela trilha `AuditLog`.
- **Variáveis de contexto:** `$PWD`, `$HOME`, `$USER`, `$OS`, `$HOST` (expansão determinística sem shell).
- **Histórico e Linux `readline`:** `/history [n]`, `!!`, `!n`, tab-completion nativo e histórico persistido em `~/.onix_history` (`chmod 600` em POSIX).
- **Pipe estilo Unix:** `echo "sistema ; linux compat" | python main.py --exec -`.

Blueprints prontos para Debian/WSL2/Container em `linux/`:
- `linux/sysctl-onix-hardening.conf` — endurecimento de kernel (ASLR, SYN cookies, `kptr_restrict`, `dmesg_restrict`, `rp_filter`).
- `linux/debian_hardening.sh` — script de preparação Debian (usuário dedicado sem root, desativação de serviços de rede desnecessários, UFW bloqueando entrada por padrão).
- `linux/Dockerfile` — container `debian:bookworm-slim` rodando como usuário não-root `onix` sem portas expostas.

Apps permitidos no Windows: `notepad`, `calc`, `explorer`, `cmd`, `paint`, `taskmgr`
(definidos em `onixos/config.py`).

## Comandos internos do console

| Comando | Função |
|---|---|
| `/help` | Ajuda |
| `/status` | Núcleo, nº de agentes, dry-run |
| `/agents` | Agentes e capabilities |
| `/core` | Núcleo de IA ativo |
| `/audit` | Integridade da trilha de auditoria |
| `/exit`, `/sair`, `/quit` | Sair (Ctrl+C / Ctrl+D também) |

## Integrar a Onix

Veja [integrations/README.md](integrations/README.md). Em resumo: copie
`integrations/onix_core_template.py` para `integrations/onix_core.py` e adapte `_ask_onix()`.

## Arquitetura

Veja [ARQUITETURA.md](ARQUITETURA.md).

## Roadmap

1. **Base defensiva** *(atual)* — núcleo plugável, agentes, permissões, auditoria SHA-256, FIM, scanner de segredos/entropia, hardening, selftest.
2. **Integrar a Onix** — núcleo de IA real via `integrations/onix_core.py`.
3. **Kiosk Linux / WSL2** — Onix OS como shell único de uma sessão Linux mínima.
4. **ISO própria** — distribuição inicializável com o Onix OS como interface principal.
