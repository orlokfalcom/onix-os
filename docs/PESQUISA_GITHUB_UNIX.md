# Pesquisa de Sistemas Operacionais de Base Unix no GitHub — Adoção no Onix OS v2.4.0

Levantamento técnico de **10 projetos reais de base Unix/BSD/Plan 9/illumos no GitHub** e os recursos arquiteturais concretos incorporados ao **Onix OS v2.4.0**.

## 1. Matriz Comparativa dos Projetos Unix Pesquisados

| Projeto (GitHub) | Linhagem Unix | Diferenciais Arquiteturais Principais | Padrão Incorporado no Onix OS v2.4.0 |
| :--- | :--- | :--- | :--- |
| **`openbsd/src`** | 4.4BSD / OpenBSD | `pledge(2)` (restrição monotônica de syscalls), `unveil(2)` (visibilidade granular de caminhos), `privsep`, W^X, KARL | **Motor `PledgeUnveilGuard`** (`onixos/security/unix_pledge.py`) com redução monotônica de promessas e `unveil.lock()` |
| **`freebsd/freebsd-src`** | 4.4BSD / FreeBSD | **Capsicum** (capability mode sem namespace global), **Jails**, **ZFS Boot Environments**, **DTrace** | Perfis Capsicum/Pledge por domínio + detecção nativa BSD/ZFS/Jails (`unix`) + sondas DTrace |
| **`NetBSD/src`** | 4.4BSD / NetBSD | **Veriexec** (assinatura/hash criptográfico verificado antes da execução), **Rump Kernels** | **Motor `VeriexecEngine`** (`onixos/security/veriexec.py`) com níveis `IDS_ONLY`/`IPS`/`LOCKDOWN` e verificação SHA-256 |
| **`DragonFlyBSD/DragonFlyBSD`** | BSD (fork FreeBSD) | **HAMMER2** (CoW, snapshots instantâneos, dedup zero-copy, histórico por bloco), **LWKT** | Auditoria de filesystems CoW/Snapshot (`ZFS`/`HAMMER2`/`Btrfs`) e gerações verificadas |
| **`illumos/illumos-gate`** | SVR4 / OpenSolaris | **SMF** (Service Management Facility com FMRIs, grafo de dependências e auto-cura), **Zones**, **DTrace** | **Grafo `ServiceGraphManager` SMF** (`onixos/core/smf_reincarnator.py`) + **`DTraceProbeEngine`** (`onixos/core/dtrace_probes.py`) |
| **`TritonDataCenter/smartos-live`** | illumos / Hypervisor | Boot 100% em RAM imutável + isolamento por **Zones** + ZFS nativo | Alinhado à arquitetura A/B + domínios isolados e `Containerfile.bootc` |
| **`openzfs/zfs`** | OpenZFS (Solaris/BSD/Linux) | Copy-on-Write transacional, checksums auto-reparadores (scrub), Boot Environments (`zroot/ROOT`) | Auditoria de integridade CoW/ZFS + Boot Environments no comando `unix` e `imutabilidade` |
| **`apple-oss-distributions/xnu`** | Mach + FreeBSD (Darwin) | **Mach Ports**, **Seatbelt (MACF)**, **Signed System Volume (SSV)** selado criptograficamente | Verificação criptográfica estilo SSV/Veriexec + permissões TCC granulares |
| **`Stichting-MINIX-Research-Foundation/minix`** | Microkernel Unix (MINIX 3) | **Reincarnation Server** — monitora e reinicia drivers/servidores falhos sem derrubar o SO | **Reincarnation Server** integrado ao `ServiceGraphManager` com auto-cura e contador de reincarnações |
| **`Plan 9 / 9front`** | Sucessor Bell Labs Unix | **Protocolo 9P ("Everything is a File")** e namespaces privados por processo | **VFS Virtual 9P `/onix/*`** (`onixos/core/plan9_vfs.py`) expondo estado do SO como arquivos virtuais (`9p`) |

## 2. Comandos e Verbos Adicionados na v2.4.0

- **`pledge` / `unveil`** (`defense.pledge_status`): auditoria e demonstração ao vivo de `pledge(2)` (promessas monotônicas) + `unveil(2)` com trava irreversível `lock()`.
- **`veriexec`** (`defense.veriexec_audit`): verificação criptográfica SHA-256 estilo NetBSD Veriexec / Darwin SSV sobre os módulos do núcleo Onix OS.
- **`smf` / `svcs` / `reincarnator`** (`system.smf_status`): tabela de serviços FMRI (`svc:/onix/*`), grafo de dependências e auto-cura estilo Solaris SMF + MINIX 3 Reincarnation Server.
- **`9p [caminho]`** (`files.plan9_read`): navegação estilo Plan 9 sobre `/onix` (`/onix/version`, `/onix/domain`, `/onix/role`, `/onix/agents`, `/onix/mem`, `/onix/disk`, `/onix/audit/status`, `/onix/smf/status`, `/onix/tcb`).
- **`dtrace`** (`system.dtrace_summary`): estatísticas dinâmicas de sondas (`provider:module:func:name`) e histograma log2 `quantize()` estilo DTrace (illumos/FreeBSD).
- **`unix` / `bsd`** (`system.unix_audit`): inventário de compatibilidade Unix/POSIX/BSD/Darwin/Solaris (kernel, filesystems CoW ZFS/HAMMER2/Btrfs, sandboxes `pledge`/`capsicum`/`landlock`, firewalls `pf`/`nftables`).
