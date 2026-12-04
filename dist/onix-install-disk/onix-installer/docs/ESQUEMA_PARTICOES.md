# Esquema de Partições do Onix OS

O instalador cria uma tabela **GPT** (UEFI) com alinhamento de 1 MiB gerada de forma
determinística por `lib/sizing.sh` e aplicada via `sfdisk --wipe=always`.

## Ordem fixa das partições (perfil completo ≥ 36 GiB)

| # | Nome | Montagem | FS | Tamanho | Papel |
|---|---|---|---|---|---|
| 1 | `EFI` | `/boot/efi` | `vfat` (FAT32) | `512 MiB` fixo | Bootloader GRUB UEFI (`--removable`). |
| 2 | `SWAP` | `swap` | `swap` | `min(RAM, 4 GiB)` | Memória de troca controlada (pode ser omitida com `--no-swap`). |
| 3 | `ROOT` | `/` | `ext4` | `20 GiB` | Sistema Debian mínimo + `/opt/onixos` + serviços `systemd`. |
| 4 | `ONIX` | `/var/onix` | `ext4` | Todo o restante | **Memória persistente da Onix.** |

## Por que `/var/onix` é separada do `ROOT`?

`/var/onix` concentra o estado vivo, logs de primeiro boot (`/var/onix/state/`),
histórico, trilhas de auditoria e dados da Onix. Mantê-la em uma partição dedicada
permite **reinstalar ou atualizar o sistema base (`ROOT` + `EFI`) com `--preserve-onix`
sem nunca apagar a memória da Onix**.

## Escada de degradação automática (`lib/sizing.sh`)

Para suportar desde SSDs grandes até VMs enxutas de teste, `sizing_compute` degrada o
esquema na ordem abaixo até caber no disco:

1. **Perfil `full` (≥ 36 GiB):** 4 partições (`EFI` 512 MiB + `SWAP` até 4 GiB + `ROOT` 20 GiB + `ONIX` restante ≥ 1 GiB).
2. **Perfil `no-onix` (≥ 22 GiB e < 36 GiB):** 3 partições (`EFI` + `SWAP` + `ROOT` ocupando o restante). O diretório `/var/onix` reside dentro de `ROOT`.
3. **Perfil `no-swap` (≥ 7 GiB e < 22 GiB):** 2 partições (`EFI` + `ROOT` ocupando o restante), sem `SWAP` e sem partição dedicada `ONIX`.
4. **Recusa (< 7 GiB):** O instalador aborta com erro claro antes de tocar no disco.

## Reinstalação preservando `/var/onix`

Em um disco previamente instalado no perfil `full`:
```bash
sudo ./onix-install.sh --disk /dev/sdX --preserve-onix --yes
```
O instalador mantém a tabela GPT existente, formata apenas `EFI` e `ROOT`, e remonta
`ONIX` em `/var/onix` sem formatá-la, preservando todos os arquivos existentes.
