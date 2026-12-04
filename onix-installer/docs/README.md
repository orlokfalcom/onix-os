# Instalador do Onix OS

Instalador em **Bash estrito** (`set -euo pipefail`, zero Python no ambiente live)
que transforma um disco vazio em um sistema Linux Debian mínimo que inicializa
direto no console do **Onix OS** no `tty1` — sem desktop, sem gerenciador de
janelas e sem login manual.

## Pré-requisitos do ambiente live

Execute a partir de qualquer mídia live Linux (ex.: Debian Live) ou máquina Linux
com o disco alvo conectado, contendo as ferramentas padrão:

`sfdisk`, `partprobe`, `mkfs.vfat`, `mkfs.ext4`, `mkswap`, `blkid`, `debootstrap`,
`rsync`, `mount`, `umount`, `chroot`, `lsblk`, `findmnt`.

Em um Debian Live, caso falte `debootstrap` ou `dosfstools`:
```bash
sudo apt-get update && sudo apt-get install -y debootstrap dosfstools rsync gdisk
```

## Passo a passo

1. **Identifique o disco alvo** (nunca chute o nome):
   ```bash
   lsblk -o NAME,SIZE,MODEL,SERIAL,MOUNTPOINT
   ```
2. **Simule primeiro com `--dry-run`** (calcula o plano e exibe a tabela sem tocar no disco):
   ```bash
   sudo ./onix-install.sh --disk /dev/sdX --dry-run
   ```
3. **Execute a instalação real:**
   ```bash
   sudo ./onix-install.sh --disk /dev/sdX --tz America/Sao_Paulo --password-onix "sua-senha"
   ```
   O instalador exibirá o plano completo, listará as partições que **SERÃO DESTRUÍDAS** e
   pedirá que você digite exatamente o `MODEL SERIAL` do disco para prosseguir.
4. **Reinicie em modo UEFI** removendo a mídia live. O sistema abrirá diretamente no
   banner do Onix OS com prompt `onix>`.

## Tabela de flags

| Flag | Obrigatória | Descrição |
|---|---|---|
| `--disk <dev>` | Modo dedicado | Disco alvo (`/dev/sdb`, `/dev/nvme0n1`, `/dev/loop0`). Nunca há padrão. |
| `--dual-boot` | Modo 2º SO | Instala como segundo SO preservando Windows e outras distros Linux (veja [DUAL_BOOT.md](DUAL_BOOT.md)). |
| `--root-part <dev>` | Com `--dual-boot` | Partição destino do Onix OS (formatada como `ext4`; recusa NTFS por segurança). |
| `--efi-part <dev>` | Dual-boot UEFI | Partição EFI existente (montada **sem formatar**). |
| `--swap-part <dev>` | Não | Reutiliza partição `swap` existente no modo `--dual-boot`. |
| `--onix-part <dev>` | Não | Partição dedicada para `/var/onix` no modo `--dual-boot`. |
| `--windows-rtc` | Não | Configura RTC em hora local (`/etc/adjtime`) para dual-boot com Windows. |
| `--bios` | Não | Instala GRUB em modo BIOS/Legacy (`i386-pc`) em vez de UEFI. |
| `--check-env` | Não | Diagnóstico somente leitura do ambiente live (UEFI, RAM e ferramentas). |
| `--dry-run` | Não | Executa fases 0 e 1 (validação + plano) sem escrever um byte no disco. |
| `--yes` | Não | Modo automatizado/VM — dispensa digitar `MODEL SERIAL`. |
| `--no-swap` | Não | Omite a partição SWAP. |
| `--preserve-onix` | Não | Reinstala `EFI` e `ROOT` mantendo a partição `/var/onix` intacta. |
| `--tz <tz>` | Não | Timezone (padrão: `America/Sao_Paulo`). |
| `--hostname <nome>` | Não | Hostname da máquina (padrão: `onix-os`). |
| `--password-onix <senha>` | Não | Define a senha do usuário `onix` (sem ela, exibe aviso explícito). |
| `--onix-src <dir>` | Não | Caminho do projeto Onix OS (`main.py` + `onixos/`). |
| `--firmware` | Não | Instala pacotes `firmware-linux` / `non-free` para hardware real. |
| `--blue-team` | Não | Pré-instala defesa ativa Blue Team (`ufw`, `fail2ban`, `lynis`) com entrada bloqueada por padrão. |
| `--log <arquivo>` | Não | Arquivo de log (padrão: `/var/log/onix-install.log`). |
| `--encrypt` | Futura | Gancho reservado para criptografia LUKS (seção 12). |
| `--bios` | Futura | Gancho reservado para boot BIOS/Legacy (`i386-pc`). |

## Testes automatizados (sem disco real)

```bash
# 1. Sintaxe (bash -n), escada de degradação (sizing) e travas básicas
bash tests/verify-install.sh --unit

# 2. Instalação completa em loop device (em ambiente Linux root)
sudo bash tests/make-test-image.sh /tmp/onix-test.raw 36
sudo bash tests/install-to-loop.sh /dev/loop0
sudo bash tests/verify-install.sh /dev/loop0 4

# 3. Boot real em QEMU/OVMF
bash tests/qemu-boot-test.sh /tmp/onix-test.raw 120
```

## Troubleshooting

- **Secure Boot:** O GRUB é instalado com `--removable`. Se a placa-mãe recusar o boot com Secure Boot ativo, desative o Secure Boot no firmware UEFI ou use `shim-signed`.
- **Discos NVMe (`/dev/nvme0n1`):** O helper `part_dev()` em `lib/common.sh` detecta automaticamente dispositivos terminados em dígito e usa o sufixo `p1..p4` (`/dev/nvme0n1p1`).
- **Discos 4K nativos (4Kn):** O `sfdisk` aplica alinhamento automático em fronteiras de 1 MiB, compatível com setores de 512B e 4K.
- **Disco recusado pelas travas:** Verifique `lsblk` e `swapon --show` — o instalador recusa qualquer disco que seja a raiz atual ou possua partições montadas/swap ativo.
