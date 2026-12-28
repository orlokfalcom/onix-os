# Instalador do Onix OS (v1.2.0)

Instalador em **Bash estrito** (`set -euo pipefail`, zero Python no ambiente live)
que transforma um disco vazio ou uma partição livre (Dual-Boot) em um sistema
Linux Debian endurecido que inicializa direto no console do **Onix OS** no `tty1`
— com suporte nativo a **LUKS2**, **UEFI Secure Boot**, **TPM 2.0**, **ZRAM**,
**SSH endurecido por chave pública**, **Assistente Interativo (`--interactive`)** e
**Answer-Files declarativos (`--answer-file`)**.

## Pré-requisitos do ambiente live

Execute a partir de qualquer mídia live Linux (ex.: Debian Live) ou máquina Linux
com o disco alvo conectado, contendo as ferramentas padrão:

`sfdisk`, `partprobe`, `mkfs.vfat`, `mkfs.ext4`, `mkswap`, `blkid`, `debootstrap`,
`rsync`, `mount`, `umount`, `chroot`, `lsblk`, `findmnt` (e `cryptsetup` para `--encrypt`).

Em um Debian Live, caso falte alguma ferramenta:
```bash
sudo apt-get update && sudo apt-get install -y debootstrap dosfstools rsync gdisk cryptsetup
```

## Modos de Uso

### 1. Assistente Interativo Guiado (Recomendado)
```bash
sudo ./onix-install.sh --interactive
```
Detecta automaticamente firmware UEFI/BIOS, TPM 2.0, RAM e discos (`lsblk`), e guia a escolha de modo, criptografia LUKS2, Secure Boot, Blue Team, ZRAM e simulação `--dry-run`.

### 2. Instalação Direta via CLI (Disco Dedicado + LUKS2 + Secure Boot + Blue Team)
```bash
# Primeiro simule sem tocar no disco:
sudo ./onix-install.sh --disk /dev/sdX --encrypt --secure-boot --blue-team --zram --dry-run

# Instalação real:
sudo ./onix-install.sh --disk /dev/sdX --encrypt --secure-boot --blue-team --zram \
  --tz America/Sao_Paulo --hostname onix-01 --password-onix "sua-senha"
```

### 3. Instalação Declarativa / Frotas (`--answer-file`)
```bash
# Exporta um template limpo (sem senhas):
./onix-install.sh --hostname onix-corp --encrypt --secure-boot --blue-team --zram --export-answer onix.conf

# Reproduz a instalação de forma segura (parser CHAVE=VALOR sem eval):
sudo ./onix-install.sh --answer-file onix.conf --disk /dev/sdX --dry-run
```

## Tabela de Flags

| Flag | Obrigatória | Descrição |
|---|---|---|
| `--interactive` | Não | Abre assistente guiado passo a passo. |
| `--answer-file <arq>` | Não | Carrega configuração declarativa (`CHAVE=VALOR`, lista fechada de chaves, sem `eval`). |
| `--export-answer <arq>` | Não | Exporta a configuração atual (sem senhas) para reutilização. |
| `--disk <dev>` | Modo dedicado | Disco alvo (`/dev/sdb`, `/dev/nvme0n1`, `/dev/loop0`). Nunca há padrão. |
| `--dual-boot` | Modo 2º SO | Instala como segundo SO preservando Windows e outras distros Linux (veja [DUAL_BOOT.md](DUAL_BOOT.md)). |
| `--root-part <dev>` | Com `--dual-boot` | Partição destino do Onix OS (formatada como `ext4`; recusa NTFS por segurança). |
| `--efi-part <dev>` | Dual-boot UEFI | Partição EFI existente (montada **sem formatar**). |
| `--swap-part <dev>` | Não | Reutiliza partição `swap` existente no modo `--dual-boot`. |
| `--onix-part <dev>` | Não | Partição dedicada para `/var/onix` no modo `--dual-boot`. |
| `--windows-rtc` | Não | Configura RTC em hora local (`/etc/adjtime`) para dual-boot com Windows. |
| `--encrypt` | Não | Criptografa a partição ROOT com **LUKS2** (`aes-xts-plain64`, 512-bit, `sha512`, `argon2id`), configura `/etc/crypttab`, `initramfs` e instala `/usr/local/sbin/onix-tpm2-enroll.sh`. |
| `--luks-passphrase <p>` | Com `--encrypt --yes` | Passphrase LUKS2 para automação (mínimo 8 caracteres; nunca passada em argv do `cryptsetup`). |
| `--secure-boot` | Não | Instala cadeia UEFI Secure Boot assinada (`shim-signed`, `grub-efi-amd64-signed`, `mokutil`). Incompatível com `--bios`. |
| `--no-kernel-hardening` | Não | Desativa parâmetros avançados KSPP/LSM na linha de boot do GRUB (ativos por padrão). |
| `--bios` | Não | Instala GRUB em modo BIOS/Legacy (`i386-pc`) em vez de UEFI. |
| `--zram` | Não | Ativa swap comprimido em RAM (`zram-tools`, `zstd`, 25% da RAM). |
| `--ssh-key <arq.pub>` | Não | Instala OpenSSH endurecido (apenas chave pública para `onix`, `PermitRootLogin no`, `PasswordAuthentication no`). |
| `--static-ip <CIDR>` | Não | Configura IPv4 estático (`192.168.1.50/24`) em `systemd-networkd` (padrão: DHCP + DNS-over-TLS). |
| `--gateway <IPv4>` | Não | Gateway padrão para `--static-ip`. |
| `--dns <IP1,IP2>` | Não | Servidores DNS para `--static-ip`. |
| `--proxy <url>` | Não | Proxy HTTP/HTTPS para `debootstrap` e `apt` no chroot. |
| `--check-env` | Não | Diagnóstico somente leitura do ambiente live (UEFI, TPM 2.0, RAM e ferramentas). |
| `--dry-run` | Não | Executa fases 0 e 1 (validação + plano) sem escrever um byte no disco. |
| `--yes` | Não | Modo automatizado/VM — dispensa digitar `MODEL SERIAL`. |
| `--no-swap` | Não | Omite a partição SWAP física. |
| `--preserve-onix` | Não | Reinstala `EFI` e `ROOT` mantendo a partição `/var/onix` intacta. |
| `--tz <tz>` | Não | Timezone (padrão: `America/Sao_Paulo`). |
| `--hostname <nome>` | Não | Hostname da máquina (padrão: `onix-os`). |
| `--password-onix <senha>` | Não | Define a senha do usuário `onix`. |
| `--onix-src <dir>` | Não | Caminho do projeto Onix OS (`main.py` + `onixos/`). |
| `--firmware` | Não | Instala pacotes `firmware-linux` / `non-free` para hardware real. |
| `--blue-team` | Não | Pré-instala defesa ativa Blue Team (`ufw`, `fail2ban`, `lynis`, `apparmor`) com entrada bloqueada por padrão. |
| `--log <arquivo>` | Não | Arquivo de log (padrão: `/var/log/onix-install.log`). |

## Testes Automatizados (sem disco real)

```bash
# 1. Sintaxe (bash -n), sizing, travas, LUKS2, Secure Boot, Answer-File, Rede, SSH e ZRAM
bash tests/verify-install.sh --unit

# 2. Instalação completa em loop device (em ambiente Linux root)
sudo bash tests/make-test-image.sh /tmp/onix-test.raw 36
sudo bash tests/install-to-loop.sh /dev/loop0
sudo bash tests/verify-install.sh /dev/loop0 4

# 3. Boot real em QEMU/OVMF
bash tests/qemu-boot-test.sh /tmp/onix-test.raw 120
```

## Pós-Instalação (TPM 2.0 + LUKS2)

Se instalou com `--encrypt` em hardware com TPM 2.0 + Secure Boot, vincule a chave LUKS2 aos PCRs `0+2+7` no primeiro boot:
```bash
sudo /usr/local/sbin/onix-tpm2-enroll.sh /dev/sdX3
sudo update-initramfs -u -k all
```
