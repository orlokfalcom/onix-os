# Guia de Dual-Boot e Compatibilidade Multi-SO (Windows e Linux)

O **Onix OS** pode ser instalado de **quatro formas**, compatíveis com todas as versões
de **Windows (7, 8, 10 e 11 — UEFI ou BIOS/Legacy)** e com **qualquer distribuição Linux**
(Debian, Ubuntu, Mint, Fedora, Arch, Parrot, etc.).

---

## Modo 1 — Disco Dedicado (Boot via USB Live em disco vazio)

Ideal para SSD/HD dedicado, VM ou máquina exclusiva do Onix OS:

```bash
# UEFI (padrão)
sudo ./onix-install.sh --disk /dev/sdX --tz America/Sao_Paulo --password-onix "sua-senha"

# BIOS/Legacy (máquinas mais antigas sem UEFI)
sudo ./onix-install.sh --disk /dev/sdX --bios --tz America/Sao_Paulo
```

---

## Modo 2 — Dual-Boot com Windows (7 / 8 / 10 / 11)

O modo `--dual-boot` **nunca** apaga a tabela de partições, **nunca** formata a partição EFI
do Windows e recusa formatar partições NTFS (proteção contra apagar o drive `C:` por engano).

### Passo 1 — Preparar espaço no Windows
1. Abra o **Gerenciamento de Disco** (`Win+R` → `diskmgmt.msc`).
2. Clique com o botão direito em `C:` → **Diminuir Volume** (reserve pelo menos **20 GiB**; recomendado **36 GiB**).
3. Desative a **Inicialização Rápida** do Windows (evita bloqueio de NTFS e problemas no boot):
   ```powershell
   powercfg /h off
   ```

### Passo 2 — Criar a partição Linux e instalar via USB Live
1. Inicie a máquina por um pendrive Linux Live (Debian/Ubuntu Live).
2. Crie uma partição `ext4` no espaço livre usando `gparted` ou `cfdisk` (ex.: `/dev/nvme0n1p5`).
3. Identifique a partição EFI existente do Windows (`lsblk -f` → partição `vfat`, ex.: `/dev/nvme0n1p1`).
4. Execute o instalador em modo Dual-Boot:
   ```bash
   # Windows 8/10/11 (UEFI)
   sudo ./onix-install.sh --dual-boot \
       --root-part /dev/nvme0n1p5 \
       --efi-part /dev/nvme0n1p1 \
       --windows-rtc \
       --tz America/Sao_Paulo

   # Windows 7/8/10 em BIOS/Legacy (sem partição EFI)
   sudo ./onix-install.sh --dual-boot --bios \
       --root-part /dev/sda5 \
       --windows-rtc
   ```
5. O instalador instala `os-prober` + `ntfs-3g`, preserva `\EFI\Microsoft\Boot\bootmgfw.efi`,
   habilita `GRUB_DISABLE_OS_PROBER=false` e exibe o menu GRUB (8s) para escolher entre
   **Onix OS** e **Windows Boot Manager**.

> `--windows-rtc` configura o relógio de hardware em hora local (`/etc/adjtime`), evitando
> diferença de fuso horário ao alternar entre Onix OS e Windows.

---

## Modo 3 — Dual-Boot com outra distribuição Linux

Funciona ao lado de Ubuntu, Debian, Fedora, Arch, Linux Mint, Parrot OS, etc.:

```bash
# UEFI (compartilhando /boot/efi sem formatar)
sudo ./onix-install.sh --dual-boot \
    --root-part /dev/sda6 \
    --efi-part /dev/sda1 \
    --swap-part /dev/sda2

# Opcional: com partição dedicada /var/onix
sudo ./onix-install.sh --dual-boot \
    --root-part /dev/sda6 \
    --efi-part /dev/sda1 \
    --onix-part /dev/sda7
```

O `os-prober` detecta automaticamente os kernels da outra distribuição e os inclui no menu GRUB.

---

## Modo 4 — Sem particionamento (Windows nativo, WSL2 ou Container Linux)

Se você não quiser mexer em partições do disco:
- **Windows (7/8/10/11):** execute `python main.py` diretamente (Python 3.10+ puro, zero dependências).
- **WSL2 (Windows 10/11):** rode dentro do Debian/Ubuntu WSL2 com `python3 main.py`.
- **Docker/Podman em qualquer Linux ou Windows:**
  ```bash
  docker build -f linux/Dockerfile -t onix-os .
  docker run -it --rm onix-os
  ```
