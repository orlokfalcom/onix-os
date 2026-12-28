ONIX OS - DISCO DE INSTALACAO (v1.1.0)
====================================

Perfil selecionado : dedicated
Criptografia LUKS2 : ativado (AES-XTS-512 + Argon2id)
UEFI Secure Boot   : opcional (--secure-boot)
Swap ZRAM (zstd)   : ativado (zstd 25% RAM)
Defesa Blue Team   : ativado (ufw, fail2ban, lynis, apparmor)
Firmware Hardware  : opcional (--firmware)

COMO INSTALAR (ASSISTENTE GUIADO OU CLI):
1. Inicie o computador com um pendrive Linux Live (Debian/Ubuntu Live).
2. Conecte esta midia (ou copie esta pasta) e abra o terminal.
3. Verifique a integridade e ambiente live:
     sudo bash AUTORUN_ONIX.sh
4. Instalacao guiada passo a passo (RECOMENDADO):
     sudo bash onix-installer/onix-install.sh --interactive
5. Disco dedicado (CLI direta):
     sudo bash onix-installer/onix-install.sh --disk /dev/sdX --blue-team --encrypt --zram
6. Dual-Boot com Windows/Linux (sem apagar o sistema atual):
     sudo bash onix-installer/onix-install.sh --dual-boot --root-part /dev/sdX5 --efi-part /dev/sdX1 --windows-rtc --blue-team --encrypt --zram

MODO PORTATIL (SEM FORMATAR):
- No Windows ou Linux com Python 3.10+, execute: python main.py (ou OnixDesktop.bat)
