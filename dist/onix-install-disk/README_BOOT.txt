ONIX OS - DISCO DE INSTALACAO
==============================

Perfil selecionado : dual-boot
Defesa Blue Team   : ativado (ufw, fail2ban, lynis)

COMO INSTALAR (BOOT / DUAL-BOOT):
1. Inicie o computador com um pendrive Linux Live (Debian/Ubuntu Live).
2. Conecte esta midia (ou copie esta pasta) e abra o terminal.
3. Verifique a integridade e liste os discos com:
     sudo bash AUTORUN_ONIX.sh
4. Disco dedicado (UEFI):
     sudo bash onix-installer/onix-install.sh --disk /dev/sdX --blue-team
5. Dual-Boot com Windows/Linux (sem apagar o sistema atual):
     sudo bash onix-installer/onix-install.sh --dual-boot --root-part /dev/sdX5 --efi-part /dev/sdX1 --windows-rtc --blue-team

MODO PORTATIL (SEM FORMATAR):
- No Windows ou Linux com Python 3.10+, execute: python main.py
