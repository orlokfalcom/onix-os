import os


class Config:
    """Configuracao central do sistema."""

    system_name = "Onix OS"
    version = "0.1.0-base"

    # Diretorio base para operacoes do agente de arquivos
    workdir = os.path.expanduser("~")

    # Limite de leitura para nao despejar arquivos gigantes no console
    max_read_chars = 4000

    # Aplicativos que o agente de apps pode abrir (chave -> executavel)
    known_apps = {
        "notepad": "notepad.exe",
        "calc": "calc.exe",
        "explorer": "explorer.exe",
        "cmd": "cmd.exe",
        "paint": "mspaint.exe",
        "taskmgr": "taskmgr.exe",
    }

    # --- Integracao futura da Onix -------------------------------------
    # Quando a Onix rodar como servico HTTP local, aponte aqui.
    # Ver integrations/onix_core_template.py
    onix_api_url = "http://127.0.0.1:8710/interpret"
