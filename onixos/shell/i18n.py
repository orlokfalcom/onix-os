"""Internacionalizacao (i18n) e Acessibilidade do Onix OS (PT-BR, EN-US, ES-ES)."""

SUPPORTED_LANGUAGES = ("pt-BR", "en-US", "es-ES")

STRINGS = {
    "pt-BR": {
        "app_terminal": "Terminal Onix",
        "app_office": "Onix Office Pro",
        "app_files": "Arquivos",
        "app_monitor": "Monitor",
        "app_security": "Seguranca",
        "app_packages": "Pacotes & TCC",
        "app_editor": "Notas",
        "app_settings": "Ajustes",
        "app_help": "Ajuda",
        "sec_title": "Centro de Seguranca & Defesa",
        "cfg_title": "Configuracoes do Sistema & Acessibilidade",
        "pkg_title": "Onix Sandbox Store & Permissoes TCC",
        "domain_label": "Dominio de Seguranca",
        "role_label": "Papel RBAC",
        "contrast_label": "Alto Contraste WCAG",
        "lang_label": "Idioma do Sistema",
        "ready": "Pronto",
    },
    "en-US": {
        "app_terminal": "Onix Terminal",
        "app_office": "Onix Office Pro",
        "app_files": "Files",
        "app_monitor": "Monitor",
        "app_security": "Security",
        "app_packages": "Packages & TCC",
        "app_editor": "Notes",
        "app_settings": "Settings",
        "app_help": "Help",
        "sec_title": "Security & Defense Center",
        "cfg_title": "System Settings & Accessibility",
        "pkg_title": "Onix Sandbox Store & TCC Permissions",
        "domain_label": "Security Domain",
        "role_label": "RBAC Role",
        "contrast_label": "WCAG High Contrast",
        "lang_label": "System Language",
        "ready": "Ready",
    },
    "es-ES": {
        "app_terminal": "Terminal Onix",
        "app_office": "Onix Office Pro",
        "app_files": "Archivos",
        "app_monitor": "Monitor",
        "app_security": "Seguridad",
        "app_packages": "Paquetes & TCC",
        "app_editor": "Notas",
        "app_settings": "Ajustes",
        "app_help": "Ayuda",
        "sec_title": "Centro de Seguridad & Defensa",
        "cfg_title": "Configuracion del Sistema & Accesibilidad",
        "pkg_title": "Tienda Sandbox & Permisos TCC",
        "domain_label": "Dominio de Seguridad",
        "role_label": "Rol RBAC",
        "contrast_label": "Alto Contraste WCAG",
        "lang_label": "Idioma del Sistema",
        "ready": "Listo",
    },
}


def normalize_lang(lang: str) -> str:
    raw = str(lang or "pt-BR").strip().lower()
    if raw.startswith("en"):
        return "en-US"
    if raw.startswith("es"):
        return "es-ES"
    return "pt-BR"


def tr(key: str, lang: str = "pt-BR", default: str = "") -> str:
    code = normalize_lang(lang)
    table = STRINGS.get(code, STRINGS["pt-BR"])
    if key in table:
        return table[key]
    return STRINGS["pt-BR"].get(key, default or key)
