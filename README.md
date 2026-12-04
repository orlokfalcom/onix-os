# Onix OS — base do sistema (v0.1.0-base)

Fundacao de um sistema operacional orientado a IA. A base ja funciona,
interpreta comandos e executa acoes reais no computador — com um nucleo
provisorio (stub). Quando o nucleo da Onix estiver pronto, ele entra em
`integrations/onix_core.py` e assume o comando do sistema.

## Requisitos

- Python 3.10+ (testado com 3.15) — sem dependencias externas

## Como rodar

```bash
cd C:\temp\onix-os

# testar a base
python main.py --selftest

# shell interativo
python main.py

# executar um comando e sair
python main.py --exec "sistema"
python main.py --exec "listar C:\temp" 
python main.py --exec "abrir notepad"

# ver o plano sem executar
python main.py --exec "abrir notepad" --dry-run
```

## O que o nucleo stub entende

| Comando | Acao |
|---|---|
| `abrir <app>` | abre app conhecido (notepad, calc, explorer, cmd, paint, taskmgr) |
| `listar <pasta>` | lista conteudo da pasta |
| `ler <arquivo>` | le arquivo (limitado a 4000 chars) |
| `escrever <arquivo> : <texto>` | grava arquivo (pede confirmacao) |
| `criar pasta <nome>` | cria pasta (pede confirmacao) |
| `sistema` | informacoes do SO, CPU, memoria |
| `eco <texto>` | devolve o texto |

## Arquitetura (resumo)

```
usuario -> Console -> NUCLEO (AICore: stub | ONIX) -> Intent -> Router
                                                                 |
                              politica de permissoes (deny/confirm/caps)
                                                                 |
                              Agents: files | apps | system  -> SO real
```

Detalhes em `ARQUITETURA.md`.

## Encaixe da Onix (futuro)

1. Copie `integrations/onix_core_template.py` -> `integrations/onix_core.py`
2. Adapte `_ask_onix()` para o seu nucleo
3. Rode `python main.py` — banner mostra `nucleo ativo: onix`

## Roadmap

- [x] Etapa 0 — base executavel (esta pasta): agentes, permissoes, shell
- [ ] Etapa 1 — conectar a Onix real via `integrations/onix_core.py`
- [ ] Etapa 2 — interface em tela cheia (modo kiosk) sobre Linux/WSL2
- [ ] Etapa 3 — ISO propria que boota direto no Onix OS
