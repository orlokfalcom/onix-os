# Ponto de encaixe da Onix

Este diretório é onde o núcleo de IA real — a **Onix** — se conecta ao Onix OS.

## Como funciona

No boot, `onixos/core_loader.py` verifica se existe **`integrations/onix_core.py`**:

| Situação | Resultado |
|---|---|
| Arquivo existe e carrega | Núcleo `onix` assume o sistema |
| Arquivo existe mas falha (erro de import, sem classe `OnixCore`, erro no `startup()`) | `[AVISO]` no console e volta para o `stub` |
| Arquivo não existe | Núcleo `stub` (parser determinístico) |

## Passo a passo

1. Copie o gabarito:
   ```bash
   cp integrations/onix_core_template.py integrations/onix_core.py
   ```
   No Windows (PowerShell): `Copy-Item integrations\onix_core_template.py integrations\onix_core.py`
2. Adapte `_ask_onix()` ao seu núcleo real (HTTP, biblioteca, ollama, processo separado...).
   Ele precisa devolver:
   ```json
   {"reply": "texto para o usuário",
    "actions": [{"agent": "files", "verb": "list", "args": {"path": "."}, "description": "listar pasta atual"}]}
   ```
3. Rode `python main.py` — o banner deve mostrar `nucleo ativo: onix (onix)`.

## Contrato

A classe `OnixCore` deve herdar de `onixos.core.ai_core.AICore` e implementar:

- `name: str`
- `startup() -> None` — chamado 1x no boot
- `interpret(user_input: str) -> Intent` — **obrigatório**
- `shutdown() -> None` — chamado no encerramento

O construtor pode receber `config` (`OnixCore(config)`) ou nenhum argumento.

## Segurança

A Onix **não executa nada**: ela só produz `Intent`/`Action`. Toda ação passa pela
`PermissionPolicy` — verbos proibidos são negados, verbos não declarados pelos agentes
são negados e `write`/`mkdir` exigem confirmação humana, independentemente do que a
Onix responder.

> `onix_core_template.py` **não** é carregado automaticamente — apenas `onix_core.py`.
