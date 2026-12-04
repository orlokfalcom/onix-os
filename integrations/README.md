# integrations/

Pasta de encaixe do nucleo da Onix.

- `onix_core_template.py` — gabarito comentado com um exemplo de integracao
  via HTTP (Onix como servico local).

## Como ligar a Onix

1. Copie `onix_core_template.py` para `onix_core.py` (neste diretorio).
2. Adapte o metodo `_ask_onix()` para conversar com o seu nucleo
   (biblioteca Python, ollama local, API HTTP, processo separado...).
3. Rode `python main.py` — o banner mostrara `nucleo ativo: onix`.

O sistema so conversa com a interface `AICore` (em `onixos/core/ai_core.py`).
Nenhuma outra parte do codigo precisa mudar.

## Regras que a Onix obedecera

- Toda acao passa pelo `Router`, que aplica a `PermissionPolicy`.
- Verbos bloqueados (delete, shutdown, ...) nunca sao executados.
- Verbos de risco (write, mkdir) exigem confirmacao humana no console.
- Agentes so executam verbs que declaram em `capabilities`.
