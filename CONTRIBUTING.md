# Contribuindo para o Onix OS

Obrigado pelo interesse em aprimorar o **Onix OS**. Todo pull request deve respeitar os padrões de engenharia e segurança abaixo.

## Princípios Obrigatórios
1. **Zero Dependências Externas Obrigatórias:** todo recurso do núcleo deve funcionar com Python 3.10+ stdlib e Node.js ESM built-ins (ferramentas externas devem sempre ter fallback `STDLIB_BUILTIN`).
2. **Política Zero-Trust Intocável:** nunca use `shell=True`, `eval()`, `exec()` ou `pickle.loads()` em dados externos. Toda escrita em disco deve respeitar `check_file_jail`, escrita atômica e confirmação humana `s/N` quando mutar estado do usuário.
3. **Política ASCII em Código:** arquivos `.py`, `.c`, `.h`, `.rs`, `.sh`, `.bat`, `.ps1` e `.yml` devem conter apenas caracteres ASCII (`ord(c) <= 127`) e scripts `.sh` devem usar fim de linha `LF`.
4. **Sem Exceções Silenciosas:** evite `except Exception: pass` em código novo; registre erros recuperáveis via `onixos.core.logging_core.log_recoverable()`.

## Checklist Antes de Abrir PR
```bash
python3 -W error::ResourceWarning main.py --selftest
python3 -W error::ResourceWarning -m unittest discover -s tests -p "test_*.py" -v
python3 main.py --doctor
node --check web-dashboard/server.mjs && node web-dashboard/server.mjs --selftest
python3 install_onix_standalone.py --check
```

## Acordo de Contribuição (CLA & Licenciamento Duplo)
O **Onix OS** adota **Licenciamento Duplo** (`AGPL-3.0-or-later` + Licença Comercial Enterprise, conforme [LICENSE](LICENSE) e [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md)). Ao enviar um Pull Request ou contribuição a este repositório, o contribuidor declara ser autor original do código submetido e concede ao titular do projeto **Onix OS** licença perpétua, mundial e irrevogável para distribuir e relicenciar a contribuição sob ambas as modalidades do modelo Dual License (bem como sob `Dual BSD/GPL` quando destinada a `native/onix-ebpf/`).
