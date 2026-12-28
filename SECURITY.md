# Política de Segurança — Onix OS

## Arquitetura de Segurança (Zero-Trust por Design)
O **Onix OS** segue quatro invariantes imutáveis:
1. **A IA decide; os agentes executam; a política governa** — nenhum núcleo de IA executa comandos diretos no SO.
2. **Negar por padrão (Deny-by-Default)** — todo verbo precisa ser declarado no agente, permitido pelo **Papel RBAC** (`viewer`, `auditor`, `operator`, `admin`), permitido pelo **Domínio de Segurança** (`work`, `vault`, `untrusted`, `soc`) e nunca estar na lista imutável de verbos proibidos (`delete`, `remove`, `rmdir`, `shutdown`, `reboot`, `format`, `kill`).
3. **Confirmação humana explícita (`s/N`)** em toda ação mutável + confinamento de caminho via `--jail` (`check_file_jail` + Landlock LSM no Linux).
4. **Trilha de Auditoria Imutável (SHA-256 encadeado)** com exportação **SIEM CEF** e cofre local **PBKDF2-HMAC-SHA256 + Encrypt-then-MAC**.

## Versões Suportadas
| Versão | Status de Suporte |
| :--- | :--- |
| `1.1.x` | Suportada ativamente (correções de segurança e hardening) |
| `1.0.x` | Atualize para `1.1.x` |

## Reporte Responsável de Vulnerabilidades
Se você identificar uma vulnerabilidade de segurança (escape de `--jail`, bypass de `PermissionPolicy`/RBAC, adulteração de `AuditLog`, falha criptográfica no `SecretVault` ou injeção no instalador):
- **Não** publique detalhes de exploração em issues públicas antes da correção.
- Envie um relatório privado aos mantenedores contendo: versão (`python main.py --version`), plataforma (`python main.py --doctor`), passos mínimos de reprodução e impacto estimado.
- Resposta inicial estimada: até 72 horas úteis.
