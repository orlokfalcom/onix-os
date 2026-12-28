"""VaultAgent - agente fechado de cofre criptografico local (PBKDF2 + Encrypt-then-MAC).

Verbos fechados:
    status  verifica integridade estrutural, algoritmo e contagem de segredos
    list    lista apenas os nomes das chaves armazenadas (nunca expoe valores)
    seal    cifra e grava segredo no cofre (exige confirmacao humana s/N)
    unseal  autentica HMAC em tempo constante e revela segredo (bloqueado para viewer/auditor/untrusted)
"""

import os

from onixos.agents.base_agent import BaseAgent
from onixos.security.permissions import check_file_jail
from onixos.security.vault import DEFAULT_ITERATIONS, SecretVault


class VaultAgent(BaseAgent):
    name = "vault"
    description = "cofre criptografico local (PBKDF2-SHA256 + Encrypt-then-MAC)"
    capabilities = {"status", "list", "seal", "unseal"}

    def _vault(self) -> SecretVault:
        vpath = getattr(self.config, "vault_path", ".onix_vault.json") if self.config else ".onix_vault.json"
        return SecretVault(vpath)

    def do_status(self) -> str:
        v = self._vault()
        ok, count, msg = v.verify_structure()
        perm = "n/a"
        if os.path.isfile(v.path):
            try:
                perm = oct(os.stat(v.path).st_mode & 0o777)
            except OSError:
                perm = "?"
        return "\n".join([
            "=== Cofre Criptografico Onix OS (Zero-Dependency) ===",
            "  Arquivo     : %s (perm=%s)" % (v.path, perm),
            "  Algoritmo   : PBKDF2-HMAC-SHA256 (%d iter) + CTR-SHA256 + Encrypt-then-MAC" % DEFAULT_ITERATIONS,
            "  Integridade : [%s] %s" % ("OK" if ok else "ALERTA", msg),
            "  Segredos    : %d chave(s) armazenada(s)" % count,
        ])

    def do_list(self) -> str:
        v = self._vault()
        jerr = check_file_jail(self.config, v.path)
        if jerr:
            return jerr
        keys = v.list_keys()
        if not keys:
            return "Cofre vazio (nenhuma chave armazenada em %s)." % v.path
        lines = ["Chaves armazenadas no cofre (%d):" % len(keys)]
        for k in keys:
            lines.append("  - %s" % k)
        return "\n".join(lines)

    def do_seal(self, key: str, value: str, passphrase: str) -> str:
        v = self._vault()
        jerr = check_file_jail(self.config, v.path)
        if jerr:
            return jerr
        res = v.seal(key, value, passphrase)
        return "Segredo '%s' selado com Encrypt-then-MAC em %s (%d chave(s))." % (
            res["key"],
            res["path"],
            res["count"],
        )

    def do_unseal(self, key: str, passphrase: str) -> str:
        v = self._vault()
        jerr = check_file_jail(self.config, v.path)
        if jerr:
            return jerr
        try:
            plain = v.unseal(key, passphrase)
            return "Segredo '%s': %s" % (key, plain)
        except KeyError as exc:
            return "[ERRO] %s" % exc
        except ValueError as exc:
            return "[NEGADO] %s" % exc
