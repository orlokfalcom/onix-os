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
    capabilities = {"status", "list", "seal", "unseal", "sync_export", "sync_import", "sops_seal", "shamir_split", "shamir_recover"}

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

    def do_sync_export(self, path: str, passphrase: str) -> str:
        from onixos.core.packages import AppPermissionsRegistry
        from onixos.security.immutability import GenerationStore
        from onixos.security.sync_bundle import export_sync_bundle

        target = os.path.abspath(os.path.expanduser(str(path or "onix_state.onixsync.enc")))
        jerr = check_file_jail(self.config, target)
        if jerr:
            return jerr
        tcc_p = getattr(self.config, "tcc_policy_path", ".onix_app_perms.json") if self.config else ".onix_app_perms.json"
        gen_d = getattr(self.config, "generations_dir", ".onix_generations") if self.config else ".onix_generations"
        dom = getattr(self.config, "security_domain", "work") if self.config else "work"
        try:
            tcc_data = AppPermissionsRegistry(tcc_p).list_policies(domain=dom)
            gens = GenerationStore(gen_d).list_generations()
            res = export_sync_bundle(target, passphrase, config=self.config, tcc_data=tcc_data, generations=gens)
            return "[OK] Pacote Sync E2EE exportado: %s (sha256=%s)" % (res["path"], res["payload_sha256"][:16])
        except Exception as exc:
            return "[ERRO] %s" % exc

    def do_sync_import(self, path: str, passphrase: str) -> str:
        from onixos.security.sync_bundle import import_sync_bundle

        target = os.path.abspath(os.path.expanduser(str(path or "")))
        jerr = check_file_jail(self.config, target)
        if jerr:
            return jerr
        try:
            data = import_sync_bundle(target, passphrase)
            prefs = data.get("preferences", {})
            return "[OK] Pacote Sync E2EE autenticado (v%s, lang=%s, dom=%s, apps_tcc=%d, geracoes=%d)" % (
                data.get("version", "?"),
                prefs.get("language", "pt-BR"),
                prefs.get("security_domain", "work"),
                len(data.get("tcc_policies", {})),
                len(data.get("generations_summary", [])),
            )
        except Exception as exc:
            return "[NEGADO] %s" % exc

    def do_sops_seal(self, key: str = "api_token", value: str = "demo", passphrase: str = "onix-demo") -> str:
        """Demonstra cifragem estruturada por campo estilo age + SOPS (zero dependencias)."""
        from onixos.core.toolchain_ecosystem import sops_decrypt_dict, sops_encrypt_dict

        enc = sops_encrypt_dict({str(key): str(value)}, str(passphrase), iterations=15000)
        dec = sops_decrypt_dict(enc, str(passphrase))
        ok = dec.get(str(key)) == str(value)
        return (
            "=== Criptografia Estruturada age + SOPS (100%% stdlib) ===\n"
            "  Schema    : %s | Chaves cifradas: %d\n"
            "  Campo     : %s -> %s...\n"
            "  Verif.MAC : [%s] autenticacao Encrypt-then-MAC validada"
            % (enc["_sops"]["schema"], enc["_sops"]["keys_encrypted"], key, str(enc[str(key)])[:34], "OK" if ok else "FAIL")
        )

    def do_shamir_split(self, passphrase: str = "", threshold: int = 3, shares: int = 5) -> str:
        if not str(passphrase or ""):
            return "[ERRO] informe a passphrase mestra para divisao Shamir"
        try:
            k = int(threshold)
            n = int(shares)
            tokens = SecretVault.split_master_passphrase(str(passphrase), threshold=k, shares=n)
        except Exception as exc:
            return "[ERRO] %s" % exc
        lines = [
            "=== Shamir's Secret Sharing GF(256) (%d-de-%d fragmentos gerados) ===" % (k, n),
            "  Guarde cada fragmento em custodios separados (quaisquer %d reconstroem a chave):" % k,
        ]
        for idx, tok in enumerate(tokens, 1):
            lines.append("  [%d/%d] %s" % (idx, n, tok))
        return "\n".join(lines)

    def do_shamir_recover(self, shares: list = None) -> str:
        toks = [str(s).strip() for s in (shares or []) if str(s).strip()]
        if len(toks) < 2:
            return "[ERRO] informe pelo menos 2 fragmentos ONIX-SSS-V1 para reconstrucao"
        try:
            secret = SecretVault.recover_master_passphrase(toks)
            return "[OK] Segredo reconstruido via Lagrange GF(256) + SHA-256: %s" % secret
        except Exception as exc:
            return "[NEGADO] %s" % exc
