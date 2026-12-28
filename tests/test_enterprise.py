"""Suite formal unittest de engenharia Enterprise do Onix OS v1.1.0."""

import json
import os
import shutil
import tempfile
import unittest

from onixos.agents import build_agents
from onixos.config import Config
from onixos.core.intent import Action, Intent
from onixos.core.router import Router
from onixos.office.engine import FormulaEngine, OnixCalcSheet, export_xlsx
from onixos.security.audit import AuditLog
from onixos.security.permissions import PermissionPolicy
from onixos.security.vault import SecretVault


class TestEnterpriseZeroTrust(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="onix_ent_test_")
        self.cfg = Config(
            audit_log_path=os.path.join(self.tmpdir, "audit.jsonl"),
            fim_baseline_path=os.path.join(self.tmpdir, "fim.json"),
            canary_db_path=os.path.join(self.tmpdir, "canaries.json"),
            vault_path=os.path.join(self.tmpdir, "vault.json"),
        )
        self.audit = AuditLog(self.cfg.audit_log_path)

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_rbac_defense_in_depth_with_domains(self):
        # Viewer nao pode chamar defense nem escrever arquivos
        p_viewer = PermissionPolicy(domain="work", role="viewer")
        r_viewer = Router(build_agents(self.cfg, audit_log=self.audit, policy=p_viewer), p_viewer)
        self.assertIn("[NEGADO]", r_viewer.execute(Intent("x", "", [Action("defense", "hardening_check", {})])))
        self.assertIn("VIEWER", r_viewer.execute(Intent("x", "", [Action("system", "info", {})])))

        # Auditor pode auditar defense/linux, mas nao pode gravar nem abrir apps
        p_aud = PermissionPolicy(domain="work", role="auditor")
        r_aud = Router(build_agents(self.cfg, audit_log=self.audit, policy=p_aud), p_aud)
        self.assertIn("Postura defensiva local", r_aud.execute(Intent("x", "", [Action("defense", "hardening_check", {})])))
        self.assertIn(
            "[NEGADO]",
            r_aud.execute(
                Intent("x", "", [Action("files", "write", {"path": os.path.join(self.tmpdir, "x.txt"), "content": "a"})]),
                confirm_fn=lambda _a: True,
            ),
        )

        # Mesmo admin continua bloqueado no dominio untrusted e nos verbos imutaveis (delete)
        p_adm_un = PermissionPolicy(domain="untrusted", role="admin")
        r_adm_un = Router(build_agents(self.cfg, audit_log=self.audit, policy=p_adm_un), p_adm_un)
        self.assertIn("[NEGADO]", r_adm_un.execute(Intent("x", "", [Action("files", "delete", {"path": "x"})])))
        self.assertIn(
            "[NEGADO]",
            r_adm_un.execute(
                Intent("x", "", [Action("files", "write", {"path": os.path.join(self.tmpdir, "x.txt"), "content": "a"})]),
                confirm_fn=lambda _a: True,
            ),
        )

    def test_cryptographic_vault_encrypt_then_mac(self):
        vault = SecretVault(self.cfg.vault_path, iterations=10000)
        vault.seal("api_token", "sk-onix-prod-777", "StrongVaultKey#2026")
        self.assertEqual(vault.list_keys(), ["api_token"])
        self.assertEqual(vault.unseal("api_token", "StrongVaultKey#2026"), "sk-onix-prod-777")

        # Senha errada falha autenticacao HMAC
        with self.assertRaises(ValueError):
            vault.unseal("api_token", "WrongPass")

        # Adulteracao de 1 byte no ciphertext falha autenticacao HMAC
        with open(self.cfg.vault_path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
        ct = raw["entries"]["api_token"]["ct"]
        raw["entries"]["api_token"]["ct"] = ("B" if ct[0] != "B" else "C") + ct[1:]
        with open(self.cfg.vault_path, "w", encoding="utf-8") as fh:
            json.dump(raw, fh)
        with self.assertRaises(ValueError):
            vault.unseal("api_token", "StrongVaultKey#2026")

    def test_siem_cef_and_system_doctor(self):
        pol = PermissionPolicy(domain="work", role="operator")
        router = Router(build_agents(self.cfg, audit_log=self.audit, policy=pol), pol, audit_log=self.audit)
        doc = router.execute(Intent("doctor", "", [Action("system", "doctor", {})]))
        self.assertIn("SYSTEM DOCTOR", doc)
        self.assertIn("0 FAIL", doc)

        cef = router.execute(Intent("siem", "", [Action("defense", "siem_export", {"limit": 10})]))
        self.assertIn("CEF:0|OnixOS|ZeroTrust|", cef)
        self.assertIn("system.doctor", cef)

    def test_office_calc_enterprise_integrity(self):
        sheet = OnixCalcSheet.from_template("benchmark_so")
        vals = sheet.evaluate_all()
        self.assertEqual(vals["G11"], 9.3)
        self.assertEqual(vals["H11"], "ELITE")
        self.assertEqual(vals["H15"], "Onix OS")
        out_xlsx = os.path.join(self.tmpdir, "bench.xlsx")
        size = export_xlsx(sheet, out_xlsx)
        self.assertGreater(size, 1000)

        eng = FormulaEngine({"A1": "10", "A2": "20"})
        self.assertEqual(eng.evaluate_formula('=SEERRO(A1/0,"SAFE")'), "SAFE")
        self.assertEqual(eng.evaluate_formula('=CONTSE(A1:A2,"=20")'), 1)

    def test_vault_agent_zero_trust_and_redaction(self):
        from onixos.core.prompt_engine import PromptEngine, is_sensitive_command

        pol = PermissionPolicy(domain="work", role="operator")
        router = Router(build_agents(self.cfg, audit_log=self.audit, policy=pol), pol, audit_log=self.audit)
        res = router.execute(
            Intent("x", "", [Action("vault", "seal", {"key": "token_ci", "value": "sec-42", "passphrase": "Master!42"})]),
            confirm_fn=lambda _a: True,
        )
        self.assertIn("Encrypt-then-MAC", res)
        opened = router.execute(Intent("x", "", [Action("vault", "unseal", {"key": "token_ci", "passphrase": "Master!42"})]))
        self.assertIn("sec-42", opened)
        self.assertTrue(is_sensitive_command("cofre selar k v p"))
        self.assertTrue(is_sensitive_command("cofre abrir k p"))
        pe = PromptEngine()
        pe.record("cofre selar k segredo senha")
        self.assertNotIn("segredo", " ".join(pe.history))


if __name__ == "__main__":
    unittest.main()
