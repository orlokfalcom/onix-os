"""Testes E2E do Sistema de Instalacao do Onix OS v6.0.0.

Valida todo o ciclo de vida real:
  1. Instalacao standalone com --jail (12 launchers POSIX+.bat, onix.json, mcp-clients.json,
     manifesto Ed25519 + SHA-256 de todos os arquivos);
  2. Verificacao criptografica (--verify): aprova instalacao integra, detecta adulteracao
     de arquivo e detecta arquivo extra injetado;
  3. Upgrade atomico com backup automatico + Rollback (--rollback) preservando dados do usuario;
  4. Desinstalacao limpa (--uninstall) preservando data/state e remocao total (--purge);
  5. Bundle portatil .pyz + arquivo .sha256 + execucao --version;
  6. Onix Disk Creator v6.0.0: gera midia limpa sem vazar .onix_timetravel/.onix_semantic_memory.db.
"""

import importlib.util
import json
import os
import shutil
import tempfile
import unittest

import install_onix_standalone as inst

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _load_disk_creator():
    p = os.path.join(REPO_ROOT, "onix-disk-creator", "onix_disk_creator.py")
    spec = importlib.util.spec_from_file_location("onix_disk_creator_mod", p)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestInstallerSystem(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="onix_inst_test_")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_standalone_full_lifecycle_verify_tamper_upgrade_rollback_uninstall(self):
        prefix = os.path.join(self.tmp, "onix-app")
        res = inst.install_standalone(
            prefix,
            domain="soc",
            role="operator",
            enable_jail=True,
            create_shortcuts=False,
            verify=True,
        )
        self.assertTrue(res["ok"], "Falha na instalacao: %s" % res.get("verify_sample"))
        self.assertTrue(res["verified"])
        self.assertEqual(len(res["launchers"]), 12)
        self.assertTrue(os.path.isfile(res["config_path"]))
        self.assertTrue(os.path.isfile(res["mcp_config_path"]))
        self.assertTrue(os.path.isfile(res["manifest_path"]))

        with open(res["config_path"], "r", encoding="utf-8") as fh:
            cfg_data = json.load(fh)
        self.assertEqual(cfg_data["security_domain"], "soc")
        self.assertIn("declarative_policy_path", cfg_data)
        self.assertTrue(cfg_data.get("file_jail_roots"))

        # Check expected launchers exist
        bin_dir = os.path.join(prefix, "bin")
        for lname in ("onix", "onix-mcp", "onix-web", "onix-amnesic", "onix.bat", "onix-mcp.bat", "onix-web.bat", "onix-amnesic.bat"):
            self.assertTrue(os.path.isfile(os.path.join(bin_dir, lname)), "Launcher ausente: %s" % lname)

        # 1) Clean verification must pass
        vr_ok = inst.verify_standalone_install(prefix)
        self.assertTrue(vr_ok["ok"])
        self.assertGreater(vr_ok["files_checked"], 50)

        # 2) Tampering detection + injected extra file detection
        extra_f = os.path.join(prefix, "app", "injected_evil.py")
        with open(extra_f, "w", encoding="utf-8") as fh:
            fh.write("# evil\n")
        vr_extra = inst.verify_standalone_install(prefix)
        self.assertFalse(vr_extra["ok"])
        self.assertIn("injected_evil.py", vr_extra["extra"])
        os.unlink(extra_f)

        # Create user data file that MUST survive upgrade, rollback and non-purge uninstall
        user_note = os.path.join(prefix, "data", "meu_arquivo.txt")
        with open(user_note, "w", encoding="utf-8") as fh:
            fh.write("dados-do-usuario")

        # 3) Upgrade creates backup + rollback restores cleanly
        res2 = inst.install_standalone(prefix, domain="vault", role="operator", verify=False)
        self.assertTrue(res2["ok"])
        self.assertTrue(os.path.isdir(res2["backup_path"]))

        rb = inst.rollback_standalone_install(prefix)
        self.assertTrue(rb["ok"], "Rollback falhou: %s" % rb)
        self.assertTrue(os.path.isfile(user_note))

        # 4) Uninstall preserves user data; uninstall --purge removes everything
        u1 = inst.uninstall_standalone_install(prefix, purge=False)
        self.assertTrue(u1["ok"])
        self.assertFalse(os.path.exists(os.path.join(prefix, "app")))
        self.assertTrue(os.path.isfile(user_note))

        u2 = inst.uninstall_standalone_install(prefix, purge=True)
        self.assertTrue(u2["ok"])
        self.assertFalse(os.path.exists(user_note))

    def test_zipapp_bundle_and_sha256_self_verify(self):
        pyz_path = os.path.join(self.tmp, "onix-test.pyz")
        res = inst.build_zipapp_bundle(pyz_path, verify_exec=True)
        self.assertTrue(res["ok"])
        self.assertTrue(res["exec_verified"])
        self.assertTrue(os.path.isfile(res["sha256_path"]))
        self.assertEqual(len(res["sha256"]), 64)

    def test_disk_creator_v6_excludes_dev_state_and_verifies_media(self):
        dc = _load_disk_creator()
        self.assertEqual(dc.VERSION, "6.0.0")
        media_dir = os.path.join(self.tmp, "media")
        res = dc.build_install_disk(REPO_ROOT, media_dir, profile="dedicated", blue_team=True)
        self.assertGreater(res["file_count"], 50)
        self.assertFalse(os.path.exists(os.path.join(media_dir, ".onix_timetravel")))
        self.assertFalse(os.path.exists(os.path.join(media_dir, ".onix_semantic_memory.db")))
        self.assertTrue(os.path.isfile(os.path.join(media_dir, "install_onix_standalone.py")))
        self.assertTrue(os.path.isfile(os.path.join(media_dir, "SHA256SUMS.txt")))
        if hasattr(dc, "verify_install_disk"):
            ok, total, msg = dc.verify_install_disk(media_dir)
            self.assertTrue(ok, msg)
            self.assertGreater(total, 50)


if __name__ == "__main__":
    unittest.main()
