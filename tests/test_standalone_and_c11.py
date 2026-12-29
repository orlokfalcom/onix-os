"""Suite modular de Instalacao Standalone, Bundle .pyz e Ponte Nativa FFI."""

import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from install_onix_standalone import build_zipapp_bundle, install_standalone
from onixos import __version__
from onixos.core.platform_compat import get_portable_dirs, platform_profile
from onixos.security.native_bridge import get_native_bridge


class TestStandaloneAndNativeBridge(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="onix_stand_test_")

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_portable_dirs_and_platform_profile(self):
        prof = platform_profile()
        self.assertTrue(prof["standalone_capable"])
        self.assertFalse(prof["external_os_dependency"])
        dirs = get_portable_dirs(portable_root=self.tmpdir)
        self.assertEqual(dirs["mode"], "portable")
        self.assertTrue(dirs["config_dir"].startswith(os.path.abspath(self.tmpdir)))

    def test_zipapp_bundle_executes_independently(self):
        pyz_path = os.path.join(self.tmpdir, "onix_test.pyz")
        res = build_zipapp_bundle(pyz_path)
        self.assertTrue(res["ok"])
        proc = subprocess.run(
            [sys.executable, pyz_path, "--version"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0)
        self.assertIn(__version__, proc.stdout)

    def test_standalone_install_generates_config_and_6_launchers(self):
        prefix = os.path.join(self.tmpdir, "onix_prefix")
        res = install_standalone(prefix, domain="work", role="operator", verify=False)
        self.assertTrue(res["ok"])
        self.assertTrue(os.path.isfile(res["config_path"]))
        self.assertGreaterEqual(len(res["launchers"]), 6)

    def test_native_bridge_entropy_and_trojan_scan(self):
        br = get_native_bridge()
        st = br.status()
        self.assertIn("c_active", st)
        ent_low = br.shannon_entropy(b"AAAAAAAAAAAAAAAA")
        ent_hi = br.shannon_entropy(bytes(range(256)))
        self.assertLess(ent_low, 0.1)
        self.assertGreater(ent_hi, 7.9)
        self.assertTrue(br.scan_trojan_flags("normal \u202e hidden") != 0)
        self.assertEqual(br.scan_trojan_flags("codigo ASCII normal 100%"), 0)


if __name__ == "__main__":
    unittest.main()
