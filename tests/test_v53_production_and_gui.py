"""Suite v5.3: Ed25519 persistente, Prune, Memoria 64D, Auto-Save REM e Smoke Test 11 Apps GUI."""

import os
import shutil
import tempfile
import unittest

from onixos.config import Config
from onixos.core.system_hub import OnixSystemHub
from onixos.core.time_travel import TimeTravelEngine
from onixos.security.ed25519 import verify_manifest
from onixos.shell.desktop_widgets import DESKTOP_ICONS, _lerp_color


class TestV53ProductionAndDesktopApps(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="onix_v53_test_")

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_time_travel_persistent_ed25519_key_and_orphan_prune(self):
        store = os.path.join(self.tmpdir, ".tt_store")
        tt1 = TimeTravelEngine(store)
        f_doc = os.path.join(self.tmpdir, "doc.txt")
        with open(f_doc, "w", encoding="utf-8") as fh:
            fh.write("original")

        from onixos.core.intent import Action

        act = Action("files", "write", {"path": f_doc, "content": "novo"})
        snaps = tt1.capture_pre_state(act)
        step = tt1.record_step(act, "ALLOW", "work", "operator", 1.2, snaps, "ok")
        signed, pub1, ok1, _ = tt1.export_proof(step["step_id"])
        self.assertTrue(ok1)

        # Nova instancia (simulando novo boot) deve carregar a MESMA chave publica Ed25519
        tt2 = TimeTravelEngine(store)
        self.assertEqual(tt2.public_key_hex, pub1)
        ok_cross, _ = verify_manifest(signed, expected_public_key_hex=tt2.public_key_hex)
        self.assertTrue(ok_cross)

        # Cria blob orfao nao referenciado e valida prune_orphan_blobs()
        orphan = os.path.join(tt2.blobs_dir, "deadbeef" * 8)
        with open(orphan, "wb") as fh:
            fh.write(b"ORPHAN_DATA_12345")
        pr = tt2.prune_orphan_blobs()
        self.assertEqual(pr["removed"], 1)
        self.assertGreaterEqual(pr["kept"], 1)
        self.assertFalse(os.path.exists(orphan))

    def test_hybrid_64d_semantic_memory_synonyms_and_rem_autosave(self):
        cfg = Config(
            audit_log_path=os.path.join(self.tmpdir, "audit.jsonl"),
            file_jail_roots=[self.tmpdir],
        )
        hub = OnixSystemHub.boot(cfg)
        try:
            # Memoriza com termos A e busca com sinonimos B (sem substring exata!)
            hub.core.brain.remember("blindagem de ficheiros com rollback instantaneo", tags="teste-v53")
            hits = hub.core.brain.memory.search("protecao de documentos para desfazer", top_k=3, min_score=0.10)
            self.assertTrue(any("blindagem de ficheiros" in h["content"] for h in hits), "Hits: %s" % hits)

            # Gera atividade cerebral e verifica auto-save REM no shutdown()
            hub.core.interpret("pensar o que e zero-trust")
            self.assertGreater(hub.core.brain.connectome.session_passes, 0)
            plast_path = hub.core.brain.connectome.plasticity_path
        finally:
            hub.shutdown()
        self.assertTrue(os.path.isfile(plast_path))

    def test_desktop_widgets_and_all_11_apps_smoke(self):
        self.assertEqual(len(DESKTOP_ICONS), 11)
        self.assertIn(("BRAIN", "Onix IA", "brain"), DESKTOP_ICONS)
        self.assertEqual(_lerp_color("#000000", "#ffffff", 0.5), "#7f7f7f")

        try:
            import tkinter as tk
        except Exception:
            self.skipTest("tkinter indisponivel")

        # Verifica se existe display grafico disponivel (Windows ou WSLg/X11)
        try:
            probe = tk.Tk()
            probe.withdraw()
            probe.destroy()
        except tk.TclError:
            self.skipTest("DISPLAY grafico indisponivel neste ambiente headless")

        from onixos.shell.gui import OnixDesktop

        cfg = Config(
            audit_log_path=os.path.join(self.tmpdir, "gui_audit.jsonl"),
            file_jail_roots=[self.tmpdir],
        )
        hub = OnixSystemHub.boot(cfg)
        desk = OnixDesktop(cfg, hub.core, hub.origin, hub.router, prompt_engine=hub.prompt_engine)
        opened = []
        errors = []
        orig_mainloop = tk.Tk.mainloop

        def patched_mainloop(root_self, n=0):
            def _open_all():
                try:
                    for key, fn in list(getattr(desk, "_app_launchers", {}).items()):
                        try:
                            fn()
                            opened.append(key)
                        except Exception as exc:
                            errors.append("%s: %s" % (key, exc))
                    root_self.update_idletasks()
                finally:
                    try:
                        root_self.destroy()
                    except tk.TclError:
                        pass

            root_self.after(150, _open_all)
            return orig_mainloop(root_self, n)

        tk.Tk.mainloop = patched_mainloop
        try:
            desk.run()
        finally:
            tk.Tk.mainloop = orig_mainloop
            hub.shutdown()

        self.assertEqual(errors, [], "Erros ao abrir apps Desktop: %s" % errors)
        self.assertEqual(len(opened), 11, "Esperados 11 apps abertos, obteve: %s" % opened)


if __name__ == "__main__":
    unittest.main()
