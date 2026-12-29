"""Suite de regressao para bugfixes e endurecimento (seguranca, crypto, router, calc e C11)."""

import base64
import os
import shutil
import socket
import struct
import tempfile
import threading
import unittest
import warnings
import zipfile
from unittest import mock

from onixos.config import Config
from onixos.core.file_lock import InterProcessFileLock
from onixos.core.intent import Action, Intent
from onixos.core.system_hub import OnixSystemHub
from onixos.core.time_travel import TimeTravelEngine
from onixos.core.toolchain_ecosystem import age_open_bytes, age_seal_bytes, rg_search_builtin
from onixos.office.engine import FormulaEngine
from onixos.security.capabilities import CapabilityBroker
from onixos.security.forensic_bundle import export_incident_bundle, verify_incident_bundle
from onixos.security.kali_suite import _check_resolved_ips_safe, tls_cert_audit
from onixos.security.vault import MAX_ITERATIONS, SecretVault, decrypt_secret, encrypt_secret


class TestBugfixesAndHardening(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="onix_bugfix_test_")
        self.cfg = Config(
            audit_log_path=os.path.join(self.tmpdir, "audit.jsonl"),
            fim_baseline_path=os.path.join(self.tmpdir, "fim.json"),
            canary_db_path=os.path.join(self.tmpdir, "canaries.json"),
            vault_path=os.path.join(self.tmpdir, "vault.json"),
            file_jail_roots=[self.tmpdir],
        )

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_forensic_bundle_returns_public_key_and_rejects_duplicate_zip_entries(self):
        hub = OnixSystemHub.boot(self.cfg)
        try:
            out_zip = os.path.join(self.tmpdir, "ir_pack.zip")
            exp = export_incident_bundle(out_zip, hub=hub, config=self.cfg)
            ver = verify_incident_bundle(out_zip)
            self.assertTrue(ver["ok"])
            self.assertEqual(len(ver["public_key_hex"]), 64)
            self.assertEqual(ver["public_key_hex"], exp["public_key_hex"])

            # ZIP com entrada duplicada deve ser rejeitado
            dup_zip = os.path.join(self.tmpdir, "dup_ir.zip")
            with warnings.catch_warnings():
                warnings.simplefilter("ignore", UserWarning)
                with zipfile.ZipFile(out_zip, "r") as zin, zipfile.ZipFile(dup_zip, "w") as zout:
                    for name in zin.namelist():
                        zout.writestr(name, zin.read(name))
                    zout.writestr("ips_status.json", b"{}")
            ver_dup = verify_incident_bundle(dup_zip)
            self.assertFalse(ver_dup["ok"])
            self.assertIn("duplicado", ver_dup["mismatches"])
        finally:
            hub.shutdown()

    def test_capability_broker_path_boundary_traversal_and_thread_safety(self):
        br = CapabilityBroker()
        cap = br.mint("files", "read", resource_prefix="/var/onix", ttl_seconds=60, max_uses=5)

        # Prefixos parecidos fora do limite de diretorio ou com '..' devem ser negados
        ok_sib, _ = br.verify_and_consume(cap, "files", "read", "/var/onix_evil/secret.txt")
        self.assertFalse(ok_sib)
        ok_trav, _ = br.verify_and_consume(cap, "files", "read", "/var/onix/../etc/passwd")
        self.assertFalse(ok_trav)
        with self.assertRaises(PermissionError):
            br.delegate(cap["id"], resource_prefix="/var/onix_evil")
        with self.assertRaises(PermissionError):
            br.delegate(cap["id"], resource_prefix="/var/onix/../etc")

        # Subcaminho legitimo e permitido
        ok_good, _ = br.verify_and_consume(cap, "files", "read", "/var/onix/docs/a.txt")
        self.assertTrue(ok_good)

        # Consumo atomico concorrente com max_uses=1
        one_shot = br.mint("files", "read", resource_prefix="/var/onix", ttl_seconds=60, max_uses=1)
        wins = []
        barrier = threading.Barrier(6)

        def _worker():
            barrier.wait()
            ok, _ = br.verify_and_consume(one_shot, "files", "read", "/var/onix/a.txt")
            if ok:
                wins.append(1)

        threads = [threading.Thread(target=_worker) for _ in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(len(wins), 1)
        with self.assertRaises(PermissionError):
            br.delegate(one_shot["id"], resource_prefix="/var/onix/sub", max_uses=1)

    def test_vault_max_iterations_concurrent_seal_and_age_authenticated_header(self):
        # Vault anti-DoS de iteracoes altas
        blob = encrypt_secret("segredo", "SenhaForte#1", iterations=10000)
        blob["iter"] = MAX_ITERATIONS + 1
        with self.assertRaises(ValueError):
            decrypt_secret(blob, "SenhaForte#1")

        # Seals concorrentes nao perdem chaves
        v = SecretVault(self.cfg.vault_path, iterations=10000)
        errs = []

        def _seal_k(idx):
            try:
                v.seal("key_%d" % idx, "val_%d" % idx, "Master#2026")
            except Exception as exc:
                errs.append(exc)

        threads = [threading.Thread(target=_seal_k, args=(i,)) for i in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        self.assertEqual(errs, [])
        self.assertEqual(len(v.list_keys()), 6)

        # age_seal_bytes / age_open_bytes autentica iteracoes e bloqueia downgrade
        tok = age_seal_bytes(b"dados-criticos", "AgePass#2026", iterations=10000)
        self.assertEqual(age_open_bytes(tok, "AgePass#2026"), b"dados-criticos")
        with self.assertRaises(ValueError):
            age_seal_bytes(b"x", "AgePass#2026", iterations=10)

        # Adulterar campo de iteracoes no cabecalho do token deve falhar
        raw = bytearray(base64.b64decode(tok.split(":", 1)[1]))
        raw[:4] = struct.pack(">I", 10001)
        tampered_tok = "ONIX-AGE-V1:" + base64.b64encode(bytes(raw)).decode("ascii")
        with self.assertRaises(ValueError):
            age_open_bytes(tampered_tok, "AgePass#2026")

    def test_interprocess_file_lock_is_reentrant_same_thread(self):
        target = os.path.join(self.tmpdir, "reentrant.dat")
        with InterProcessFileLock(target, timeout_s=1.0):
            with InterProcessFileLock(target, timeout_s=1.0):
                with open(target, "w", encoding="utf-8") as fh:
                    fh.write("ok")
        self.assertTrue(os.path.isfile(target))

    def test_time_travel_blob_validation_dir_move_rollback_and_deep_lookup(self):
        tt = TimeTravelEngine(os.path.join(self.tmpdir, "tt"))
        with self.assertRaises(ValueError):
            tt._read_blob("../../etc/passwd")

        # Move arquivo para dentro de uma pasta existente e reverte com rollback
        hub = OnixSystemHub.boot(self.cfg)
        try:
            src_f = os.path.join(self.tmpdir, "origem.txt")
            dst_dir = os.path.join(self.tmpdir, "subpasta")
            os.makedirs(dst_dir, exist_ok=True)
            with open(src_f, "w", encoding="utf-8") as fh:
                fh.write("CONTEUDO_MOVIDO")

            act = Action("files", "move", {"src": src_f, "dst": dst_dir}, description="mover para pasta")
            out = hub.router.execute(Intent("move", "", [act]), confirm_fn=lambda _a: True)
            self.assertIn("Item movido", out)
            moved_file = os.path.join(dst_dir, "origem.txt")
            self.assertTrue(os.path.isfile(moved_file))
            self.assertFalse(os.path.exists(src_f))

            mv_step = [s for s in hub.time_travel.list_steps(limit=10) if s["verb"] == "move"][-1]
            rb = hub.time_travel.rollback(mv_step["step_id"], config=self.cfg)
            self.assertTrue(rb["ok"])
            self.assertTrue(os.path.isfile(src_f))
            self.assertFalse(os.path.exists(moved_file))
        finally:
            hub.shutdown()

    def test_router_enforces_unveil_and_extended_pledge_map(self):
        hub = OnixSystemHub.boot(self.cfg)
        try:
            allowed_dir = os.path.join(self.tmpdir, "allowed")
            secret_dir = os.path.join(self.tmpdir, "secret")
            os.makedirs(allowed_dir, exist_ok=True)
            os.makedirs(secret_dir, exist_ok=True)
            f_ok = os.path.join(allowed_dir, "ok.txt")
            f_no = os.path.join(secret_dir, "no.txt")
            with open(f_ok, "w", encoding="utf-8") as fh:
                fh.write("visivel")
            with open(f_no, "w", encoding="utf-8") as fh:
                fh.write("oculto")

            hub.router.pledge_guard.unveil(allowed_dir, "r")
            hub.router.pledge_guard.unveil_lock()

            # Leitura dentro do unveil funciona
            r_ok = hub.router.execute(Intent("r1", "", [Action("files", "read", {"path": f_ok})]))
            self.assertIn("visivel", r_ok)
            # Leitura fora do unveil e bloqueada pelo Router
            r_no = hub.router.execute(Intent("r2", "", [Action("files", "read", {"path": f_no})]))
            self.assertIn("unveil(2)", r_no)
            # Escrita dentro de pasta unveil somente-leitura e bloqueada
            r_wr = hub.router.execute(
                Intent("w1", "", [Action("files", "write", {"path": f_ok, "content": "x"})]),
                confirm_fn=lambda _a: True,
            )
            self.assertIn("unveil(2)", r_wr)

            # Pledge restrito a stdio+rpath deve bloquear export_html_report e fim_baseline
            hub.router.pledge("stdio rpath")
            r_html = hub.router.execute(
                Intent("h1", "", [Action("defense", "export_html_report", {"path": os.path.join(allowed_dir, "r.html")})]),
                confirm_fn=lambda _a: True,
            )
            self.assertIn("pledge(2)", r_html)
        finally:
            hub.shutdown()

    def test_files_agent_blocks_self_copy_and_self_move(self):
        hub = OnixSystemHub.boot(self.cfg)
        try:
            d1 = os.path.join(self.tmpdir, "folder_a")
            os.makedirs(d1, exist_ok=True)
            with open(os.path.join(d1, "doc.txt"), "w", encoding="utf-8") as fh:
                fh.write("ola")

            c_out = hub.router.execute(
                Intent("cp", "", [Action("files", "copy", {"src": d1, "dst": os.path.join(d1, "nested")})]),
                confirm_fn=lambda _a: True,
            )
            self.assertIn("[ERRO]", c_out)

            m_out = hub.router.execute(
                Intent("mv", "", [Action("files", "move", {"src": d1, "dst": os.path.join(d1, "nested")})]),
                confirm_fn=lambda _a: True,
            )
            self.assertIn("[ERRO]", m_out)

            hits = rg_search_builtin("ola", d1)
            self.assertEqual(len(hits), 1)
        finally:
            hub.shutdown()

    def test_office_calc_short_circuit_error_propagation_and_dos_bounds(self):
        fe = FormulaEngine({"A1": "0", "B1": "=1/0", "C1": "5"})
        # Curto-circuito em SE e SECONJUNTO evita divisao por zero no ramo nao executado
        self.assertEqual(fe.evaluate_formula("=SE(A1=0, 42, 10/A1)"), 42)
        self.assertEqual(fe.evaluate_formula("=SECONJUNTO(A1=0, 99, A1>0, 10/A1)"), 99)
        # Propagacao de erro em comparacoes
        self.assertEqual(fe.evaluate_formula("=B1=0"), "#DIV/0!")
        # Limites anti-DoS em exponenciacao e funcoes financeiras
        self.assertEqual(fe.evaluate_formula("=9^9999"), "#NUM!")
        self.assertEqual(fe.evaluate_formula("=POTENCIA(2, 5000)"), "#NUM!")
        self.assertEqual(fe.evaluate_formula("=VF(0.1, 50000, 10)"), "#NUM!")
        # Linha 0 nao deve ser confundida com celula valida
        self.assertEqual(fe.evaluate_formula("=SE(C1>0, 100/C1, 0)"), 20)

    def test_ssrf_dns_rebinding_and_ipv6_host_parsing(self):
        fake_dns = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 0))]
        with mock.patch("socket.getaddrinfo", return_value=fake_dns):
            with self.assertRaises(PermissionError):
                _check_resolved_ips_safe("rebind.attacker.example")

        with self.assertRaises(PermissionError):
            tls_cert_audit("[fe80::1]:443", timeout=0.5)

    def test_c11_seccomp_denies_arch_mismatch(self):
        c_path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "native", "onix-sandbox-c", "onix_sandbox.c",
        )
        with open(c_path, "r", encoding="ascii") as fh:
            src = fh.read()
        idx = src.index("offsetof(struct seccomp_data, arch)")
        snippet = src[idx : idx + 320]
        self.assertIn("SECCOMP_RET_ERRNO", snippet)
        self.assertNotIn("SECCOMP_RET_ALLOW", snippet)


if __name__ == "__main__":
    unittest.main()
