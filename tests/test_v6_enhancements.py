"""Suite abrangente de testes v6.0 (Crypto/Shamir/Merkle/OPA, Time-Travel Branches/Matrix, MITRE/Chaos/Quarantine, KG/RAG/DLP/Swarm, Office Pro v6, Plugin SDK, P2P SAS, MCP 24 Tools)."""

import json
import os
import shutil
import tempfile
import time
import unittest

from onixos.brain import OnixBrain
from onixos.brain.knowledge_graph import LocalKnowledgeGraph, WorkspaceRAGIndex, redact_pii_and_secrets
from onixos.config import Config
from onixos.core.intent import Action, Intent
from onixos.core.mcp_server import OnixMCPServer
from onixos.core.plugin_sdk import SignedPluginRegistry, build_plugin_manifest, sign_plugin_manifest
from onixos.core.swarm_orchestrator import ZeroTrustSwarm
from onixos.core.system_hub import OnixSystemHub
from onixos.office.engine import (
    FormulaEngine,
    OnixCalcSheet,
    OnixSlidesDeck,
    OnixWriterDoc,
    build_executive_deck_from_hub,
    render_svg_chart,
)
from onixos.security.active_defense import generate_honeycreds
from onixos.security.crypto_advanced import (
    DeclarativePolicyEngine,
    MerkleTree,
    build_signed_merkle_anchor,
    shamir_recover_secret,
    shamir_split_secret,
    verify_merkle_proof,
)
from onixos.security.ed25519 import generate_keypair
from onixos.security.redteam_sim import run_chaos_drill
from onixos.security.sync_bundle import generate_sas_code, lan_sync_handshake
from onixos.security.vault import SecretVault


class TestV6Enhancements(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="onix_v6_test_")
        self.cfg = Config(
            audit_log_path=os.path.join(self.tmpdir, "audit.jsonl"),
            fim_baseline_path=os.path.join(self.tmpdir, "fim.json"),
            canary_db_path=os.path.join(self.tmpdir, "canaries.json"),
            vault_path=os.path.join(self.tmpdir, "vault.json"),
            file_jail_roots=[self.tmpdir],
        )

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_shamir_sss_merkle_tree_and_declarative_policy(self):
        # Shamir 3-de-5
        secret = b"ONIX-MASTER-KEY-2026-ZERO-TRUST"
        shares = shamir_split_secret(secret, threshold=3, shares=5)
        self.assertEqual(len(shares), 5)
        self.assertEqual(shamir_recover_secret([shares[0], shares[2], shares[4]]), secret)
        self.assertEqual(shamir_recover_secret([shares[1], shares[3], shares[4]]), secret)
        with self.assertRaises(ValueError):
            shamir_recover_secret([shares[0], shares[1]])

        # Merkle Tree + O(log n) inclusion proof + Ed25519 anchor
        items = ["ev-%d" % i for i in range(9)]
        tree = MerkleTree(items)
        proof_4 = tree.get_proof(4)
        self.assertTrue(verify_merkle_proof("ev-4", proof_4, tree.root))
        self.assertFalse(verify_merkle_proof("ev-4-tampered", proof_4, tree.root))
        anc = build_signed_merkle_anchor(items, source_name="test")
        self.assertTrue(anc["verified"])
        self.assertEqual(anc["anchor"]["payload"]["merkle_root"], tree.root)

        # Declarative Policy Engine (OPA/Rego-lite)
        dp = DeclarativePolicyEngine()
        dp.add_rule({
            "id": "no-night-write",
            "effect": "deny",
            "agents": ["files"],
            "verbs": ["write"],
            "hours_utc": [22, 6],
            "reason": "bloqueio noturno",
        })
        self.assertEqual(dp.evaluate("files", "write", now_hour_utc=23)["decision"], "deny")
        self.assertEqual(dp.evaluate("files", "write", now_hour_utc=14)["decision"], "allow")

    def test_vault_ttl_shamir_and_audit_log_rotation(self):
        v = SecretVault(self.cfg.vault_path, iterations=10000)
        v.seal("ephemeral", "TEMP_TOKEN_123", "Pass#2026", ttl_seconds=60)
        self.assertEqual(v.unseal("ephemeral", "Pass#2026"), "TEMP_TOKEN_123")
        # Forca expiracao retroativa no JSON
        with open(self.cfg.vault_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        data["entries"]["ephemeral"]["expires_epoch"] = int(time.time()) - 5
        with open(self.cfg.vault_path, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        with self.assertRaises(KeyError):
            v.unseal("ephemeral", "Pass#2026")

        shares = SecretVault.split_master_passphrase("MasterPass#99", threshold=2, shares=3)
        self.assertEqual(SecretVault.recover_master_passphrase([shares[0], shares[2]]), "MasterPass#99")

        hub = OnixSystemHub.boot(self.cfg)
        try:
            hub.audit_log.record("system", "info", "ALLOW", "ev1")
            hub.audit_log.record("system", "info", "ALLOW", "ev2")
            anc = hub.audit_log.merkle_anchor()
            self.assertTrue(anc["verified"])
            rot = hub.audit_log.rotate_if_needed(max_bytes=10)
            self.assertTrue(rot["rotated"])
            self.assertTrue(os.path.isfile(rot["archive_path"]))
            ok_chain, _, _ = hub.audit_log.verify_chain()
            self.assertTrue(ok_chain)
        finally:
            hub.shutdown()

    def test_time_travel_v6_zlib_branches_matrix_replay_and_burst_rollback(self):
        hub = OnixSystemHub.boot(self.cfg)
        try:
            # Escreve 3 arquivos grandes repetitivos (compressao zlib ativa)
            targets = []
            for i in range(3):
                p = os.path.join(self.tmpdir, "burst_%d.txt" % i)
                targets.append(p)
                _, out = hub.run("escrever %s : %s" % (p, "ONIX_DATA_" * 40), confirm_fn=lambda _a: True)
                self.assertIn("Arquivo gravado", out)

            steps = [s for s in hub.time_travel.list_steps(limit=10) if s["verb"] == "write"]
            mat = hub.time_travel.replay_matrix(steps[-1]["step_id"], hub.router)
            self.assertEqual(mat["matrix"]["work"]["operator"], "ALLOW")
            self.assertEqual(mat["matrix"]["untrusted"]["operator"], "DENY")
            self.assertEqual(mat["matrix"]["work"]["viewer"], "DENY")

            # Branches ("Git para o SO")
            hub.time_travel.create_branch("exp1", files=[targets[0]], config=self.cfg)
            branch_f = os.path.join(self.tmpdir, "staged_only.txt")
            hub.time_travel.stage_in_branch("exp1", branch_f, "BRANCH_CONTENT", config=self.cfg)
            self.assertFalse(os.path.exists(branch_f))
            hub.time_travel.merge_branch("exp1", config=self.cfg)
            self.assertTrue(os.path.isfile(branch_f))
            self.assertEqual(len(hub.time_travel.list_branches()), 1)
            self.assertTrue(hub.time_travel.discard_branch("exp1"))

            # Burst rollback remove os 3 arquivos criados
            rb = hub.time_travel.rollback_last_burst(count=3, config=self.cfg)
            self.assertTrue(rb["ok"])
            self.assertEqual(rb["reverted_count"], 3)
            for p in targets:
                self.assertFalse(os.path.exists(p))

            # Merkle anchor sobre timeline
            anc = hub.time_travel.merkle_anchor()
            self.assertTrue(anc["verified"])
        finally:
            hub.shutdown()

    def test_mitre_heatmap_surgical_quarantine_honeycreds_and_chaos_drill(self):
        hub = OnixSystemHub.boot(self.cfg)
        try:
            # Quarentena cirurgica isola apenas o agente 'apps'
            hub.router.active_defense.quarantine_entity("agent", "apps", "teste quarentena")
            q_out = hub.router.execute(Intent("q1", "", [Action("apps", "launch_plan", {"app": "notepad"})]))
            self.assertIn("[QUARENTENA-IPS]", q_out)
            # Outros agentes continuam funcionando normalmente
            ok_sys = hub.router.execute(Intent("q2", "", [Action("system", "info", {})]))
            self.assertIn("Sistema", ok_sys)
            hub.router.active_defense.release_quarantine("agent", "apps")

            # MITRE ATT&CK Heatmap (JSON + SVG)
            hub.router.active_defense.record_incident("reverse_shell", "CRITICAL", "test", "unit")
            hm = hub.router.active_defense.mitre_heatmap()
            self.assertGreaterEqual(hm["techniques_covered"], 12)
            self.assertGreaterEqual(hm["total_hits"], 1)
            svg = hub.router.active_defense.format_mitre_heatmap("svg")
            self.assertIn("<svg", svg)
            self.assertIn("T1059.004", svg)

            # Honeycreds
            hc = generate_honeycreds(self.tmpdir)
            self.assertEqual(len(hc), 2)
            self.assertTrue(all(os.path.isfile(x["path"]) for x in hc))

            # Purple Team Chaos Drill
            drill = run_chaos_drill()
            self.assertEqual(drill["score_pct"], 100.0)
            self.assertGreaterEqual(len(drill["mitre_techniques_verified"]), 8)
        finally:
            hub.shutdown()

    def test_brain_explain_knowledge_graph_workspace_rag_dlp_and_swarm(self):
        # DLP privacy redactor
        dlp = redact_pii_and_secrets("Contato: alice@corp.example CPF 123.456.789-00 key=AKIA1234567890ABCDEF")
        self.assertFalse(dlp["clean"])
        self.assertGreaterEqual(dlp["redactions_count"], 3)
        self.assertNotIn("alice@corp.example", dlp["redacted"])
        self.assertNotIn("AKIA1234567890ABCDEF", dlp["redacted"])

        # Knowledge Graph local
        kg = LocalKnowledgeGraph(":memory:")
        try:
            kg.add_edge("step-0001", "modificou", "relatorio.md", kind="time_travel")
            kg.add_edge("T1486", "bloqueado_por", "ActiveDefenseEngine", kind="mitre")
            hits = kg.query_entity("T1486")
            self.assertEqual(len(hits), 1)
            self.assertIn("ActiveDefenseEngine", kg.format_query("T1486"))
        finally:
            kg.close()

        # Workspace RAG sob File Jail
        doc_p = os.path.join(self.tmpdir, "arquitetura.md")
        with open(doc_p, "w", encoding="utf-8") as fh:
            fh.write("# Onix Zero-Trust\nArquitetura com Merkle Tree, Shamir Secret Sharing e Time-Travel Branches.\n")
        rag = WorkspaceRAGIndex(self.tmpdir, config=self.cfg)
        self.assertGreaterEqual(rag.build(), 1)
        res = rag.search("Merkle Shamir Branches", top_k=3)
        self.assertGreaterEqual(len(res), 1)
        self.assertEqual(res[0]["file"], "arquitetura.md")

        # Brain explainability
        br = OnixBrain()
        ans = br.think("calcule 20 * 5 + 12", explain=True)
        self.assertIsNotNone(ans["explanation"])
        self.assertIn("[Explicabilidade 16D]", ans["reply"])

        # ZeroTrustSwarm (Auditor -> Planner -> Executor seL4)
        hub = OnixSystemHub.boot(self.cfg)
        try:
            sw = ZeroTrustSwarm(hub)
            target_sw = os.path.join(self.tmpdir, "swarm_out.txt")
            mission = sw.run_mission(
                goal="criar nota segura",
                audit_actions=[Action("files", "list", {"path": self.tmpdir})],
                exec_actions=[Action("files", "write", {"path": target_sw, "content": "SWARM_OK"})],
                confirm_fn=lambda _a: True,
                resource_prefix=self.tmpdir,
            )
            self.assertTrue(mission["ok"])
            self.assertIn("[DRY-RUN]", mission["plan_output"])
            self.assertTrue(os.path.isfile(target_sw))
        finally:
            hub.shutdown()

    def test_office_pro_v6_cross_sheet_dag_svg_chart_writer_sign_and_exec_deck(self):
        # Multi-aba cross-sheet + novas funcoes (TIR, CORREL, FILTER, SORT, SPARKLINE, STDEVP)
        wb = OnixCalcSheet(
            title="Financeiro v6",
            sheets={
                "Dados": {"A1": "Item", "B1": "Valor", "A2": "Alpha", "B2": "100", "A3": "Beta", "B3": "250", "A4": "Gama", "B4": "150"},
                "Resumo": {
                    "A1": "=Dados!B2 * 2",
                    "A2": "=SOMA(Dados!B2:B4)",
                    "A3": "=FILTRAR(Dados!B2:B4, \">120\")",
                    "A4": "=ORDENAR(Dados!B2:B4, -1)",
                    "A5": "=SPARKLINE(Dados!B2:B4)",
                },
            },
            active_sheet="Resumo",
        )
        vals = wb.evaluate_all()
        self.assertEqual(vals["A1"], 200)
        self.assertEqual(vals["A2"], 500)
        self.assertEqual(vals["A3"], "250, 150")
        self.assertEqual(vals["A4"], "250, 150, 100")
        self.assertEqual(len(vals["A5"]), 3)

        fe = FormulaEngine({"A1": "-100", "A2": "60", "A3": "60", "B1": "1", "B2": "2", "B3": "3", "C1": "2", "C2": "4", "C3": "6"})
        self.assertAlmostEqual(fe.evaluate_formula("=TIR(A1:A3)"), 0.130662, places=3)
        self.assertAlmostEqual(fe.evaluate_formula("=CORREL(B1:B3, C1:C3)"), 1.0, places=4)
        self.assertAlmostEqual(fe.evaluate_formula("=DESVPADP(10, 10, 10)"), 0.0, places=4)

        # SVG Charts (bar, line, pie)
        for kind in ("bar", "line", "pie"):
            svg = render_svg_chart(["Q1", "Q2", "Q3"], [10, 25, 18], kind=kind, title="Receita")
            self.assertIn("<svg", svg)
            self.assertIn("Receita", svg)

        # Writer v2: TOC, Markdown table/code, Ed25519 sign/verify
        doc = OnixWriterDoc(
            title="Spec v6",
            body="# Intro\n\n## Arquitetura\n| Modulo | Status |\n|---|---|\n| Core | OK |\n\n```python\nprint('ok')\n```\n",
        )
        self.assertEqual(len(doc.table_of_contents()), 2)
        html_out = doc.to_html()
        self.assertIn("<table>", html_out)
        self.assertIn("<pre><code>", html_out)
        priv, pub = generate_keypair()
        signed_doc = doc.sign_ed25519(priv)
        ok_doc, _ = OnixWriterDoc.verify_signed(signed_doc, expected_public_key_hex=pub)
        self.assertTrue(ok_doc)

        # Slides v2: Presenter notes + Executive Deck from Hub
        hub = OnixSystemHub.boot(self.cfg)
        try:
            deck = build_executive_deck_from_hub(hub)
            self.assertEqual(len(deck.slides), 3)
            slide_html = deck.to_html_slideshow()
            self.assertIn("presenter-bar", slide_html)
            self.assertIn("toggleNotes", slide_html)
        finally:
            hub.shutdown()

    def test_signed_plugin_sdk_p2p_sas_and_mcp_24_tools(self):
        priv, pub = generate_keypair()
        reg = SignedPluginRegistry(trusted_pubkeys={pub})
        man = build_plugin_manifest("audit_ext", "1.0.0", "OnixLab", ["inspect"], ["stdio", "rpath"], "Plugin seguro")
        env = sign_plugin_manifest(man, priv)
        info = reg.register(env)
        self.assertEqual(info["plugin_id"], "audit_ext")

        # Plugin solicitando verbo destrutivo ou pledge 'exec' deve ser rejeitado
        bad_man = build_plugin_manifest("evil_ext", "1.0.0", "Bad", ["delete"], ["stdio"])
        with self.assertRaises(PermissionError):
            reg.register(sign_plugin_manifest(bad_man, priv))
        bad_pledge = build_plugin_manifest("exec_ext", "1.0.0", "Bad", ["run"], ["stdio", "exec"])
        with self.assertRaises(PermissionError):
            reg.register(sign_plugin_manifest(bad_pledge, priv))

        # P2P LAN Sync SAS simetrico
        _, pub_b = generate_keypair()
        sas1 = generate_sas_code(pub, pub_b)
        sas2 = generate_sas_code(pub_b, pub)
        self.assertEqual(sas1, sas2)
        hs = lan_sync_handshake(pub, pub_b)
        self.assertEqual(hs["sas_code"], sas1)

        # MCP 24 tools + scoped allowed_tools + onix_dlp_redact + 9P /onix/mitre & /onix/merkle
        hub = OnixSystemHub.boot(self.cfg)
        try:
            mcp_all = OnixMCPServer(hub, allow_mutations=False)
            tools = mcp_all.handle_request({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]
            self.assertGreaterEqual(len(tools), 24)
            r_dlp = mcp_all.handle_request({
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "onix_dlp_redact", "arguments": {"text": "email bob@test.com"}},
            })
            self.assertIn("[REDACTED_EMAIL]", r_dlp["result"]["content"][0]["text"])

            mcp_scoped = OnixMCPServer(hub, allow_mutations=False, allowed_tools={"onix_hub_status"})
            self.assertEqual(len(mcp_scoped.handle_request({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})["result"]["tools"]), 1)
            denied = mcp_scoped.handle_request({
                "jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": {"name": "onix_mitre_heatmap", "arguments": {}},
            })
            self.assertIn("error", denied)

            _, p9_mitre = hub.run("9p /onix/mitre")
            _, p9_merkle = hub.run("9p /onix/merkle")
            _, p9_plugins = hub.run("9p /onix/plugins")
            self.assertIn("MITRE", p9_mitre)
            self.assertIn("root=", p9_merkle)
            self.assertIn("Plugin SDK", p9_plugins)
        finally:
            hub.shutdown()


if __name__ == "__main__":
    unittest.main()
