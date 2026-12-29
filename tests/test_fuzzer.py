"""Fuzzer Deterministico Continuo & Testes de Propriedade (100% stdlib).

Exercita parsers criticos do Onix OS contra entradas aleatorias, truncadas,
profundamente aninhadas e maliciosas sem lancar excecoes nao tratadas nem hangs:
  - FormulaEngine (Onix Calc)
  - PromptEngine (sanitizacao, encadeamento, templates)
  - ActiveDefenseEngine (deobfuscate_payload / deep_threat_scan)
  - OnixMCPServer (JSON-RPC 2.0)
  - Shamir Secret Sharing (propriedade: quaisquer K fragmentos reconstroem segredo)
"""

import random
import unittest

from onixos.core.mcp_server import OnixMCPServer
from onixos.core.prompt_engine import PromptEngine
from onixos.core.stub_core import StubCore
from onixos.office.engine import FormulaEngine
from onixos.security.active_defense import deep_threat_scan, deobfuscate_payload
from onixos.security.crypto_advanced import shamir_recover_secret, shamir_split_secret


class TestDeterministicFuzzer(unittest.TestCase):
    def test_fuzz_calc_formula_engine_never_crashes_or_hangs(self):
        rng = random.Random(20260601)
        alphabet = list("=+-*/^().,'\"!:ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789#<> ")
        fe = FormulaEngine({"A1": "10", "B1": "0", "C1": "=A1+1"})
        for _ in range(150):
            expr = "=" + "".join(rng.choice(alphabet) for _ in range(rng.randint(1, 36)))
            res = fe.evaluate_formula(expr)
            self.assertIsNotNone(res)

    def test_fuzz_prompt_engine_and_d8_deobfuscation_never_crash(self):
        rng = random.Random(20260602)
        pe = PromptEngine()
        core = StubCore()
        chars = list("abcXYZ0123;\"'$%\\/()[]{}`<>!@#\x00\x1b\u200b\u202e\n\r ")
        for _ in range(120):
            sample = "".join(rng.choice(chars) for _ in range(rng.randint(1, 64)))
            deob = deobfuscate_payload(sample)
            self.assertIn("normalized", deob)
            scan = deep_threat_scan(sample)
            self.assertIn("risk_level", scan)
            intent = pe.interpret(core, sample)
            self.assertIsNotNone(intent)

    def test_fuzz_mcp_jsonrpc_malformed_requests_return_valid_error(self):
        class _DummyHub:
            config = None
            router = None
            core = StubCore()

        mcp = OnixMCPServer(_DummyHub(), allow_mutations=False)
        malformed = [
            None,
            [],
            "text",
            123,
            {},
            {"jsonrpc": "1.0", "id": 1, "method": "ping"},
            {"jsonrpc": "2.0", "id": 2, "method": ""},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": "bad"},
            {"jsonrpc": "2.0", "id": 4, "method": "resources/read", "params": {"uri": "http://evil"}},
            {"jsonrpc": "2.0", "id": 5, "method": "prompts/get", "params": {"name": "../../etc/passwd"}},
        ]
        for payload in malformed:
            resp = mcp.handle_request(payload)
            self.assertIsInstance(resp, dict)
            self.assertEqual(resp.get("jsonrpc"), "2.0")
            self.assertIn("error", resp)

    def test_property_shamir_any_k_subset_recovers_random_secrets(self):
        rng = random.Random(20260603)
        for _ in range(12):
            length = rng.randint(4, 48)
            raw = bytes(rng.randrange(0, 256) for _ in range(length))
            k = rng.randint(2, 4)
            n = rng.randint(k, 6)
            shares = shamir_split_secret(raw, threshold=k, shares=n)
            subset = rng.sample(shares, k)
            self.assertEqual(shamir_recover_secret(subset), raw)


if __name__ == "__main__":
    unittest.main()
