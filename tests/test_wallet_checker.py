"""Wallet checker API coverage with an isolated registry and mocked providers."""

import sqlite3
import tempfile
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

import aiohttp
from fastapi.testclient import TestClient

from backend.app import create_app
from backend.canary_db import P11_EXPOSURE, P11_LABEL
from public_fixtures import public_settings, write_private_registry
from backend.wallet_checker import INVALID_ADDRESS


P2WPKH = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
ETH_ADDRESS = "0xabcdef0123456789abcdef0123456789abcdef01"
ETH_BURN = "0x000000000000000000000000000000000000dEaD"
BTC_BURN = "1BitcoinEaterAddressDontSendf59kuE"
BTC_PROVIDER = "mempool.space"
ETH_PROVIDER = "ethereum.publicnode.com"


def btc_stats(funded=0, spent=0, received=0, sent=0):
    return dict(funded_txo_count=funded, spent_txo_count=spent,
                funded_txo_sum=received, spent_txo_sum=sent)


def eth_result(balance, nonce, code="0x"):
    # JSON-RPC servers may return batch entries in any order.
    return [{"jsonrpc": "2.0", "id": index, "result": result}
            for index, result in [(3, code), (1, hex(balance)), (2, hex(nonce))]]


class WalletCheckerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.settings = public_settings(directory)
        cls.app = create_app(cls.settings)
        cls.client = cls.enterClassContext(TestClient(cls.app))

    def setUp(self):
        self.transport = self.enterContext(patch.object(
            aiohttp.ClientSession, "_request", autospec=True,
            side_effect=AssertionError("Unexpected outgoing HTTP request"),
        ))

    def submit(self, address, provider=None, client=None):
        body = {"address": address}
        if provider is not None:
            body["approve_live_lookup"] = provider
        response = (client or self.client).post("/api/wallet-check", json=body)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(response.headers["cache-control"], "private, no-store")
        result = response.json()
        self.assertNotIn("address", result)
        self.assertNotIn(chr(0x2014), response.text)
        self.assertTrue(result["options"])
        self.assertNotIn("alerts", str(result["options"]))
        return result

    def mock_provider(self, data, status=200):
        self.transport.side_effect = None
        response = SimpleNamespace(
            status=status, json=AsyncMock(return_value=data),
            release=Mock(), wait_for_close=AsyncMock(),
        )
        response.__aenter__ = AsyncMock(return_value=response)
        response.__aexit__ = AsyncMock(return_value=False)
        self.transport.return_value = response

    def assert_assessment(self, result, status, risk, exposed, script_type):
        self.assertEqual(
            (result["safety_status"], result["risk_level"], result["pubkey_exposed"], result["script_type"]),
            (status, risk, exposed, script_type),
        )

    def check_btc(self, chain_stats, mempool_stats=None, address=P2WPKH):
        self.mock_provider({"chain_stats": chain_stats, "mempool_stats": mempool_stats or btc_stats()})
        result = self.submit(f"  {address}  ", BTC_PROVIDER)
        self.assertTrue(result["live_checked"])
        self.assertEqual(result["live_source"], BTC_PROVIDER)
        call = self.transport.call_args
        self.assertEqual(call.args[1:], ("GET", f"https://{BTC_PROVIDER}/api/address/{address.lower()}"))
        self.assertEqual(call.args[0].timeout.total, 4)
        self.assertNotIn("User-Agent", call.kwargs.get("headers", {}))
        self.assertFalse(call.kwargs["allow_redirects"])
        return result

    def check_eth(self, balance, nonce, code="0x"):
        self.mock_provider(eth_result(balance, nonce, code))
        result = self.submit(ETH_ADDRESS, ETH_PROVIDER)
        self.assertTrue(result["live_checked"])
        self.assertEqual(result["live_source"], ETH_PROVIDER)
        call = self.transport.call_args
        self.assertEqual(call.args[1:], ("POST", f"https://{ETH_PROVIDER}"))
        self.assertEqual(call.args[0].timeout.total, 4)
        self.assertFalse(call.kwargs["allow_redirects"])
        self.assertEqual(
            [(row["method"], row["params"]) for row in call.kwargs["json"]],
            [(method, [ETH_ADDRESS, "latest"]) for method in
             ("eth_getBalance", "eth_getTransactionCount", "eth_getCode")],
        )
        return result

    def assert_burn(self, result, script_type, hash_name):
        self.assert_assessment(result, "HASH_ONLY_BURN", "SAFE", False, script_type)
        self.assertEqual(result["headline"], "Hash-only burn address · no public key on-chain")
        self.assertIn(hash_name, result["why_summary"])
        self.assertIn("exposed-key ECC break alone", result["why_summary"])
        self.assertEqual(len(result["options"]), 1)
        self.assertEqual(result["options"][0]["title"], "Why Crypto Canary watches this address")

    def test_eth_burn_offline(self):
        self.assert_burn(self.submit(ETH_BURN), None, "Keccak-256")
        self.transport.assert_not_called()

    def test_eth_burn_live_zero_nonce(self):
        self.mock_provider(eth_result(10**18, 0))
        result = self.submit(ETH_BURN, ETH_PROVIDER)
        self.assert_burn(result, "EOA", "Keccak-256")
        self.assertTrue(result["live_checked"])
        self.assertIn("nonce 0", result["why_summary"])

    def test_eth_burn_live_outgoing(self):
        for balance in (10**18, 0):
            with self.subTest(balance=balance):
                self.mock_provider(eth_result(balance, 1))
                result = self.submit(ETH_BURN, ETH_PROVIDER)
                self.assert_assessment(result, "EXPOSED_REUSE", "HIGH", True, "EOA")

    def test_eth_burn_live_contract(self):
        self.mock_provider(eth_result(10**18, 0, "0x6000"))
        self.assert_assessment(self.submit(ETH_BURN, ETH_PROVIDER),
                               "CONTRACT_CHECK_SIGNERS", "INFO", False, "CONTRACT")

    def test_p2sh_candidate_burn_wording(self):
        from backend.wallet_checker import _burn_assessment
        assessment = _burn_assessment("BTC", "P2SH", False, {"label": "Speculative candidate", "subtier": "0B"})
        self.assertEqual(assessment.risk_level, "INFO")
        self.assertIsNone(assessment.pubkey_exposed)
        self.assertIn("redeem script", assessment.why_summary)
        self.assertIn("speculative burn candidate", assessment.why_summary)
        self.assertNotIn("P2PKH", assessment.why_summary)

    def test_btc_burn_offline_and_live(self):
        self.assert_burn(self.submit(BTC_BURN), "P2PKH", "HASH160")
        self.transport.assert_not_called()
        self.mock_provider({"chain_stats": btc_stats(1, 0, 100), "mempool_stats": btc_stats()})
        result = self.submit(BTC_BURN, BTC_PROVIDER)
        self.assert_burn(result, "P2PKH", "HASH160")
        self.assertTrue(result["live_checked"])
        self.assertIn("0 spent outputs", result["why_summary"])

    def test_btc_burn_live_outgoing(self):
        for sent in (50, 100):
            with self.subTest(sent=sent):
                self.mock_provider({"chain_stats": btc_stats(1, 1, 100, sent), "mempool_stats": btc_stats()})
                self.assert_assessment(self.submit(BTC_BURN, BTC_PROVIDER),
                                       "EXPOSED_REUSE", "HIGH", True, "P2PKH")

    def test_btc_p2wpkh_safe(self):
        result = self.check_btc(btc_stats(1, 0, 100_000_000))
        self.assert_assessment(result, "SAFE_AT_REST", "SAFE", False, "P2WPKH")
        self.assertEqual((result["balance_btc"], result["outgoing_count"], result["funded_count"]), (1, 0, 1))

    def test_btc_reused_with_mempool_activity(self):
        result = self.check_btc(btc_stats(1, 0, 100_000_000), btc_stats(1, 1, 32, 100_000_000))
        self.assert_assessment(result, "EXPOSED_REUSE", "HIGH", True, "P2WPKH")
        self.assertEqual(
            (result["balance_btc"], result["outgoing_count"], result["funded_count"]), (0.00000032, 1, 2)
        )

    def test_btc_empty_reused(self):
        result = self.check_btc(btc_stats(1, 1, 100, 100))
        self.assert_assessment(result, "EMPTY_DO_NOT_REUSE", "INFO", True, "P2WPKH")

    def test_btc_taproot_exposed_and_empty(self):
        address = "bc1p" + "q" * 58
        result = self.check_btc(btc_stats(1, 0, 100), address=address.upper())
        self.assert_assessment(result, "EXPOSED_STRUCTURAL", "HIGH", True, "P2TR")
        for stats, exposed in [(btc_stats(), False), (btc_stats(1, 1, 100, 100), True)]:
            with self.subTest(exposed=exposed):
                result = self.check_btc(stats, address=address)
                self.assert_assessment(result, "EMPTY_DO_NOT_REUSE", "INFO", exposed, "P2TR")
                if not exposed:
                    self.assertEqual(result["headline"], "Empty · never funded")
        offline = self.submit(address)
        self.assert_assessment(offline, "EXPOSED_STRUCTURAL", "HIGH", None, "P2TR")
        self.assertIsNone(offline["balance_btc"])

    def test_curated_nums_taproot_burn_has_exposed_key(self):
        address = "bc1p2zffkaxp5py4fdutfdsrt6t6tcrc5ks09rkfd428hlhf4n5q8tqqwv7ahk"
        offline = self.submit(address)
        self.assert_assessment(offline, "EXPOSED_INDEXED", "HIGH", True, "P2TR")
        self.assertEqual(offline["canary_match"]["subtier"], "0B")
        live = self.check_btc(btc_stats(3, 0, 990), address=address)
        self.assert_assessment(live, "EXPOSED_STRUCTURAL", "HIGH", True, "P2TR")

    def test_eth_eoa_safe(self):
        result = self.check_eth(10**18, 0)
        self.assert_assessment(result, "SAFE_AT_REST", "SAFE", False, "EOA")
        self.assertEqual((result["nonce"], result["balance_eth"], result["is_contract"]), (0, 1, False))

    def test_eth_eoa_exposed_and_empty(self):
        result = self.check_eth(10**18 + 1_234_567_000_000, 2)
        self.assert_assessment(result, "EXPOSED_REUSE", "HIGH", True, "EOA")
        self.assertEqual((result["nonce"], result["balance_eth"]), (2, 1.000001))
        result = self.check_eth(0, 2)
        self.assert_assessment(result, "EMPTY_DO_NOT_REUSE", "INFO", True, "EOA")

    def test_positive_wei_balance_and_prior_exposure(self):
        eth = self.check_eth(1, 2**53 + 1)
        self.assertEqual(eth["nonce_exact"], str(2**53 + 1))
        self.assertEqual((eth["safety_status"], eth["balance_eth_exact"]),
                         ("EXPOSED_REUSE", "0.000000000000000001"))
        self.mock_provider({"chain_stats": btc_stats(1, 0, 100), "mempool_stats": btc_stats()})
        result = self.submit("34xp4vRoCGJym3xR7yCVPFHoCNxv4Twseo", BTC_PROVIDER)
        self.assertEqual(result["safety_status"], "EXPOSED_INDEXED")
        self.assertTrue(result["live_checked"])

    def test_cross_origin_wallet_request_is_blocked(self):
        response = self.client.post("/api/wallet-check", json={
            "address": ETH_ADDRESS, "approve_live_lookup": ETH_PROVIDER,
        }, headers={"Origin": "https://example.invalid"})
        self.assertEqual(response.status_code, 403)
        self.transport.assert_not_called()

    def test_eth_contract_takes_priority(self):
        result = self.check_eth(10**18, 2, "0x6000")
        self.assert_assessment(result, "CONTRACT_CHECK_SIGNERS", "INFO", False, "CONTRACT")
        self.assertTrue(result["is_contract"])

    def test_invalid_input_has_generic_400_and_never_uses_network(self):
        for body in ({}, [], {"address": None}, {"address": 123}, {"address": "  "},
                     {"address": "x" * 129}, {"address": "bc1q" + "!" * 38},
                     {"address": "0x" + "g" * 40},
                     {"address": "abandon " * 11 + "about", "approve_live_lookup": BTC_PROVIDER}):
            with self.subTest(body=body):
                response = self.client.post("/api/wallet-check", json=body)
                self.assertEqual(response.status_code, 400)
                self.assertEqual(response.json(), {"detail": INVALID_ADDRESS})
                self.assertEqual(response.headers["cache-control"], "private, no-store")
        response = self.client.post("/api/wallet-check", content=b'{"address": "incomplete"')
        self.assertEqual(response.status_code, 400)
        self.transport.assert_not_called()

    def test_wallet_body_limit(self):
        response = self.client.post("/api/wallet-check", content=b" " * 4097)
        self.assertEqual(response.status_code, 413)
        self.assertEqual(response.headers["cache-control"], "private, no-store")
        self.transport.assert_not_called()

    def test_unapproved_lookup_discloses_provider_without_sending_address(self):
        for address, expected, wrong in [
            (P2WPKH, BTC_PROVIDER, ETH_PROVIDER), (ETH_ADDRESS, ETH_PROVIDER, BTC_PROVIDER),
        ]:
            for approval in (None, True, wrong):
                with self.subTest(provider=expected, approval=approval):
                    result = self.submit(address, approval)
                    self.assertFalse(result["live_checked"])
                    self.assertTrue(result["live_lookup_requires_approval"])
                    self.assertEqual(result["live_source"], "local_index_only")
                    self.assertEqual(result["safety_status"], "UNKNOWN_OFFLINE")
                    disclosure = result["live_lookup_disclosure"]
                    self.assertEqual(disclosure["recipient"], expected)
                    self.assertEqual(disclosure["approval_value"], expected)
        self.transport.assert_not_called()

    def test_timeout_and_invalid_rpc_reply_fall_back(self):
        self.transport.side_effect = TimeoutError("provider timeout")
        result = self.submit(ETH_ADDRESS, ETH_PROVIDER)
        self.assertEqual(result["safety_status"], "UNKNOWN_OFFLINE")
        self.assertFalse(result["live_checked"])
        self.mock_provider([{"id": 1, "error": {"message": ETH_ADDRESS}}])
        result = self.submit(ETH_ADDRESS, ETH_PROVIDER)
        self.assertEqual(result["safety_status"], "UNKNOWN_OFFLINE")
        self.assertNotIn(ETH_ADDRESS, str(result))

    def test_tier_4b_only_shows_public_p11_fallback(self):
        address = "34xp4vRoCGJym3xR7yCVPFHoCNxv4Twseo"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            registry = root / "registry"
            write_private_registry(registry, address)
            settings = replace(self.settings, registry_dir=registry, data_dir=root / "data")
            with TestClient(create_app(settings)) as client:
                result = self.submit(address, client=client)
                self.assertEqual(result["canary_match"], {
                    "tier": "7", "subtier": "7A", "label": P11_LABEL, "exposure_class": P11_EXPOSURE,
                })
                with closing(sqlite3.connect(settings.canary_index_path)) as connection, connection:
                    connection.execute("UPDATE canary_addresses SET also_in_p11 = 0 WHERE address = ?", (address,))
                private_only = self.submit(address, client=client)
                self.assertEqual(private_only["safety_status"], "UNKNOWN_OFFLINE")
                self.assertNotIn("canary_match", private_only)
        self.transport.assert_not_called()

    def test_public_index_evidence_is_used_offline(self):
        result = self.submit("34xp4vRoCGJym3xR7yCVPFHoCNxv4Twseo")
        self.assert_assessment(result, "EXPOSED_INDEXED", "HIGH", True, "P2SH")
        self.assertEqual(result["canary_match"]["tier"], "7")
        self.assertIsNone(result["balance_btc"])

    def test_wallet_checks_write_zero_sqlite_rows(self):
        for path in (self.settings.db_path, self.settings.canary_index_path):
            with self.subTest(database=path.name), closing(sqlite3.connect(path)) as connection:
                version = connection.execute("PRAGMA data_version").fetchone()
                self.submit(ETH_ADDRESS)
                self.check_eth(10**18, 1)
                self.assertEqual(connection.execute("PRAGMA data_version").fetchone(), version)


if __name__ == "__main__":
    unittest.main()
