import csv
import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from dataclasses import replace
from decimal import Decimal
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.app import create_app
from backend.canary_db import CanaryIndex
from backend.config import Settings
from backend.registry_loader import PRIVATE_NOTE
from backend.exposure_analytics import circulating_satoshis, exposure_correction_satoshis


COUNTS = {"0": 7996, "1": 29, "2": 11, "3": 21915, "4": 2656, "5": 12375,
          "6": 81, "7": 115423, "ETH-0": 2246, "ETH-1": 2, "ETH-2": 6}
TOTAL = 162740
RAIN_LOHMUS = "0x2B6eD29A95753C3Ad948348e3e7b1A251080Ffb9"
RAIN_LOHMUS_TYPO = "0x2B6eD29A957C3Ad948348e3e7b1A251080Ffb9"
BINANCE = "34xp4vRoCGJym3xR7yCVPFHoCNxv4Twseo"


class CanaryV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.settings = Settings(data_dir=directory)
        cls.app = create_app(cls.settings)
        cls.client = cls.enterClassContext(TestClient(cls.app))

    def query(self, sql, parameters=()):
        with closing(sqlite3.connect(self.settings.canary_index_path)) as connection:
            return connection.execute(sql, parameters).fetchall()

    def lookup(self, q, **params):
        return self.client.get("/api/lookup", params=dict(q=q, **params)).json()["matches"]

    def test_index_counts_precedence_and_eth_correction(self):
        self.assertEqual(dict(self.query("SELECT tier, count(*) FROM canary_addresses GROUP BY tier")), COUNTS)
        self.assertEqual(self.query("""
            SELECT count(*), count(DISTINCT address), count(DISTINCT address_lower)
            FROM canary_addresses
        """), [(TOTAL, TOTAL, TOTAL)])
        self.assertEqual(self.query("""
            SELECT count(*) FROM canary_addresses WHERE chain = 'BTC' AND tier != '7'
        """), [(45063,)])
        self.assertEqual(self.query("""
            SELECT tier, subtier, also_in_p11, count(*) FROM canary_addresses
            WHERE is_private GROUP BY tier, subtier, also_in_p11
        """), [("4", "4B", 1, 2000)])
        self.assertEqual(self.query("""
            SELECT count(*) FROM canary_addresses WHERE also_in_p11 = 1 AND tier != '7'
        """), [(36319,)])
        self.assertEqual(self.query("""
            SELECT address, tier, balance_native, nonce, balance_block_height
            FROM canary_addresses WHERE address_lower IN (?, ?)
        """, (RAIN_LOHMUS.lower(), RAIN_LOHMUS_TYPO.lower())),
                         [(RAIN_LOHMUS, "ETH-1", 250000.201044, 0, 26559597)])
        self.assertEqual(self.query("""
            SELECT balance_native, tier, script_type FROM canary_addresses
            WHERE address_lower = '0x00000000219ab540356cbb839cbe05303d7705fa'
        """), [(35000, "ETH-1", "CONTRACT")])
        self.assertEqual(self.query("""
            SELECT balance_native, tier, script_type FROM canary_addresses
            WHERE address_lower = '0xf4e11b89519eccd988a56749f1c64ad9bfe0298f'
        """), [(23777.727412, "ETH-0", "CONTRACT")])

    def test_status_and_paginated_tiers(self):
        status = self.client.get("/api/status").json()
        self.assertEqual(status["total_records"], 45063)
        self.assertEqual(status["db_indexed_addresses"], TOTAL)
        self.assertEqual({tier["tier"]: tier["count"] for tier in status["tiers"]}, COUNTS)
        self.assertEqual(status["global_exposure_summary"], self.client.get("/api/exposure").json()["global_summary"])
        all_items = self.client.get("/api/tiers/7", params={"limit": 4}).json()
        page = self.client.get("/api/tiers/7A", params={"limit": 2, "offset": 2}).json()
        self.assertEqual(all_items["total"], COUNTS["7"])
        self.assertEqual(page["items"], all_items["items"][2:])
        self.assertEqual(all_items["items"][0]["address"], BINANCE)
        self.assertEqual(self.client.get("/api/tiers/7", params={"offset": COUNTS["7"]}).json()["items"], [])
        for tier, query in (("7", "34XP4V"), ("ETH-1", "rain lohmus"), ("ETH-0", "Web3 Foundation")):
            with self.subTest(tier=tier):
                result = self.client.get(f"/api/tiers/{tier}", params={"q": query}).json()
                self.assertEqual(result["total"], 1)
                self.assertEqual(result["items"][0]["tier"], tier)

    def test_opsec_across_tiers_and_lookup(self):
        address, record_id, p11_balance, p11_script = self.query("""
            SELECT address, record_id, p11_balance_native, p11_script_type FROM canary_addresses
            WHERE is_private = 1 AND also_in_p11 = 1 ORDER BY address LIMIT 1
        """)[0]
        public_p11 = self.lookup(BINANCE)[0]
        self.client.post("/api/alerts/preferences", json={"min_severity": "WATCH"})
        headers = {"X-API-Key": "former-account-token"}
        for tier in ("4B", "4", "7"):
            result = self.client.get(f"/api/tiers/{tier}", params={"q": address, "include_private": True},
                                     headers=headers)
            self.assertEqual(result.headers["cache-control"], "private, no-store")
            self.assertEqual(result.json()["redacted"], tier != "7")
            self.assertEqual(result.json()["items"], [])
            self.assertEqual(result.json()["total"], 2000 if tier == "4B" else 0)
            if tier != "7":
                self.assertEqual(result.json()["note"], PRIVATE_NOTE)
        response = self.client.get("/api/lookup", params={"q": address.swapcase(), "include_private": True},
                                   headers=headers)
        self.assertEqual(response.headers["cache-control"], "private, no-store")
        usd = round(p11_balance * 49342.39, 2)
        expected = {**public_p11, "address": address, "id": address, "balance_native": p11_balance,
                    "btc": p11_balance, "balance_usd": usd, "usd": usd, "script_type": p11_script}
        self.assertEqual(response.json()["matches"], [expected])
        for q in (address[:-1], record_id):
            self.assertTrue(all(row["address"] != address for row in self.lookup(q)))

    def test_private_address_without_p11_and_source_cache_invalidation(self):
        address = self.query("SELECT address FROM canary_addresses WHERE is_private LIMIT 1")[0][0]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            settings = replace(self.settings, data_dir=root / "runtime", exposure_data_dir=root)
            settings.lost_eth_path.parent.mkdir()
            for name in ("lost_eth_path", "p11_metrics_path", "btc_census_path"):
                getattr(settings, name).symlink_to(getattr(self.settings, name))
            with settings.p11_addresses_path.open("w", newline="") as stream:
                writer = csv.writer(stream)
                writer.writerow(("rank", "address", "balance_btc", "script_type"))
                writer.writerow((1, BINANCE, 248597.59313784, "scripthash"))
            with TestClient(create_app(settings)) as client:
                response = client.get("/api/lookup", params={"q": address}).json()
                self.assertEqual(response["matches"], [])
                self.assertEqual(response["total_indexed"], 47318)
            with settings.p11_addresses_path.open("a", newline="") as stream:
                csv.writer(stream).writerow((2, address, 25, "pubkey"))
            with TestClient(create_app(settings)) as client:
                matches = client.get("/api/lookup", params={"q": address}).json()["matches"]
                self.assertEqual([(row["tier"], row["btc"]) for row in matches], [("7", 25)])
                rain, = client.get("/api/lookup", params={"q": RAIN_LOHMUS}).json()["matches"]
                self.assertEqual(rain["live_block"], 26559525)
            settings.lost_eth_audit_path.parent.mkdir()
            settings.lost_eth_audit_path.symlink_to(self.settings.lost_eth_audit_path)
            with TestClient(create_app(settings)) as client:
                rain, = client.get("/api/lookup", params={"q": RAIN_LOHMUS}).json()["matches"]
                self.assertEqual(rain["live_block"], 26559597)

    def test_cached_startup_reopens_the_index(self):
        with patch.object(CanaryIndex, "_build", side_effect=AssertionError("Unexpected cache rebuild")):
            with TestClient(create_app(self.settings)) as client:
                self.assertEqual(client.get("/api/status").json()["db_indexed_addresses"], TOTAL)

    def test_real_address_lookup(self):
        cases = (
            ("1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa", "BTC", "2", 57.72409205),
            ("1FeexV6bAHb8ybZjqQMjJrcCrHGW9sb6uF", "BTC", "1", 79957.26874324),
            (BINANCE, "BTC", "7", 248597.59313784),
            (RAIN_LOHMUS, "ETH", "ETH-1", 250000.201044),
            ("0x3bfc20f0b9afcace800d73d2191166ff16540258", "ETH", "ETH-0", 306276.635538),
            ("0x000000000000000000000000000000000000dEaD", "ETH", "ETH-0", 12642.924699),
            ("0x0000000000000000000000000000000000000000", "ETH", "ETH-0", 14157.960077),
            ("0x1e143b2588705DfEA63A17f2032CA123dF995CE0", "ETH", "ETH-0", 67317.257996),
        )
        for address, chain, tier, balance in cases:
            with self.subTest(tier=tier, address=address):
                match, = self.lookup(address.lower(), chain=chain)
                self.assertEqual((match["address"], match["chain"], match["tier"], match["balance_native"]),
                                 (address, chain, tier, balance))
        self.assertEqual(self.lookup("34XP4V", chain="BTC", limit=1)[0]["address"], BINANCE)
        self.assertEqual(self.lookup("Rain Lohmus", chain="ETH", limit=1)[0]["address"], RAIN_LOHMUS)
        self.assertEqual(self.lookup(RAIN_LOHMUS, chain="BTC"), [])
        self.assertEqual(self.lookup(RAIN_LOHMUS_TYPO), [])

    def test_live_eth_audit_preserves_shared_protocol_estimates(self):
        for address, tier, expected, live_eth in (
            ("0x00000000219ab540356cBB839Cbe05303d7705Fa", "ETH-1", 35000, 94212121.97383),
            ("0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2", "ETH-0", 654.29, 2303095.96465),
        ):
            match, = self.lookup(address, chain="ETH")
            self.assertEqual((match["tier"], match["eth"], match["live_eth"]), (tier, expected, live_eth))
            self.assertEqual(match["crypto_class"], "CONTRACT_LOCKED")
            self.assertIsNone(match["balance_block_height"])
            self.assertEqual(match["live_block"], 26559597)
            self.assertIn("CSV loss estimate", match["notes"])
        for address, crypto_class, live_eth in (
            (RAIN_LOHMUS, "HASH_LOCKED_EOA", 250000.201044),
            ("0x000000000000000000000000000000000000dEaD", "HASH_LOCKED_EOA", 12642.924699),
            ("0x56099A588ad9515DD78F0f7dc831aA7D6897e9b7", "HASH_LOCKED_EOA", 2400.00013),
            ("0xf4e11b89519eccd988a56749f1c64ad9bfe0298f", "CONTRACT_LOCKED", 23777.727412),
            ("0xAb83D96de35bAD6F234178FBb6507203488E9626", "CONTRACT_LOCKED", 466.116182),
        ):
            match, = self.lookup(address, chain="ETH")
            self.assertEqual((match["crypto_class"], match["eth"], match["live_eth"]),
                             (crypto_class, live_eth, live_eth))
            self.assertEqual(match["balance_block_height"], 26559597)

    def test_exposed_ethereum_wallets_and_benchmarks(self):
        items = self.client.get("/api/tiers/ETH-2").json()["items"]
        self.assertEqual(self.client.get("/api/tiers/ETH-2A").json()["items"], items)
        expected = [(83017.2166, 14), (5735.3424, 84), (101.8089, 38), (0.2069, 62), (0.0838, 35), (0.0742, 81)]
        self.assertEqual([(item["eth"], item["nonce"]) for item in items], expected)
        for item in items:
            self.assertEqual(item["chain"], "ETH")
            self.assertEqual(item["subtier"], "ETH-2A")
            self.assertEqual(item["exposure_class"], "EXPOSED_EOA_PUBKEY")
            self.assertEqual(item["proof_strength"], "HIGH_SIGNAL_EXPOSED_EOA")
            self.assertEqual(item["balance_block_height"], 26559597)
            self.assertTrue(item["exposure"])
            self.assertEqual(self.lookup(item["address"].lower(), chain="ETH"), [item])
        self.assertEqual(self.lookup("Parity Multisig Hacker 1", chain="ETH"), [items[0]])
        self.assertEqual(items[0]["address"], "0xB3764761E297D6f121e79C32A65829Cd1dDb4D32")
        status = self.client.get("/api/status").json()
        tier = next(tier for tier in status["tiers"] if tier["tier"] == "ETH-2")
        self.assertEqual(tier["label"], "Exposed-Pubkey Dormant/Stolen ETH EOAs")
        self.assertEqual(tier["proof_strength"], "HIGH_SIGNAL_EXPOSED_EOA")
        self.assertEqual(tier["count"], 6)
        pitt, p11 = status["eth_watch"]["benchmarks"]
        self.assertEqual((pitt["date"], pitt["exposed_eth_est"], pitt["exposed_pct_lower_bound"]),
                         ("2026-11", 42000000, 54))
        self.assertEqual((p11["exposed_eth_est"], p11["exposed_pct_est"]), (88970000, 70))

    def test_exposure_history_math_and_heatmaps(self):
        data = self.client.get("/api/exposure").json()
        self.assertEqual(data["ever_revealed_addresses_est"], 1500000000)
        notes = data["methodology_notes"]
        self.assertEqual([(note["version"], note["date"]) for note in notes],
                         [("v1.1", "2026-06-15"), ("v1.2", "2026-06-23"),
                          ("2026-10-05 Rebuild", "2026-10-05"), ("Accounting Adjustment", "2026-11-30")])
        self.assertTrue(all(set(note) == {"version", "date", "title", "summary"} for note in notes))
        for text, note in zip(("1.04M", "wickedsmartbitcoin.com/quantum_exposure", "151,742", "7,222,124.85"), notes):
            self.assertIn(text, note["summary"])
        blocks = json.loads(self.settings.p11_metrics_path.read_bytes())["blocks"]
        history = data["history"]
        self.assertEqual(len(history), 75)
        self.assertEqual([point["block_height"] for point in history],
                         sorted(int(row["block_height"]) for row in blocks))
        self.assertEqual([point["date_est"] for point in history],
                         sorted({point["date_est"] for point in history}))
        self.assertEqual(history[0]["date_est"], "2010-12-29")
        self.assertEqual(history[0]["date_basis"], "halving_interpolated")
        self.assertIsNone(history[0]["snapshot_utc"])
        self.assertEqual(history[0]["circulating_btc"], 5000000)
        self.assertEqual(history[0]["exposed_btc"], 3381119.88)
        self.assertEqual(history[-1]["date_basis"], "snapshot")
        self.assertEqual(history[-1]["snapshot_utc"], "2026-11-30T10:23:46.344Z")
        self.assertEqual(data["snapshot_block"], 978177)
        self.assertEqual(data["circulating_supply_btc"], 20119256.25)
        self.assertEqual(history[-1]["exposed_btc"], 7222124.85)
        for point in history:
            self.assertAlmostEqual(point["secure_pct"] + point["exposed_pct"], 100, delta=0.02)
            self.assertAlmostEqual(point["structural_pct"] + point["reuse_pct"],
                                   point["exposed_pct"], delta=0.02)
            self.assertAlmostEqual(point["secure_btc"] + point["exposed_btc"],
                                   point["circulating_btc"], delta=0.02)
        summary = data["global_summary"]
        self.assertEqual(summary["exposed_btc"], 7222124.85)
        self.assertEqual((summary["exposed_pct"], summary["secure_pct"]), (35.90, 64.10))
        self.assertEqual(summary["exposed_structural_btc"], 1932092.38)
        self.assertEqual(summary["exposed_reuse_btc"], 5290032.47)
        self.assertEqual(summary["ytd_delta_exposed_btc"], 435319.0)
        self.assertEqual(summary["ytd_delta_exposed_pp"], 1.91)

        wealth = data["wealth_heatmap"]
        self.assertEqual(len(wealth), 7)
        self.assertEqual(sum(row["exposed_addresses"] for row in wealth), summary["exposed_addresses_total"])
        self.assertEqual(sum(row["network_addresses_est"] for row in wealth), summary["total_funded_addresses_est"])
        self.assertAlmostEqual(sum(row["exposed_btc"] for row in wealth), summary["exposed_btc"], places=2)
        self.assertAlmostEqual(sum(row["share_of_exposed_btc_pct"] for row in wealth), 100, delta=0.02)
        self.assertEqual(sum(row["ge1_addresses"] for row in data["script_heatmap"]), 151742)
        for rows in (history, wealth, data["script_heatmap"], data["supply_map"]):
            for row in rows:
                for value in row.values():
                    if isinstance(value, (float, int)):
                        self.assertGreaterEqual(value, 0)

    def test_exact_supply_components_and_status_totals(self):
        exposure = json.loads(self.client.get("/api/exposure").content, parse_float=Decimal)
        self.assertEqual(sum(row["btc"] for row in exposure["supply_map"]), exposure["circulating_supply_btc"])
        for row in exposure["history"]:
            self.assertEqual(row["structural_pct"] + row["reuse_pct"], row["exposed_pct"])
            self.assertEqual(row["secure_pct"] + row["exposed_pct"], 100)
        status = json.loads(self.client.get("/api/status").content, parse_float=Decimal)
        self.assertEqual(status["total_eth"], sum(t["eth"] for t in status["tiers"] if t.get("chain") == "ETH"))
        self.assertEqual(status["total_eth"], Decimal("1039022.207782"))

    def test_halving_and_p11_correction_boundaries(self):
        self.assertEqual(circulating_satoshis(0), 0)
        for height, reward in ((209999, 50), (210000, 25), (420000, 12.5),
                               (630000, 6.25), (840000, 3.125), (1050000, 1.5625)):
            self.assertEqual(circulating_satoshis(height) - circulating_satoshis(height - 1),
                             round(reward * 100_000_000))
        self.assertEqual(exposure_correction_satoshis(91879), 50 * 100_000_000)
        self.assertEqual(exposure_correction_satoshis(91880), 150 * 100_000_000)
