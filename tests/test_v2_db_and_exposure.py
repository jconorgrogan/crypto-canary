import csv
import gzip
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
from backend.registry_loader import PRIVATE_NOTE
from public_fixtures import PRIVATE_TEST_ID, public_settings, write_private_registry
from backend.exposure_analytics import (
    _empirical_risk_curve, circulating_satoshis, exposure_correction_satoshis, load_exposure,
)


COUNTS = {"0": 8043, "1": 38, "2": 11, "3": 21915, "4": 656, "5": 12375,
          "6": 81, "7": 117423, "ETH-0": 2246, "ETH-1": 2, "ETH-2": 6}
PUBLIC_P11_COUNT = 117423
TOTAL = 162796
RAIN_LOHMUS = "0x2B6eD29A95753C3Ad948348e3e7b1A251080Ffb9"
RAIN_LOHMUS_TYPO = "0x2B6eD29A957C3Ad948348e3e7b1A251080Ffb9"
BINANCE = "34xp4vRoCGJym3xR7yCVPFHoCNxv4Twseo"


class CanaryV2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.settings = public_settings(directory)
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
        """), [(43119,)])
        self.assertEqual(self.query("""
            SELECT tier, subtier, also_in_p11, count(*) FROM canary_addresses
            WHERE is_private GROUP BY tier, subtier, also_in_p11
        """), [])
        self.assertEqual(self.query("""
            SELECT count(*) FROM canary_addresses WHERE also_in_p11 = 1 AND tier != '7'
        """), [(34319,)])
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
        self.assertEqual(status["total_records"], 45119)
        self.assertEqual(status["db_indexed_addresses"], TOTAL)
        self.assertEqual({tier["tier"]: tier["count"] for tier in status["tiers"]}, {**COUNTS, "4": 2656})
        self.assertEqual(status["global_exposure_summary"], self.client.get("/api/exposure").json()["global_summary"])
        tier7 = next(tier for tier in status["tiers"] if tier["tier"] == "7")
        self.assertEqual(tier7["label"], "General Exposed-Key BTC")
        self.assertEqual(tier7["public_browse_total"], PUBLIC_P11_COUNT)
        self.assertEqual(tier7["subtiers"][0]["count"], PUBLIC_P11_COUNT)
        self.assertEqual(tier7["subtiers"][0]["label"], "Exposed-Key BTC (>=1 BTC)")
        self.assertEqual(tier7["exposed_addresses_ge1btc"], 151742)
        tier4 = next(tier for tier in status["tiers"] if tier["tier"] == "4")
        withheld = next(tier for tier in tier4["subtiers"] if tier["subtier"] == "4B")
        self.assertEqual(withheld, dict(subtier="4B", label="Private watch group (4B)",
                                        redacted=True, count=2000, btc=withheld["btc"],
                                        usd=withheld["usd"], note=PRIVATE_NOTE))
        all_items = self.client.get("/api/tiers/7", params={"limit": 4}).json()
        page = self.client.get("/api/tiers/7A", params={"limit": 2, "offset": 2}).json()
        self.assertEqual(all_items["total"], PUBLIC_P11_COUNT)
        self.assertEqual(page["total"], PUBLIC_P11_COUNT)
        self.assertEqual(page["items"], all_items["items"][2:])
        self.assertEqual(all_items["items"][0]["address"], BINANCE)
        self.assertEqual(self.client.get("/api/tiers/7", params={"offset": PUBLIC_P11_COUNT}).json()["items"], [])
        for tier, query in (("7", "34XP4V"), ("ETH-1", "rain lohmus"), ("ETH-0", "Web3 Foundation")):
            with self.subTest(tier=tier):
                result = self.client.get(f"/api/tiers/{tier}", params={"q": query}).json()
                self.assertEqual(result["total"], 1)
                self.assertEqual(result["items"][0]["tier"], tier)

    def test_status_confidence_assessment(self):
        default = self.client.get("/api/status").json()["confidence_assessment"]
        scale = [
            (0, "NO_SIGNAL", "No flagged events", "clear"),
            (1, "LOW_CONFIDENCE", "Watch", "watch"),
            (2, "ELEVATED_CONFIDENCE", "Elevated alert", "watch"),
            (3, "HIGH_CONFIDENCE", "High alert", "break"),
        ]
        fields = ("level", "code", "label", "tone")
        self.assertEqual([tuple(entry[key] for key in fields) for entry in default["scale"]], scale)
        self.assertEqual(tuple(default[key] for key in fields), scale[0])
        self.assertEqual(default["summary"], "No recorded events meet the alert rules. "
                         "The comparison chart uses illustrative quarterly values.")
        self.assertEqual([(gate["id"], gate["value"], gate["state"]) for gate in default["gates"]],
                         [("proof", "0", "clear"), ("control", "1.04x", "clear"),
                          ("lost_patoshi", "0", "clear")])

        cases = (
            # Ratio, stored event (tier, verdict, probability, simulated), expected level.
            (1.99, ("5A", "OWNER", 0.149, False), 0),
            (1.04, ("6A", "BREAK", 0.9999, True), 0),
            (1.04, ("3A", "HIGH", 0.85, True), 0),
            (2.0, None, 1),
            (2.99, None, 1),
            (1.04, ("6A", "WATCH", 0.08, False), 1),
            (1.04, ("3A", "OWNER", 0.15, False), 1),
            (3.0, ("5A", "WATCH", 0.49, False), 2),
            (2.0, ("2A", "HIGH", 0.49, False), 2),
            (1.04, ("5A", "WATCH", 0.50, False), 2),
            (1.04, ("5A", "OWNER", 0.8499, False), 2),
            (1.04, ("5A", "HIGH", 0.85, False), 3),
            (3.0, ("0B", "BREAK", 0.50, False), 3),
            (1.04, ("6B", "HIGH", 0.95, False), 3),
        )
        state = self.app.state
        control = state.registry.get_control_index()
        event_id = "test-confidence-event"
        for ratio, event, expected_level in cases:
            with self.subTest(ratio=ratio, event=event):
                if event:
                    tier, verdict, probability, simulated = event
                    state.db.save_event(dict(id=event_id, created_at="2026-01-01T00:00:00Z",
                                             created_at_ts=1767225600, is_simulated=simulated,
                                             tier=tier, verdict=verdict, p_break=probability))
                try:
                    with patch.object(state.registry, "get_control_index", return_value={**control, "current_ratio": ratio}):
                        assessment = self.client.get("/api/status").json()["confidence_assessment"]
                    self.assertEqual(tuple(assessment[key] for key in fields), scale[expected_level])
                    self.assertEqual(assessment["gates"][1]["value"], f"{ratio:.2f}x")
                    if event and simulated:
                        self.assertEqual(assessment, default)
                    if event and not simulated and expected_level > 0:
                        self.assertTrue(assessment["summary"].endswith("Qualifying events: 1."))
                    if event and tier in {"0B", "6B"}:
                        self.assertEqual(assessment["gates"][0]["value"], "1")
                        self.assertEqual(assessment["gates"][0]["state"], "break")
                    if event and tier == "3A" and not simulated:
                        self.assertEqual(assessment["gates"][2]["value"], "1")
                        self.assertEqual(assessment["gates"][2]["state"], "watch")
                finally:
                    if event:
                        with state.db.connect() as connection:
                            connection.execute("DELETE FROM events WHERE id = ?", (event_id,))

    def test_public_tier7_is_p11_minus_public_curated_tiers(self):
        with gzip.open(self.settings.p11_addresses_path, "rt", newline="", encoding="utf-8-sig") as stream:
            p11_balances = {row["address"].strip(): Decimal(row["balance_btc"])
                            for row in csv.DictReader(stream) if Decimal(row["balance_btc"]) >= 1}
        p11_addresses = set(p11_balances)
        self.assertEqual(len(p11_addresses), 151742)
        registry = self.app.state.registry
        public_curated_addresses = {item["address"] for item in registry.curated_items() if item["subtier"] != "4B"}
        browse = registry.get_tier_records("7", limit=len(p11_addresses))
        public_tier7_addresses = {item["address"] for item in browse["items"]}
        self.assertEqual(browse["total"], PUBLIC_P11_COUNT)
        self.assertEqual(len(browse["items"]), len(public_tier7_addresses))
        self.assertTrue(public_tier7_addresses == p11_addresses - public_curated_addresses,
                        "Public Tier 7 must equal P11 minus public curated tiers")
        status = json.loads(self.client.get("/api/status").content, parse_float=Decimal)
        tier7 = next(tier for tier in status["tiers"] if tier["tier"] == "7")
        self.assertEqual(tier7["btc"], sum(p11_balances[address] for address in public_tier7_addresses))

    def test_opsec_across_tiers_and_lookup(self):
        address = BINANCE
        expected, = self.lookup(address)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            registry = root / "registry"
            write_private_registry(registry, address)
            settings = replace(self.settings, registry_dir=registry, data_dir=root / "data")
            with TestClient(create_app(settings)) as client:
                headers = {"X-API-Key": "former-account-token"}
                for tier in ("4B", "4"):
                    result = client.get(f"/api/tiers/{tier}", params={"q": address, "include_private": True},
                                        headers=headers)
                    self.assertEqual(result.headers["cache-control"], "private, no-store")
                    self.assertTrue(result.json()["redacted"])
                    self.assertEqual(result.json()["items"], [])
                    self.assertEqual(result.json()["total"], 2000 if tier == "4B" else 0)
                    self.assertEqual(result.json()["note"], PRIVATE_NOTE)
                response = client.get("/api/lookup", params={"q": address.swapcase(), "include_private": True},
                                      headers=headers)
                self.assertEqual(response.headers["cache-control"], "private, no-store")
                self.assertEqual(response.json()["matches"], [expected])
                self.assertIn(expected, client.get("/api/lookup", params={"q": address[:-1]}).json()["matches"])
                self.assertEqual(client.get("/api/lookup", params={"q": PRIVATE_TEST_ID}).json()["matches"], [])
                for tier in ("7", "7A"):
                    result = client.get(f"/api/tiers/{tier}", params={"q": address.swapcase()}).json()
                    self.assertFalse(result["redacted"])
                    self.assertEqual(result["total"], 1)
                    self.assertEqual(result["items"], [expected])
                    result = client.get(f"/api/tiers/{tier}", params={"q": PRIVATE_TEST_ID}).json()
                    self.assertEqual(result["items"], [])

    def test_private_address_without_p11_and_source_cache_invalidation(self):
        address = "synthetic-private-output"
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            registry = root / "registry"
            write_private_registry(registry, address)
            settings = replace(self.settings, registry_dir=registry, data_dir=root / "runtime", exposure_data_dir=root)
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
                self.assertEqual(response["total_indexed"], 45375)
                browse = client.get("/api/tiers/7").json()
                self.assertEqual([row["address"] for row in browse["items"]], [BINANCE])
            with settings.p11_addresses_path.open("a", newline="") as stream:
                csv.writer(stream).writerow((2, address, 25, "pubkey"))
            with TestClient(create_app(settings)) as client:
                matches = client.get("/api/lookup", params={"q": address}).json()["matches"]
                self.assertEqual([(row["tier"], row["btc"]) for row in matches], [("7", 25)])
                self.assertEqual(client.get("/api/tiers/7A", params={"q": address}).json()["items"], matches)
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
                          ("2026-10-05 Rebuild", "2026-10-05"),
                          ("Methodology clarification", "2026-12-04"), ("Accounting Adjustment", "2026-11-30")])
        self.assertTrue(all(set(note) == {"version", "date", "title", "summary"} for note in notes))
        for text, note in zip(("1.04 million", "wickedsmartbitcoin.com/quantum_exposure", "151,742", "Shor", "7,222,124.85"), notes):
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
        self.assertEqual(summary["exposed_viable_reuse_btc"], 4842897.43)
        self.assertEqual(summary["exposed_viable_reuse_pct"], 24.07)
        self.assertEqual(summary["exposed_viable_structural_btc"], 1860045.06)
        self.assertEqual(summary["exposed_viable_structural_pct"], 9.25)
        self.assertEqual(summary["exposed_viable_btc"], 6702942.49)
        self.assertEqual(summary["exposed_viable_pct"], 33.32)
        self.assertEqual(summary["exposed_viable_addresses"], 45715)
        self.assertEqual(summary["exposed_uneconomical_btc"], 519182.36)
        self.assertEqual(summary["exposed_uneconomical_pct"], 2.58)
        self.assertEqual(summary["exposed_uneconomical_addresses"], 18788132)
        self.assertEqual(summary["exposed_uneconomical_threshold_btc"], 20)
        self.assertEqual(
            round(summary["exposed_viable_reuse_btc"] + summary["exposed_viable_structural_btc"], 2),
            summary["exposed_viable_btc"],
        )
        self.assertEqual(
            round(summary["exposed_viable_btc"] + summary["exposed_uneconomical_btc"], 2),
            summary["exposed_btc"],
        )
        self.assertEqual(
            round(
                summary["secure_pct"]
                + summary["exposed_viable_reuse_pct"]
                + summary["exposed_viable_structural_pct"]
                + summary["exposed_uneconomical_pct"],
                2,
            ),
            100.0,
        )
        self.assertEqual(
            summary["exposed_viable_addresses"] + summary["exposed_uneconomical_addresses"],
            summary["exposed_addresses_total"],
        )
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

    def test_economic_risk_thresholds_reconcile_with_exposure(self):
        data = json.loads(self.client.get("/api/exposure").content, parse_float=Decimal)
        risk = data["economic_risk"]
        summary = data["global_summary"]
        thresholds = risk["thresholds"]
        price = Decimal("49342.39")
        cents = Decimal("0.01")
        self.assertEqual(risk["btc_usd_reference"], price)
        self.assertEqual([row["min_btc"] for row in thresholds], [100000, 10000, 1000, 100, 50, 10, 1, 0])
        census = json.loads(self.settings.btc_census_path.read_bytes())
        tiers = census["granular_exposed_tiers"]
        correction = exposure_correction_satoshis(data["snapshot_block"])
        exposed = Decimal(sum(tier["exposed_satoshis"] for tier in tiers) - correction) / 100_000_000
        supply = data["circulating_supply_btc"]
        for row in thresholds:
            with self.subTest(minimum=row["min_btc"]):
                minimum = row["min_btc"]
                included = [tier for tier in tiers if tier["lower_btc_inclusive"] >= minimum]
                singles = [tier["by_script"][script] for tier in included for script in ("P2PK", "P2PKH", "P2WPKH", "P2TR")]
                adjustment = correction if minimum == 0 else 0
                self.assertEqual(row["max_cost_usd"], round(minimum * price))
                self.assertEqual(row["all_addresses"], sum(tier["exposed_addresses"] for tier in included))
                known = sum(script["exposed_addresses"] or 0 for script in singles)
                self.assertEqual(row["single_key_addresses_min"], known)
                self.assertEqual(row["single_key_addresses"], known if minimum else None)
                for key, source in (("all", included), ("single_key", singles)):
                    btc = Decimal(sum(tier["exposed_satoshis"] for tier in source) - adjustment) / 100_000_000
                    self.assertEqual(row[f"{key}_btc"], btc.quantize(cents))
                    self.assertEqual(row[f"{key}_usd"], (btc * price).quantize(cents))
                    self.assertEqual(row[f"{key}_supply_pct"], (100 * btc / supply).quantize(cents))
                    self.assertEqual(row[f"{key}_exposed_pct"], (100 * btc / exposed).quantize(cents))

        final = thresholds[-1]
        self.assertEqual(final["label"], "All exposed (>0)")
        self.assertEqual(final["all_btc"], summary["exposed_btc"])
        self.assertEqual(final["single_key_btc"], summary["exposed_single_key_core_btc"])
        self.assertEqual(final["all_addresses"], summary["exposed_addresses_total"])
        self.assertEqual(final["single_key_addresses_min"], 133979)
        cliff = risk["p2pk_50btc_cliff"]
        self.assertEqual((cliff["exposed_addresses"], cliff["exposed_btc"]), (33923, Decimal("1696158.96272192")))
        self.assertEqual(cliff["pct_of_supply"], (100 * cliff["exposed_btc"] / supply).quantize(cents))
        self.assertEqual([row["minimum_usd_inclusive"] for row in risk["usd_milestones"]],
                         [1_000_000_000, 100_000_000, 10_000_000, 1_000_000])
        for milestone in risk["usd_milestones"]:
            btc = Decimal(milestone["exposed_satoshis"]) / 100_000_000
            self.assertEqual(milestone["supply_pct"], (100 * btc / supply).quantize(cents))
            self.assertEqual(milestone["exposed_pct"], (100 * btc / exposed).quantize(cents))

    def test_empirical_economic_risk_curve(self):
        risk = json.loads(self.client.get("/api/exposure").content, parse_float=Decimal)["economic_risk"]
        curve = risk["curve"]
        for first, second in zip(curve, curve[1:]):
            self.assertGreater(first["cost_usd"], second["cost_usd"])
            self.assertLessEqual(first["all_btc"], second["all_btc"])
            self.assertLessEqual(first["single_key_btc"], second["single_key_btc"])
        for row in curve:
            self.assertGreaterEqual(row["all_btc"], row["single_key_btc"])

        by_minimum = {row["min_btc"]: row for row in curve}
        above_cliff, at_cliff = by_minimum[Decimal("50.1")], by_minimum[50]
        self.assertGreater(at_cliff["all_btc"] - above_cliff["all_btc"], 1_650_000)
        delta = Decimal(at_cliff["all_satoshis"] - above_cliff["all_satoshis"]) / 100_000_000
        self.assertEqual(risk["cliff_50btc"]["cliff_delta_btc"], delta)
        self.assertEqual(risk["cliff_50btc"]["cliff_delta_usd"], round(delta * risk["btc_usd_reference"], 2))
        one_btc = next(row for row in risk["thresholds"] if row["min_btc"] == 1)
        self.assertEqual({key: value for key, value in by_minimum[1].items() if key != "cost_usd"},
                         {key: one_btc[key] for key in by_minimum[1] if key != "cost_usd"})
        self.assertEqual(by_minimum[1]["cost_usd"], risk["btc_usd_reference"])

    def test_economic_risk_script_curve(self):
        risk = json.loads(self.client.get("/api/exposure").content, parse_float=Decimal)["economic_risk"]
        script_curve = risk["script_curve"]
        self.assertEqual(set(script_curve), {"types", "rows"})
        self.assertEqual(script_curve["types"],
                         ["P2PK", "P2PKH", "P2WPKH", "P2TR", "P2SH", "P2WSH", "P2MS", "OTHER"])
        rows = script_curve["rows"]
        self.assertEqual(len(rows), 67)
        for cutoff, sats, counts in rows:
            self.assertIs(type(cutoff), int)
            self.assertEqual(len(sats), 8)
            self.assertEqual(len(counts), 8)
            self.assertTrue(all(type(n) is int and n >= 0 for n in sats + counts))
        for high, low in zip(rows, rows[1:]):
            self.assertGreater(high[0], low[0])
            self.assertTrue(all(a <= b for a, b in zip(high[1] + high[2], low[1] + low[2])))
        by_cutoff = {row[0]: row for row in rows}
        for price in (risk["btc_usd_reference"], Decimal(100_000), Decimal(250_000)):
            for cost in (1_000_000_000, 100_000_000, 25_000_000, 10_000_000, 1_000_000, 100_000):
                if cost >= price:
                    self.assertIn(int(Decimal(cost) * 100_000_000 / price), by_cutoff)
        for k in range(43):
            self.assertIn(int(Decimal(10) ** (Decimal(k) / 8) * 100_000_000), by_cutoff)
        cutoff = int(Decimal(25_000_000) * 100_000_000 / risk["btc_usd_reference"])
        _, sats, counts = by_cutoff[cutoff]
        self.assertEqual((round(sum(sats) / 100_000_000), sum(counts)), (3_858_898, 1_123))
        self.assertEqual((round(sum(sats[:4]) / 100_000_000), sum(counts[:4])), (2_155_794, 813))
        cliff_low = by_cutoff[5_000_000_000 - 1]
        cliff_high = by_cutoff[5_010_000_000 - 1]
        self.assertEqual(sum(cliff_low[2]) - sum(cliff_high[2]), 34_055)
        self.assertEqual(sum(cliff_low[2][:4]) - sum(cliff_high[2][:4]), 34_028)
        self.assertEqual(sum(cliff_low[2]) - sum(by_cutoff[5_000_000_000][2]), 31)
        self.assertEqual(sum(cliff_low[2]) - sum(by_cutoff[5_000_010_000][2]), 31_981)
        one = next(row for row in risk["curve"] if row["min_btc"] == 1)
        self.assertEqual(sum(by_cutoff[99_999_999][1]), one["all_satoshis"])
        self.assertEqual(sum(by_cutoff[99_999_999][2]), one["all_addresses"])

    def test_economic_risk_script_curve_strict_break_even(self):
        with tempfile.TemporaryDirectory() as directory:
            csv_path = Path(directory) / "balances.csv"
            csv_path.write_text("balance_btc,script_type\n"
                                "1,pubkey\n1.00000001,witness_v0_keyhash\n"
                                "50,pubkeyhash\n50.00000001,scripthash\n"
                                "50.1,unknown\n", encoding="utf-8")
            curve, script_curve = _empirical_risk_curve(csv_path, Decimal(100_000), 30_000_000_000, 20_000_000_000)
        rows = {row[0]: row for row in script_curve["rows"]}
        self.assertEqual(rows[100_000_000][2], [0, 1, 1, 0, 1, 0, 0, 1])
        self.assertEqual(rows[99_999_999][2], [1, 1, 1, 0, 1, 0, 0, 1])
        self.assertEqual(rows[5_000_000_000][2], [0, 0, 0, 0, 1, 0, 0, 1])
        self.assertEqual(rows[5_000_000_000][1], [0, 0, 0, 0, 5_000_000_001, 0, 0, 5_010_000_000])
        self.assertEqual(rows[5_010_000_000][2], [0] * 8)
        self.assertEqual(next(row for row in curve if row["min_btc"] == 50)["all_addresses"], 3)

    def test_economic_risk_published_size_budget(self):
        docs = Path(__file__).resolve().parents[1] / "docs"
        self.assertLess((docs / "api/exposure.json").stat().st_size, 65_000)
        self.assertLess(sum(path.stat().st_size for path in docs.rglob("*") if path.is_file()), 3_000_000)
        self.assertIn("script_curve", json.loads((docs / "api/exposure.json").read_bytes())["economic_risk"])

    def test_economic_risk_curve_without_csv(self):
        with tempfile.TemporaryDirectory() as directory:
            metrics = Path(directory) / self.settings.p11_metrics_path.name
            metrics.write_bytes(self.settings.p11_metrics_path.read_bytes())
            risk = load_exposure(metrics, self.settings.btc_census_path)["economic_risk"]
        self.assertEqual(len(risk["curve"]), 7)
        self.assertEqual([row["min_btc"] for row in risk["curve"]],
                         [row["min_btc"] for row in risk["thresholds"] if row["min_btc"] >= 1])
        self.assertIsNone(risk["cliff_50btc"])
        self.assertNotIn("script_curve", risk)

    def test_post_peak_drivers_reconcile(self):
        data = json.loads(self.client.get("/api/exposure").content, parse_float=Decimal)
        post_peak = data["post_peak_drivers"]
        peak = max(data["history"], key=lambda point: point["secure_pct"])
        self.assertEqual((post_peak["peak_block"], post_peak["peak_date"], post_peak["peak_secure_pct"]),
                         (800000, "2023-07-24", Decimal("69.36")))
        self.assertEqual(peak["block_height"], post_peak["peak_block"])
        self.assertEqual(post_peak["peak_supply_btc"], peak["circulating_btc"])
        self.assertEqual(post_peak["peak_exposed_btc"], Decimal("5955827.30960153"))
        self.assertEqual(post_peak["delta_secure_pp"], Decimal("-5.26"))
        self.assertEqual(post_peak["delta_exposed_btc"], 1266298)
        self.assertEqual(post_peak["delta_supply_btc"], 681800)
        self.assertEqual(post_peak["issuance_multiple"], Decimal("1.86"))
        self.assertEqual((post_peak["halving_block"], post_peak["halving_date"], post_peak["halving_label"]),
                         (840000, "2024-04-20", "April 2024 mining reward fell to 3.125 BTC per block"))
        self.assertEqual([(row["id"], row["delta_btc"], row["category"]) for row in post_peak["drivers"]], [
            ("p2wpkh_reuse", 1386139, "reuse"),
            ("p2wsh_reuse", 336283, "reuse"),
            ("p2tr", 181952, "structural"),
            ("p2pk", -19237, "safe_shift"),
            ("legacy_reuse", -618874, "safe_shift"),
        ])
        self.assertEqual(post_peak["p2ms_delta_btc"], Decimal("33.79162651"))
        driver_delta = sum(row["delta_btc"] for row in post_peak["drivers"])
        self.assertAlmostEqual(driver_delta + post_peak["p2ms_delta_btc"], post_peak["delta_exposed_btc"], delta=2)
        self.assertEqual(post_peak["net_reuse_btc"], 1103548)
        self.assertEqual(post_peak["net_reuse_share_pct"], Decimal("87.1"))
        self.assertEqual(post_peak["headline_takeaway"],
                         "Address reuse accounts for 87% of the net rise in exposed BTC "
                         "since the hidden-at-rest share peaked in 2023.")

    def test_halving_and_p11_correction_boundaries(self):
        self.assertEqual(circulating_satoshis(0), 0)
        for height, reward in ((209999, 50), (210000, 25), (420000, 12.5),
                               (630000, 6.25), (840000, 3.125), (1050000, 1.5625)):
            self.assertEqual(circulating_satoshis(height) - circulating_satoshis(height - 1),
                             round(reward * 100_000_000))
        self.assertEqual(exposure_correction_satoshis(91879), 50 * 100_000_000)
        self.assertEqual(exposure_correction_satoshis(91880), 150 * 100_000_000)
