import base64
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import gzip
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from backend.config import load_or_create_keys
from public_fixtures import PUBLIC_REGISTRY, write_private_registry
from backend.registry_loader import RegistryStore
from backend.seed_events import build_seed_events
from backend.verdict_engine import score_event, verify_oracle_envelope


class OracleTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with TemporaryDirectory() as directory:
            cls.keys = load_or_create_keys(Path(directory) / "keys.json")

    def score(self, tier, **fingerprints):
        return score_event(dict(tier=tier, fingerprints=fingerprints), self.keys)

    def test_key_formats_persistence_and_concurrency(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "data" / "keys.json"
            with ThreadPoolExecutor(6) as workers:
                keys = list(workers.map(load_or_create_keys, [path] * 12))
            self.assertTrue(all(k == json.loads(path.read_text()) for k in keys))
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        key = self.keys
        vapid = serialization.load_pem_private_key(key["vapid_private_pem"].encode(), None)
        self.assertIsInstance(vapid.curve, ec.SECP256R1)
        point = vapid.public_key().public_bytes(serialization.Encoding.X962,
                                                serialization.PublicFormat.UncompressedPoint)
        self.assertEqual((len(point), point[0]), (65, 4))
        self.assertEqual(base64.urlsafe_b64encode(point).decode().rstrip("="), key["vapid_public_b64url"])
        self.assertEqual(len(base64.b64decode(key["oracle_public_b64"])), 32)

    def test_verdict_rules(self):
        cases = [
            ("0A", {}, "BREAK", .995, 1), ("0B", {}, "BREAK", .995, 1),
            ("6A", {"taproot_key_path": True}, "BREAK", .995, 1),
            ("6A", {"witness_len": 1}, "CUSTODY", 0, .005),
            ("6A", {"witness_len": 3, "taproot_key_path": True}, "CUSTODY", 0, .005),
            ("6A", {}, "CUSTODY", 0, .005),
            ("6B", {"puzzle_number": 150, "puzzle_single_solve": True}, "HIGH", .90, 1),
            ("6B", {"puzzle_number": 160, "puzzle_single_solve": True, "puzzle_mass_move": True},
             "CREATOR", 0, .08),
            ("1A", {"pubkey_exposed_at_rest": True}, "HIGH", .9, 1),
        ]
        for tier in ("1B", "3A", "5A"):
            for key in ("ny_lawsuit_overlap", "p2wsh_consolidation"):
                cases.append((tier, {key: True, "patoshi_overlap": 0}, "OWNER", 0, .01))
        for tier, evidence, verdict, low, high in cases:
            with self.subTest(tier=tier, evidence=evidence):
                event = self.score(tier, **evidence)
                self.assertEqual(event["verdict"], verdict)
                self.assertLessEqual(low, event["p_break"])
                self.assertLessEqual(event["p_break"], high)
                self.assertEqual(event["p_owner"], round(1-event["p_break"], 4))
                self.assertLessEqual(len(event["reason_short"]), 120)
                self.assertNotIn(chr(0x2014), event["reason_short"])

    def test_sweep_fingerprints_raise_odds(self):
        f = {}
        prior = self.score("4A")["p_break"]
        for key in ("mixed_unrelated_owners", "size_order_sweep", "skipped_test_send",
                    "modern_sweep_on_2010", "rbf_key_snipe"):
            f[key] = True
            p = self.score("4A", **f)["p_break"]
            self.assertGreater(p, prior)
            prior = p
        self.assertEqual(self.score("4A", **f)["verdict"], "BREAK")

    def test_signed_fields_and_metadata(self):
        event = self.score("6A", witness_len=3)
        public = self.keys["oracle_public_b64"]
        self.assertTrue(verify_oracle_envelope(dict(reversed(event.items())), public))
        for field in event:
            changed = deepcopy(event)
            changed[field] = None
            self.assertFalse(verify_oracle_envelope(changed, public), field)
        for field in event["oracle"]:
            changed = deepcopy(event)
            changed["oracle"][field] += "x"
            self.assertFalse(verify_oracle_envelope(changed, public), field)
        changed = deepcopy(event)
        changed["fingerprints"]["witness_len"] = 1
        self.assertFalse(verify_oracle_envelope(changed, public))
        self.assertFalse(verify_oracle_envelope(event, base64.b64encode(bytes(32)).decode()))

    def test_six_backtests(self):
        events = build_seed_events(self.keys)
        self.assertEqual([e["verdict"] for e in events], ["CUSTODY"] + ["OWNER"] * 5)
        self.assertEqual([e["btc_amount"] for e in events], [19701, 3900, 5908, 20, 2000, 909])
        self.assertTrue(all(verify_oracle_envelope(e, self.keys["oracle_public_b64"]) for e in events))


class RegistryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.store = RegistryStore(PUBLIC_REGISTRY)

    def test_summary(self):
        s = self.store.get_summary()
        self.assertEqual((s["total_records"], s["total_btc"], s["total_usd"], s["tip_height"],
                          s["btc_usd_reference"]), (45063, 2679087.32017498, 132192571396.13, 978792, 49342.39))
        self.assertEqual(s["proof_canaries_count"], 81)
        self.assertEqual(sum(t["count"] for t in s["tiers"]), s["total_records"])
        self.assertEqual(len(s["eth_watch"]["sample_addresses"]), 4)

    def test_private_archive_never_opened_for_public_queries(self):
        root = Path(self.enterContext(TemporaryDirectory()))
        private = write_private_registry(root / "registry", "synthetic-private-output")
        store = RegistryStore(root / "registry")
        path = store.private_archive_path
        real_open = gzip.open

        def public_open(name, *args, **kwargs):
            self.assertNotEqual(name, path)
            return real_open(name, *args, **kwargs)

        with patch("backend.registry_loader.gzip.open", side_effect=public_open):
            for query in ("", private["address_or_locator"]):
                result = store.get_tier_records("4B", q=query)
                self.assertTrue(result["redacted"])
                self.assertEqual((result["total"], result["items"]), (2000, []))
                parent = store.get_tier_records("4", q=query, limit=3000)
                self.assertTrue(all(r["subtier"] != "4B" for r in parent["items"]))
        result = store.get_tier_records("4B", include_private=True, limit=1)
        self.assertFalse(result["redacted"])
        self.assertEqual([r["id"] for r in result["items"]], [private["canary_id"]])

    def test_real_cohort_records(self):
        fields = set("id tier subtier label address script_type exposure btc usd status source notes".split())
        for tier in self.store.get_summary()["tiers"]:
            for sub in tier["subtiers"]:
                if sub["subtier"] == "4B":
                    continue
                result = self.store.get_tier_records(sub["subtier"], limit=1)
                self.assertEqual(result["total"], sub["count"])
                if result["total"]:
                    self.assertEqual(set(result["items"][0]), fields)
                    self.assertEqual(result["items"][0]["subtier"], sub["subtier"])

    def test_puzzles_and_control(self):
        rows = self.store.get_puzzle_ladder()
        self.assertEqual([r["number"] for r in rows], [71, 135, 140, 145, 150, 155, 160])
        self.assertFalse(rows[0]["pubkey_exposed"])
        self.assertEqual(rows[1]["status"], "SOLVED")
        self.assertEqual(rows[4]["bounty_btc"], 15.000016)
        self.assertEqual(rows[-1]["classical_gpu_years"], 480000)
        control = self.store.get_control_index()
        series = control["series"]
        self.assertEqual((len(series), series[0]["period"], series[-1]["period"]), (12, "2024 Q1", "2026 Q4"))
        self.assertEqual(series[-1]["ratio"], control["current_ratio"])
        self.assertIn("fixed quarterly examples", control["methodology"])
        for point in series:
            self.assertAlmostEqual(point["ratio"], point["exposed_rate_bps"] / point["hidden_rate_bps"])


if __name__ == "__main__":
    unittest.main()
