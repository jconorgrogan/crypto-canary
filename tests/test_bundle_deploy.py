"""Smoke tests for an installation with only the public deployment snapshots."""

import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing
from decimal import Decimal
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from backend.app import create_app
from backend.config import BUNDLE_DATA, Settings, load_or_create_keys


class BundleDeployTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.runtime = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        missing = cls.runtime / "missing_sibling"
        with (patch.dict(os.environ, {"CANARY_DATA_DIR": str(cls.runtime)}, clear=True),
              patch("backend.config.LOCAL_REGISTRY", missing),
              patch("backend.config.LOCAL_EXPOSURE", missing)):
            cls.settings = Settings()
            cls.client = cls.enterClassContext(TestClient(create_app(cls.settings)))

    def get(self, path, **params):
        response = self.client.get(path, params=params)
        self.assertEqual(response.status_code, 200, path)
        self.assertEqual(response.headers["X-Content-Type-Options"], "nosniff")
        self.assertEqual(response.headers["X-Frame-Options"], "DENY")
        self.assertEqual(response.headers["Referrer-Policy"], "no-referrer")
        return response

    def test_bundle_and_database_exclude_private_membership(self):
        self.assertEqual(self.settings.registry_dir, BUNDLE_DATA / "registry")
        self.assertEqual(self.settings.data_dir, self.runtime)
        with (patch.dict(os.environ, clear=True),
              patch("backend.config.LOCAL_EXPOSURE", self.runtime / "missing_sibling")):
            for name in ("p11_addresses_path", "p11_metrics_path", "btc_census_path",
                         "lost_eth_path", "lost_eth_audit_path"):
                self.assertEqual(getattr(self.settings, name).resolve().parent, BUNDLE_DATA)
        self.assertEqual(list(BUNDLE_DATA.rglob("tier4_stealth_ladder.jsonl.gz")), [])
        self.assertLess(sum(p.stat().st_size for p in BUNDLE_DATA.rglob("*") if p.is_file()), 10_000_000)
        with closing(sqlite3.connect(self.settings.canary_index_path)) as db:
            self.assertEqual(db.execute("""
                SELECT COUNT(*) FROM canary_addresses WHERE is_private OR subtier = '4B'
            """).fetchone()[0], 0)
            self.assertEqual(db.execute("""
                SELECT COUNT(*) FROM canary_addresses WHERE tier = '7' AND subtier = '7A'
            """).fetchone()[0], 117423)

    def test_public_routes(self):
        self.assertTrue(self.get("/api/health").json()["ok"])
        status = json.loads(self.get("/api/status").content, parse_float=Decimal)
        tiers = {tier["tier"]: tier for tier in status["tiers"]}
        withheld = next(sub for sub in tiers["4"]["subtiers"] if sub["subtier"] == "4B")
        self.assertEqual((withheld["count"], withheld["btc"], withheld["redacted"]),
                         (2000, Decimal("426834.23623327"), True))
        self.assertEqual(tiers["7"]["count"], 117423)
        exposure = self.get("/api/exposure").json()
        self.assertEqual(exposure["global_summary"]["exposed_addresses_ge1btc"], 151742)
        self.assertEqual(self.get("/api/recent-pulse").json()["hours"]["source"], "audit_snapshot")
        self.assertEqual(self.get("/api/tiers/7").json()["total"], 117423)
        withheld = self.get("/api/tiers/4B").json()
        self.assertEqual((withheld["redacted"], withheld["total"], withheld["items"]), (True, 2000, []))
        for query, address, tier in (
            ("34xp4v", "34xp4vRoCGJym3xR7yCVPFHoCNxv4Twseo", "7"),
            ("0x2B6eD29A95753C3Ad948348e3e7b1A251080Ffb9",
             "0x2B6eD29A95753C3Ad948348e3e7b1A251080Ffb9", "ETH-1"),
        ):
            with self.subTest(tier=tier):
                matches = self.get("/api/lookup", q=query).json()["matches"]
                self.assertIn((address, tier), {(item["address"], item["tier"]) for item in matches})
        self.assertEqual(self.get("/sw.js").headers["Service-Worker-Allowed"], "/")

    def test_stateless_signing_identity(self):
        keys_json = self.settings.keys_path.read_text()
        unused_keys_path = self.runtime / "stateless" / "keys.json"
        with patch.dict(os.environ, CANARY_KEYS_JSON=keys_json):
            self.assertEqual(load_or_create_keys(unused_keys_path), self.client.app.state.keys)
            self.assertFalse(unused_keys_path.exists())
