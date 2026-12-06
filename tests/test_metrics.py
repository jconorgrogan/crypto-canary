"""Offline checks for aggregate telemetry, privacy and restart checkpoints."""
import json
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

from fastapi.testclient import TestClient

from backend.app import create_app
from backend.db import Database
from backend.metrics import (
    Metrics, empty_checkpoint, merge_site_metrics, normalize_referrer, validate_checkpoint,
)
from public_fixtures import public_settings
from scripts.live_canary_sweep import checkpoint_metrics


ORIGIN = "https://jconorgrogan.github.io"
HIT = dict(event="pageview", site="pages", referrer_host="https://WWW.T.CO:443/private?q=secret")
START = datetime(2026, 12, 4, 23, 30, tzinfo=UTC)


class MetricsAPITests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.settings = public_settings(cls.temp)
        cls.client = cls.enterClassContext(TestClient(create_app(cls.settings)))

    def test_simple_cors_and_public_summary(self):
        before = self.client.get("/api/metrics").json()
        response = self.client.post("/api/metrics/hit", content=json.dumps(HIT), headers={
            "Origin": ORIGIN, "Content-Type": "text/plain", "Sec-Fetch-Site": "cross-site",
        })
        self.assertEqual(response.status_code, 204)
        self.assertEqual(response.content, b"")
        self.assertEqual(response.headers["Access-Control-Allow-Origin"], ORIGIN)
        self.assertEqual(response.headers["Vary"], "Origin")
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        self.assertNotIn("set-cookie", response.headers)
        response = self.client.get("/api/metrics", headers={"Origin": ORIGIN})
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.headers["Access-Control-Allow-Origin"], "*")
        self.assertEqual(response.headers["Cache-Control"], "no-store")
        after = response.json()
        self.assertEqual(after["events"]["pageview"], before["events"]["pageview"] + 1)
        self.assertEqual(after["sites"]["pages"], before["sites"]["pages"] + 1)
        self.assertIn("t.co", [row["host"] for row in after["referrers"]])
        self.assertNotIn("secret", response.text)
        self.assertEqual(self.client.post("/api/metrics/hit", json=HIT).status_code, 204)
        self.assertEqual(self.client.post("/api/metrics/hit", json=dict(HIT, event="tab_migration")).status_code, 204)
        self.assertEqual(self.client.get("/api/metrics").json()["events"]["tab_migration"],
                         before["events"]["tab_migration"] + 1)
        self.assertEqual(self.client.get("/metrics").status_code, 200)
        self.assertEqual(self.client.get("/api/site-metrics.json").status_code, 200)

    def test_validation_and_csrf(self):
        before = self.client.get("/api/metrics").json()["events"]
        for invalid in (dict(HIT, event="unexpected"), dict(HIT, address="wallet-secret"),
                        dict(HIT, site="unknown"), dict(HIT, referrer_host=123)):
            response = self.client.post("/api/metrics/hit", json=invalid, headers={"Origin": ORIGIN})
            self.assertEqual(response.status_code, 422)
            self.assertNotIn("wallet-secret", response.text)
        response = self.client.post("/api/metrics/hit", content=b"x" * 513,
                                    headers={"Content-Type": "text/plain", "Origin": ORIGIN})
        self.assertEqual(response.status_code, 413)
        self.assertEqual(self.client.post("/api/metrics/hit", json=HIT,
                                         headers={"Origin": "https://untrusted.example"}).status_code, 403)
        for origin in (ORIGIN, "https://untrusted.example", "https://crypto-canary.onrender.com"):
            response = self.client.post("/api/wallet-check", json={"address": "unused"}, headers={"Origin": origin})
            self.assertEqual(response.status_code, 403)
        self.assertEqual(self.client.get("/api/metrics").json()["events"], before)


class MetricsStorageTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(self.enterContext(tempfile.TemporaryDirectory())) / "metrics.db"
        self.now = START
        self.store = Metrics(Database(self.path), lambda: self.now)

    def hit(self, visitor="198.51.100.33", event="pageview", host="t.co"):
        self.store.hit(event, "pages", host, visitor, "Private UA sample")

    def test_uniques_rotate_and_prune(self):
        self.hit()
        self.hit(event="wallet_check")
        self.hit("198.51.100.44")
        before = self.store.summary()
        self.assertEqual(before["unique_visitors_today"], 2)
        with self.store.db.connect() as db:
            hashes = [row[0] for row in db.execute("SELECT visitor_hash FROM metrics_daily_uniques")]
            self.assertTrue(all(len(value) == 16 for value in hashes))
        self.assertNotIn(b"198.51.100.", self.path.read_bytes())
        self.assertNotIn(b"Private UA sample", self.path.read_bytes())
        self.now += timedelta(hours=1)
        self.assertEqual(self.store.summary()["unique_visitors_today"], 0)
        self.hit()
        with self.store.db.connect() as db:
            rows = db.execute("SELECT day_utc, visitor_hash FROM metrics_daily_uniques").fetchall()
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0][0], "2026-12-05")
            self.assertNotIn(rows[0][1], hashes)
        self.now += timedelta(hours=48)
        self.hit()
        self.assertEqual(len(self.store.summary()["hourly"]), 1)

    def test_referrer_normalization_and_cap(self):
        for source, expected in (
            ("https://www.Twitter.com/a?wallet=secret", "x.com"),
            ("t.co:443", "t.co"), ("https://github.com", "github.com"),
            ("http://127.0.0.1", "other"), ("203.0.113.4", "other"),
            ("bc1q" + "a" * 38 + ".example.com", "other"),
            ("http://crypto-canary.onrender.com/", "crypto-canary.onrender.com"), ("坏.example", "other"), ("https://old.mobile.reddit.com", "reddit.com"), ("https://tenant.github.com", "other"),
        ):
            self.assertEqual(normalize_referrer(source), expected)
        for i in range(202):
            self.hit(host=f"host{i}.example")
        summary = self.store.summary()
        refs = {row["host"]: row["count"] for row in summary["referrers"]}
        self.assertEqual(len(refs), 1)
        self.assertEqual(refs["other"], 202)
        self.assertEqual(sum(refs.values()), 202)

    def test_legacy_referrers_bucket_without_double_counting(self):
        self.hit()
        live = self.store.summary()
        live["referrers"].append({"host": "tenant.example", "count": 3})
        checkpoint = merge_site_metrics(empty_checkpoint(), live)
        checkpoint["total_referrers"]["tenant.example"] = checkpoint["total_referrers"].pop("other")
        checkpoint["last_instance"]["referrers"]["tenant.example"] = checkpoint["last_instance"]["referrers"].pop("other")
        result = merge_site_metrics(checkpoint, live)
        self.assertEqual(result["total_referrers"], {"t.co": 1, "other": 3})
        self.assertEqual(result["last_instance"]["referrers"], {"t.co": 1, "other": 3})

    def test_checkpoint_deltas_and_restart(self):
        self.hit()
        first = merge_site_metrics(empty_checkpoint(), self.store.summary())
        self.hit(event="wallet_check")
        self.hit()
        second = merge_site_metrics(first, self.store.summary())
        self.assertEqual(second["total_events"]["pageview"], 2)
        self.assertEqual(second["total_events"]["wallet_check"], 1)
        self.assertEqual(second["daily"][0]["unique_visitors_est"], 1)
        self.assertEqual(second["hourly"][0]["pageviews"], 2)
        self.assertEqual(merge_site_metrics(second, self.store.summary()), second)
        # Fresh ephemeral DB, same UTC hour: retain both instances' buckets.
        self.store = Metrics(Database(self.path.with_name("fresh.db")), lambda: self.now)
        self.hit()
        third = merge_site_metrics(second, self.store.summary())
        self.assertEqual(third["total_events"]["pageview"], 3)
        self.assertEqual(third["total_referrers"]["t.co"], 3)
        self.assertEqual(third["daily"][0]["unique_visitors_est"], 2)
        self.assertEqual(third["hourly"][0]["pageviews"], 3)
        self.now += timedelta(days=31)
        self.hit()
        fourth = merge_site_metrics(third, self.store.summary())
        self.assertEqual(fourth["total_sites"]["pages"], 4)
        self.assertEqual(len(fourth["daily"]), 1)
        self.assertEqual(len(fourth["hourly"]), 1)
        validate_checkpoint(fourth)

    def test_checkpoint_rejects_unknown_fields(self):
        live = self.store.summary()
        live["address"] = "not allowed"
        with self.assertRaises(ValueError):
            merge_site_metrics(empty_checkpoint(), live)
        live = self.store.summary()
        live["referrers"] = [{"host": "192.0.2.25", "count": 1}]
        self.assertEqual(merge_site_metrics(empty_checkpoint(), live)["total_referrers"], {"other": 1})


class MetricsSweepTests(unittest.IsolatedAsyncioTestCase):
    async def test_soft_failure_and_success(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        checkpoint = directory / "site-metrics.json"
        store = Metrics(Database(directory / "db"), lambda: START)
        store.hit("pageview", "render", "x.com", "192.0.2.5", "test")
        with patch("scripts.live_canary_sweep.aiohttp.ClientSession") as client:
            session = MagicMock()
            client.return_value.__aenter__.return_value = session
            remote = MagicMock()
            remote.status = 200
            remote.json = AsyncMock(return_value=store.summary())
            session.get.return_value.__aenter__.return_value = remote
            await checkpoint_metrics(checkpoint)
            data = checkpoint.read_bytes()
            self.assertEqual(json.loads(data)["total_events"]["pageview"], 1)
            session.get.side_effect = TimeoutError
            await checkpoint_metrics(checkpoint)
            self.assertEqual(checkpoint.read_bytes(), data)
