"""Recent pulse API coverage using the P11 snapshot and a mocked block feed."""

import io
import json
import tempfile
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import AsyncMock, patch

from fastapi.testclient import TestClient

from backend.app import create_app
from public_fixtures import public_settings
from backend.recent_pulse import BLOCKS_URL


class RecentPulseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.app = create_app(public_settings(directory))
        with (patch.dict("os.environ", CANARY_RECENT_PULSE_LIVE_APPROVED="1"),
              patch("backend.app.HEARTBEAT_PATH", directory / "missing.json"),
              patch("backend.live_heartbeat.LiveHeartbeat._run", new_callable=AsyncMock)):
            cls.client = cls.enterClassContext(TestClient(cls.app))

    def setUp(self):
        self.open_blocks = self.enterContext(patch(
            "backend.recent_pulse.urlopen", side_effect=AssertionError("Unexpected outgoing HTTP request"),
        ))

    def request_pulse(self, **params):
        response = self.client.get("/api/recent-pulse", params=params)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertNotIn(chr(0x2014), response.text)
        body = response.json()
        self.assertEqual(datetime.fromisoformat(body["generated_utc"]).tzinfo, UTC)
        return body

    def assert_snapshot(self, hours):
        self.assertFalse(hours["live"])
        self.assertEqual(hours["source"], "audit_snapshot")
        self.assertEqual(hours["tip_height"], 978792)
        self.assertIsNone(hours["total_txs"])
        self.assertEqual(hours["canary_breaks"], 0)
        self.assertEqual([block["height"] for block in hours["blocks"]],
                         [978770, 978773, 978774, 978787, 978792])
        for block in hours["blocks"]:
            self.assertEqual((block["canary_breaks"], block["status"]), (0, "CLEAR"))
            for field in ("tx_count", "size_mb", "median_fee_sat_vb"):
                self.assertIsNone(block[field])

    def test_exact_trailing_checkpoint_deltas(self):
        body = self.request_pulse(live=0)
        self.assert_snapshot(body["hours"])
        self.open_blocks.assert_not_called()
        history = self.client.get("/api/exposure").json()["history"]
        for days, intervals, net_btc, net_pp, start in (
            (30, 4, 99973.29, -0.48, "Nov 2"),
            (90, 11, 102507.93, -0.44, "Aug 31"),
        ):
            with self.subTest(days=days):
                window = body[f"days_{days}"]
                self.assertEqual(window["window_label"], f"Last {days} days ({start} to Nov 30, 2026)")
                self.assertEqual(window["total_weeks"], intervals)
                self.assertEqual(len(window["points"]), intervals)
                self.assertEqual(window["net_exposed_btc"], net_btc)
                self.assertEqual(window["net_secure_pp"], net_pp)
                self.assertEqual(round(sum(point["delta_exposed_btc"] for point in window["points"]), 2), net_btc)
                checkpoints = history[-(intervals + 1):]
                positive = 0
                for point, prev, curr in zip(window["points"], checkpoints, checkpoints[1:]):
                    delta_btc = round(curr["exposed_btc"] - prev["exposed_btc"], 2)
                    positive += delta_btc > 0
                    self.assertEqual(point, dict(
                        from_block=prev["block_height"], to_block=curr["block_height"],
                        from_date=prev["date_est"], to_date=curr["date_est"],
                        label=datetime.fromisoformat(curr["date_est"]).strftime("%b %d").replace(" 0", " "),
                        delta_exposed_btc=delta_btc, delta_secure_pp=round(curr["secure_pct"] - prev["secure_pct"], 2),
                        exposed_btc=curr["exposed_btc"], secure_pct=curr["secure_pct"],
                        direction="more_exposed" if delta_btc > 0 else "more_secure",
                    ))
                self.assertEqual(window["positive_weeks"], positive)

    def test_routine_scanner_wakeups_keep_pulse_clear(self):
        heartbeat = {"source": "live_scan", "blocks": [
            {"height": 978792, "tx_count": 3000, "wakeups": 100, "activations": 0}]}
        with patch.object(self.app.state.live_heartbeat, "report", new_callable=AsyncMock, return_value=heartbeat):
            hours = self.request_pulse()["hours"]
        self.assertEqual(hours["canary_breaks"], 0)
        self.assertEqual(hours["blocks"][0]["wakeups"], 100)
        self.assertEqual(hours["blocks"][0]["status"], "CLEAR")
        self.open_blocks.assert_not_called()

    def test_live_blocks_cache_expiry_and_offline_fallback(self):
        tip = 978792
        rows = [dict(height=tip - offset, timestamp=1796418527 - offset * 600,
                     tx_count=3120 - offset, size=1680000, extras={"medianFee": 6})
                for offset in range(15)]
        self.open_blocks.side_effect = [
            io.BytesIO(json.dumps(rows).encode()), TimeoutError(),
            io.BytesIO(json.dumps(rows[:10]).encode()), io.BytesIO(json.dumps(rows[10:]).encode()),
        ]
        now = 1000
        # Exercise the standalone provider cache with no daemon state available.
        with (patch("backend.recent_pulse.monotonic", side_effect=lambda: now),
              patch.object(self.app.state.live_heartbeat, "report", new_callable=AsyncMock, return_value=None)):
            hours = self.request_pulse()["hours"]
            self.open_blocks.assert_called_once_with(BLOCKS_URL, timeout=3)
            self.assertEqual(hours["window_label"], "Last ~2.5 hours (15 blocks)")
            self.assertEqual((hours["source"], hours["live"], hours["tip_height"]), ("mempool.space", True, tip))
            self.assertEqual(hours["total_txs"], sum(row["tx_count"] for row in rows))
            self.assertEqual(hours["canary_breaks"], 0)
            self.assertEqual([block["height"] for block in hours["blocks"]], list(range(tip - 14, tip + 1)))
            self.assertEqual(hours["blocks"][-1], dict(
                height=tip, timestamp=1796418527, time_utc="21:08 UTC", tx_count=3120,
                size_mb=1.68, median_fee_sat_vb=6, canary_breaks=0, status="CLEAR",
            ))
            now += 59
            self.assertEqual(self.request_pulse()["hours"], hours)
            self.assert_snapshot(self.request_pulse(live=0)["hours"])
            self.assertEqual(self.open_blocks.call_count, 1)
            now += 1
            self.assert_snapshot(self.request_pulse()["hours"])
            self.assertEqual(self.open_blocks.call_count, 2)
            now += 60
            self.assertEqual(self.request_pulse()["hours"], hours)
            self.assertEqual(self.open_blocks.call_count, 4)
            self.open_blocks.assert_called_with(f"{BLOCKS_URL}/{tip - 10}", timeout=3)

    def test_live_requires_deployment_approval(self):
        with patch.object(self.app.state.recent_pulse, "live_approved", False):
            self.assert_snapshot(self.request_pulse(live=1)["hours"])
        self.open_blocks.assert_not_called()
