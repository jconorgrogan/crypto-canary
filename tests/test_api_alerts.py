"""Integration coverage for public events, free alerts, and delivery."""

import asyncio
import base64
import hashlib
import hmac
import json
import sqlite3
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import aiohttp
import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
from pywebpush import WebPushException, webpush_async

from public_fixtures import public_settings
from backend.app import create_app
from backend.config import load_or_create_keys
from backend.push_service import PublicResolver
from backend.verdict_engine import score_event, sign_event


DEVICE = {
    "endpoint": "https://push.example.test/device",
    "keys": {"p256dh": "test-p256dh", "auth": "test-auth"},
    "user_agent": "Test client",
}
WEBHOOK_URL = "https://webhook.example.test/canary"
SCENARIO = {"scenario": "nums_keypath_break"}
DEFAULT_PROFILE = {
    "configured": False, "min_severity": "INFO", "webhook_url": None,
    "ntfy_topic": None, "push_devices_count": 0,
}


class MockResponse:
    def __init__(self, status):
        self.status = status

    async def text(self):
        return ""

    def release(self):
        pass

    async def wait_for_close(self):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        self.release()
        return False


class APIIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = Path(cls.enterClassContext(tempfile.TemporaryDirectory()))
        cls.settings = public_settings(directory)
        with TestClient(create_app(cls.settings)):
            pass

    def setUp(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.settings = replace(self.settings, data_dir=directory)
        source = type(self).settings.canary_index_path
        self.settings.canary_index_path.symlink_to(source)
        self.app = create_app(self.settings)
        self.webpush = self.enterContext(patch("backend.push_service.pywebpush.webpush_async"))
        self.transport = self.enterContext(patch.object(
            aiohttp.ClientSession, "_request", autospec=True,
            side_effect=AssertionError("Unexpected outgoing HTTP request"),
        ))
        self.client = self.enterContext(TestClient(self.app))

    def test_public_routes_and_seeded_events(self):
        health = self.client.get("/api/health").json()
        self.assertTrue(health["ok"])
        self.assertEqual(health["access_mode"], "free_public")
        self.assertEqual(health["registry_tip_height"], 978792)
        self.assertEqual(health["tip_height"], max(978792, health["btc_tip_height"]))
        status = self.client.get("/api/status").json()
        self.assertEqual(status["access_mode"], "free_public")
        self.assertEqual(status["push_subscribers_count"], 0)
        self.assertEqual(status["vapid_public_key"], self.client.get("/api/push/vapid-public-key").json()["public_key"])
        self.assertEqual(len(self.client.get("/api/puzzles").json()["items"]), 7)
        self.assertEqual(self.client.get("/api/control-index").json()["current_ratio"], 1.04)
        self.assertEqual(self.client.get("/api/plans").status_code, 404)
        self.assertEqual(self.client.post("/api/subscribe/checkout").status_code, 404)
        self.assertEqual(self.client.post("/api/subscribe/webhook/stripe").status_code, 404)
        self.assertIn("text/html", self.client.get("/").headers["content-type"])
        self.assertEqual(self.client.get("/static/app.js").status_code, 200)
        worker = self.client.get("/sw.js")
        self.assertEqual(worker.headers["service-worker-allowed"], "/")
        events = self.client.get("/api/events").json()
        self.assertEqual(len(events), 6)
        for event in events:
            self.assertIn(event["verdict"], {"OWNER", "CUSTODY"})
            self.assertFalse(event["verdict_locked"])
            self.assertFalse(event["alarm_only"])
            self.assertTrue(self.client.post("/api/oracle/verify", json={"event": event}).json()["valid"])

    def test_event_migration_preserves_verdicts_and_verifiability(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        settings = replace(self.settings, data_dir=directory)
        settings.canary_index_path.symlink_to(self.settings.canary_index_path.resolve())
        keys = load_or_create_keys(settings.keys_path)
        original = sign_event({
            "id": "legacy", "created_at": "2026-12-01T00:00:00Z", "created_at_ts": 1796083200,
            "verdict_unlock_at_ts": 1796085000, "verdict": "BREAK", "verdict_locked": False,
            "severity": "CODE_BLACK", "p_break": 0.9999, "p_owner": 0.0001,
            "fingerprint_tags": ["Key Path"], "reason_short": "Historical event", "is_simulated": True,
        }, keys)
        with sqlite3.connect(settings.db_path) as connection:
            connection.execute("""
                CREATE TABLE events (id TEXT PRIMARY KEY, created_at TEXT, created_at_ts REAL,
                                     unlock_at_ts REAL NOT NULL, is_simulated INTEGER, payload_json TEXT)
            """)
            connection.execute(
                "INSERT INTO events VALUES (?, ?, ?, ?, ?, ?)",
                ("legacy", original["created_at"], original["created_at_ts"],
                 original["verdict_unlock_at_ts"], 1, json.dumps(original)),
            )
        with TestClient(create_app(settings)) as client:
            event, = client.get("/api/events").json()
            self.assertEqual(event["verdict"], "BREAK")
            self.assertFalse(event["alarm_only"])
            self.assertNotIn("verdict_unlock_at_ts", event)
            self.assertTrue(client.post("/api/oracle/verify", json={"event": event}).json()["valid"])
            self.assertTrue(client.post("/api/oracle/verify", json={"event": original}).json()["valid"])
            self.assertEqual(client.post("/api/simulate", json=SCENARIO).status_code, 200)
        with TestClient(create_app(settings)) as client:
            self.assertEqual(client.get("/api/events").json()[1], event)

    def test_five_instant_simulations_are_persisted_and_signed(self):
        for scenario, verdict in {
            "nums_keypath_break": "BREAK",
            "p2pk_benign_rotation": "OWNER",
            "puzzle_150_solve": "HIGH",
            "puzzle_creator_sweep": "CREATOR",
            "eth_lost_eoa_move": "WATCH",
        }.items():
            with self.subTest(scenario=scenario):
                response = self.client.post("/api/simulate", json={"scenario": scenario})
                self.assertEqual(response.status_code, 200)
                event = response.json()
                self.assertEqual(event["verdict"], verdict)
                self.assertTrue(event["is_simulated"])
                self.assertFalse(event["alarm_only"])
                self.assertFalse(event["verdict_locked"])
                self.assertNotIn("verdict_unlock_at_ts", event)
                self.assertIsInstance(event["p_break"], float)
                self.assertIsInstance(event["p_owner"], float)
                self.assertIsInstance(event["fingerprint_tags"], list)
                self.assertTrue(event["reason_short"])
                self.assertTrue(self.client.post("/api/oracle/verify", json={"event": event}).json()["valid"])
                tampered = {**event, "p_break": 0.01}
                self.assertFalse(self.client.post("/api/oracle/verify", json={"event": tampered}).json()["valid"])
                self.assertEqual(self.client.get("/api/events", params={"limit": 1}).json(), [event])
        self.assertEqual(len(self.client.get("/api/events").json()), 11)
        self.assertEqual(self.client.post("/api/simulate", json={"scenario": "unknown"}).status_code, 422)

    def test_preferences_are_cookie_backed_private_and_persistent(self):
        self.assertEqual(self.client.get("/api/alerts/me").json(), DEFAULT_PROFILE)
        preferences = self.client.post("/api/alerts/preferences", json={
            "min_severity": "HIGH", "webhook_url": WEBHOOK_URL, "ntfy_topic": "  canary-test_1  ",
        })
        cookie = preferences.headers["set-cookie"].lower()
        self.assertIn("cc_alert_id=", cookie)
        self.assertIn("httponly", cookie)
        self.assertIn("samesite=lax", cookie)
        expected = {**DEFAULT_PROFILE, "configured": True, "min_severity": "HIGH",
                    "webhook_url": WEBHOOK_URL, "ntfy_topic": "canary-test_1"}
        self.assertEqual(preferences.json(), expected)
        self.assertEqual(self.client.get("/api/alerts/me").json(), expected)
        self.assertEqual(self.client.get("/api/status").json()["push_subscribers_count"], 1)
        self.assertNotEqual(preferences.headers["x-canary-webhook-secret"], self.client.cookies["cc_alert_id"])
        for body in ({"ntfy_topic": "../../admin"}, {"ntfy_topic": "a?x=y"}, {"min_severity": "LOW"},
                     {"webhook_url": "http://webhook.example.test/canary"}, {"webhook_url": "http://127.0.0.1/test"}, {"webhook_url": "https://[::1]/test"},
                     {"webhook_url": "http://127.000.000.001/test"}):
            self.assertEqual(self.client.post("/api/alerts/preferences", json=body).status_code, 422)
        with TestClient(create_app(self.settings), cookies=self.client.cookies) as restarted:
            self.assertEqual(restarted.get("/api/alerts/me").json(), expected)
            restarted.cookies.clear()
            self.assertEqual(restarted.get("/api/alerts/me").json(), DEFAULT_PROFILE)
        cleared = self.client.post("/api/alerts/preferences", json={"ntfy_topic": None, "webhook_url": None})
        self.assertEqual(cleared.json(), {**expected, "webhook_url": None, "ntfy_topic": None})
        self.assertNotIn("x-canary-webhook-secret", cleared.headers)
        self.assertEqual(self.client.get("/api/status").json()["push_subscribers_count"], 0)

    def test_push_devices_are_isolated_and_expired_devices_are_removed(self):
        response = self.client.post("/api/push/subscribe", json=DEVICE)
        self.assertIn("cc_alert_id=", response.headers["set-cookie"])
        original = response.json()
        self.assertTrue(original["ok"])
        self.assertEqual(original["push_devices_count"], 1)
        self.assertEqual(self.client.post("/api/push/subscribe", json=DEVICE).json()["id"], original["id"])
        alternate = {**DEVICE, "endpoint": DEVICE["endpoint"] + "/second"}
        self.assertEqual(self.client.post("/api/push/subscribe", json=alternate).json()["push_devices_count"], 2)
        self.assertEqual(self.client.get("/api/alerts/me").json()["push_devices_count"], 2)
        with TestClient(create_app(self.settings)) as stranger:
            self.assertEqual(stranger.post("/api/push/subscribe", json=DEVICE).status_code, 409)
            self.assertEqual(stranger.get("/api/alerts/me").json(), DEFAULT_PROFILE)
            self.assertEqual(stranger.delete("/api/push/subscribe").json()["push_devices_count"], 0)
        removed = self.client.request("DELETE", "/api/push/subscribe", json={"endpoint": DEVICE["endpoint"]})
        self.assertEqual(removed.json()["push_devices_count"], 1)
        self.webpush.side_effect = WebPushException("expired", response=SimpleNamespace(status=410))
        result = self.client.post("/api/push/test").json()["delivery_results"]
        self.assertEqual([entry["status"] for entry in result], ["failed"])
        self.assertEqual(self.client.get("/api/alerts/me").json()["push_devices_count"], 0)
        self.client.post("/api/push/subscribe", json=DEVICE)
        self.assertEqual(self.client.delete("/api/push/subscribe").json()["push_devices_count"], 0)

    def test_real_vapid_encryption_with_mocked_transport(self):
        key = ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(
            serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint,
        )
        subscription = {**DEVICE, "keys": {
            "p256dh": base64.urlsafe_b64encode(key).decode().rstrip("="),
            "auth": base64.urlsafe_b64encode(b"0123456789abcdef").decode().rstrip("="),
        }}
        self.assertEqual(self.client.post("/api/push/subscribe", json=subscription).status_code, 200)
        self.webpush.side_effect = webpush_async
        self.transport.side_effect = None
        self.transport.return_value = MockResponse(201)
        delivery, = self.client.post("/api/push/test").json()["delivery_results"]
        self.assertEqual(delivery["status"], "sent", delivery["detail"])
        self.assertEqual(self.transport.call_args.args[1:], ("POST", DEVICE["endpoint"]))
        headers = self.transport.call_args.kwargs["headers"]
        self.assertTrue(headers["Authorization"].startswith("vapid "))
        self.assertEqual(headers["content-encoding"], "aes128gcm")

    def test_delivery_rejects_legacy_plaintext_webhook(self):
        self.client.post("/api/alerts/preferences", json={"webhook_url": WEBHOOK_URL})
        self.app.state.db.save_preferences(self.client.cookies["cc_alert_id"],
                                            {"webhook_url": "http://webhook.example.test/canary"})
        result = self.client.post("/api/push/test").json()
        self.assertEqual([(item["channel"], item["status"]) for item in result["delivery_results"]],
                         [("webhook", "failed")])
        self.transport.assert_not_called()

    def test_test_delivery_and_simulation_dispatch_block(self):
        self.transport.side_effect = None
        self.transport.return_value = MockResponse(204)
        profile = self.client.post("/api/alerts/preferences", json={
            "min_severity": "HIGH", "webhook_url": WEBHOOK_URL, "ntfy_topic": "canary-test_1",
        })
        secret = profile.headers["x-canary-webhook-secret"]
        self.client.post("/api/push/subscribe", json=DEVICE)
        with TestClient(create_app(self.settings)) as other:
            other.post("/api/alerts/preferences", json={"min_severity": "WATCH", "ntfy_topic": "second"})
        self.assertEqual(self.client.get("/api/status").json()["push_subscribers_count"], 2)

        result = self.client.post("/api/push/test").json()
        self.assertEqual([(item["channel"], item["status"]) for item in result["delivery_results"]],
                         [("push", "sent"), ("ntfy", "sent"), ("webhook", "sent")])
        self.check_delivery(secret, ["canary-test_1"], "Test notification", "2", "test_tube")
        test_notice = json.loads(self.webpush.call_args.kwargs["data"])
        self.assertEqual(test_notice["event"]["type"], "push_test")
        self.assertEqual(self.webpush.call_args.kwargs["subscription_info"]["keys"], DEVICE["keys"])
        self.assertEqual(self.webpush.call_args.kwargs["vapid_claims"], {"sub": self.settings.vapid_subject})

        self.webpush.reset_mock()
        self.transport.reset_mock()
        self.client.post("/api/simulate", json={"scenario": "p2pk_benign_rotation"})
        self.client.portal.call(self._wait_for_dispatch)
        self.webpush.assert_not_called()
        self.transport.assert_not_called()
        with patch.object(self.app.state.push, "dispatch") as dispatch:
            event = self.client.post("/api/simulate", json=SCENARIO).json()
            dispatch.assert_not_called()
        self.client.portal.call(self._wait_for_dispatch)
        self.webpush.assert_not_called()
        self.transport.assert_not_called()
        self.client.portal.call(self._dispatch_simulation, event)
        self.webpush.assert_not_called()
        self.transport.assert_not_called()
        with sqlite3.connect(self.settings.db_path) as connection:
            rows = connection.execute(
                "SELECT channel, status FROM alert_delivery_logs WHERE event_id = ? ORDER BY channel",
                (event["id"],),
            ).fetchall()
        self.assertEqual(rows, [])

    async def _dispatch_simulation(self, event):
        self.app.state.push.dispatch(event)
        await self._wait_for_dispatch()

    def _webhook_call(self):
        hook, = [call for call in self.transport.call_args_list if call.args[2] == WEBHOOK_URL]
        return hook

    def check_delivery(self, secret, topics, body, priority, tags, title="Crypto Canary"):
        hook = self._webhook_call()
        signature = hmac.new(secret.encode(), hook.kwargs["data"], hashlib.sha256).hexdigest()
        self.assertEqual(hook.kwargs["headers"]["X-Canary-Signature"], "sha256=" + signature)
        calls = [call for call in self.transport.call_args_list if call != hook]
        self.assertEqual(sorted(call.args[2] for call in calls),
                         sorted("https://ntfy.sh/" + topic for topic in topics))
        for call in calls:
            self.assertEqual(call.args[0].timeout.total, 3)
            self.assertEqual(call.args[1], "POST")
            self.assertFalse(call.kwargs["allow_redirects"])
            self.assertEqual(call.kwargs["data"], body.encode())
            self.assertEqual(call.kwargs["headers"],
                             {"Title": title, "Priority": priority, "Tags": tags})

    async def _wait_for_dispatch(self):
        await asyncio.gather(*self.app.state.push.tasks)


class SSEIntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def test_all_viewers_receive_full_simulations_and_test_toasts(self):
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        app = create_app(public_settings(directory))
        async with app.router.lifespan_context(app):
            first = await self.open_stream(app)
            second = await self.open_stream(app, "cc_alert_id=unknown")
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
                result = await client.post("/api/simulate", json=SCENARIO)
                event = result.json()
                self.assertEqual(event["verdict"], "BREAK")
                self.assertFalse(event["alarm_only"])
                self.assertFalse(event["verdict_locked"])
                self.assertTrue(event["oracle"])
                self.assertEqual(await self.read_frame(first), ("event", event))
                self.assertEqual(await self.read_frame(second), ("event", event))
                self.assertTrue((await client.post("/api/push/test")).json()["ok"])
                toast = await self.read_frame(first)
                self.assertEqual(toast[0], "push_test")
                self.assertEqual(toast, await self.read_frame(second))

                private = score_event({
                    "id": "private-event", "tier": "4", "subtier": "4B", "chain": "BTC",
                    "created_at": "2026-12-04T00:00:00Z", "created_at_ts": 1796342400,
                    "address": "private-address", "label": "private-label", "txid": "private-txid",
                    "fingerprints": {"private": "private-evidence"}, "is_simulated": False,
                }, app.state.keys)
                app.state.db.save_event(private)
                app.state.hub.publish("event", private)
                name, visible = await self.read_frame(first)
                self.assertEqual(name, "event")
                self.assertTrue(visible["redacted"])
                self.assertIsNone(visible["oracle"])
                self.assertFalse({"address", "txid", "fingerprints", "subtier"} & visible.keys())
                events = (await client.get("/api/events")).json()
                self.assertNotIn(private["id"], json.dumps(visible))
                self.assertEqual(next(event for event in events if event["id"] == visible["id"]), visible)
                self.assertEqual(await self.read_frame(second), ("event", visible))

    async def test_delivery_resolver_excludes_nonpublic_addresses(self):
        private = {"host": "192.168.1.5"}
        public = {"host": "93.184.216.34"}
        resolver = PublicResolver()
        self.addAsyncCleanup(resolver.close)
        with patch.object(aiohttp.resolver.ThreadedResolver, "resolve", return_value=[private, public]):
            self.assertEqual(await resolver.resolve("example.test", 443), [public])
        with patch.object(aiohttp.resolver.ThreadedResolver, "resolve", return_value=[private]):
            with self.assertRaises(OSError):
                await resolver.resolve("example.test", 443)

    async def open_stream(self, app, cookie=None):
        frames = asyncio.Queue()
        requests = asyncio.Queue()
        requests.put_nowait({"type": "http.request", "body": b"", "more_body": False})
        headers = [(b"cookie", cookie.encode())] if cookie else []
        scope = {
            "type": "http", "http_version": "1.1", "asgi": {"version": "3.0", "spec_version": "2.3"},
            "method": "GET", "scheme": "http", "path": "/api/stream",
            "root_path": "", "query_string": b"", "headers": headers,
        }
        task = asyncio.create_task(app(scope, requests.get, frames.put))
        self.addAsyncCleanup(self.close_stream, task, requests)
        response = await asyncio.wait_for(frames.get(), 1)
        self.assertEqual(response["status"], 200)
        headers = dict(response["headers"])
        self.assertIn(b"text/event-stream", headers[b"content-type"])
        self.assertEqual(headers[b"x-accel-buffering"], b"no")
        self.assertEqual(headers[b"x-content-type-options"], b"nosniff")
        connected = await asyncio.wait_for(frames.get(), 1)
        self.assertEqual(connected["body"], b": connected\n\n")
        return frames

    @staticmethod
    async def close_stream(task, requests):
        await requests.put({"type": "http.disconnect"})
        await asyncio.wait_for(task, 1)

    @staticmethod
    async def read_frame(frames):
        frame = await asyncio.wait_for(frames.get(), 1)
        name, payload = frame["body"].decode().splitlines()[:2]
        return name.removeprefix("event: "), json.loads(payload.removeprefix("data: "))
