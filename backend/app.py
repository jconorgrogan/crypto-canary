"""FastAPI entry point for the Crypto Canary dashboard."""

import asyncio
import hashlib
import hmac
import json
import os
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator
from starlette.datastructures import MutableHeaders

from backend import verdict_engine, wallet_checker
from backend.config import Settings, load_or_create_keys
from backend.db import Database, DeviceAlreadyRegistered, utc_iso
from backend.exposure_analytics import load_exposure
from backend.push_service import PushService, SSEHub, notification_url, sanitize_topic
from backend.recent_pulse import RecentPulse
from backend.registry_loader import PRIVATE_NOTE, RegistryStore
from backend.seed_events import build_seed_events


FRONTEND = Path(__file__).resolve().parent.parent / "frontend"
ACCESS_MODE = "free_public"
ALERT_COOKIE = "cc_alert_id"
Severity = Literal["INFO", "WATCH", "HIGH", "CODE_BLACK"]
Scenario = Literal[
    "nums_keypath_break", "p2pk_benign_rotation", "puzzle_150_solve",
    "puzzle_creator_sweep", "eth_lost_eoa_move",
]
PRIVATE_TOTAL_FIELDS = (
    "tier", "subtier", "label", "count", "total", "btc", "total_btc",
    "usd", "total_usd", "status", "proof_strength", "exposure_class", "value_btc",
)
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
}
CONFIDENCE_SCALE = [
    dict(level=0, code="NO_SIGNAL", label="No Signal", tone="clear",
         rule="0 proof-canary hits, control ratio < 2.0x, 0 anomalous lost/Patoshi verdicts"),
    dict(level=1, code="LOW_CONFIDENCE", label="Low Confidence", tone="watch",
         rule="Control ratio 2.0x to 2.99x, single WATCH verdict (P(break) 0.15-0.49), or puzzle mass-move"),
    dict(level=2, code="ELEVATED_CONFIDENCE", label="Elevated Confidence", tone="watch",
         rule="Control ratio >= 3.0x, multi-owner exposed sweep (P(break) 0.50-0.84), or unattributed Tier 1A/2A/3A move"),
    dict(level=3, code="HIGH_CONFIDENCE", label="High Confidence", tone="break",
         rule="Tier 0A/0B impossible spend, Tier 6A NUMS key-path spend, single #150+ puzzle solve, or corroborated P(break) >= 0.85"),
]
PROOF_TIERS = {"0A", "0B", "6A", "6B"}
LOST_PATOSHI_TIERS = {"1", "1A", "1B", "3", "3A", "3B", "ETH", "ETH-0", "ETH-1", "ETH-2", "ETH-2A"}
SCENARIOS = {
    "nums_keypath_break": {
        "tier": "6A", "chain": "BTC", "btc_amount": 19701, "block_height": None,
        "label": "NUMS Taproot vault movement",
        "address": None, "fingerprints": {"taproot_key_path": True, "skipped_test_send": True},
    },
    "p2pk_benign_rotation": {
        "tier": "5A", "chain": "BTC", "btc_amount": 3900, "block_height": 978793,
        "label": "P2PK movement",
        "address": None,
        "fingerprints": {"pubkey_exposed_at_rest": True, "patoshi_overlap": "0/15",
                         "ny_lawsuit_overlap": "153119/2026", "p2wsh_consolidation": True},
    },
    "puzzle_150_solve": {
        "tier": "6B", "chain": "BTC", "btc_amount": 15, "block_height": None,
        "label": "Bitcoin Puzzle #150 movement",
        "address": None, "fingerprints": {"puzzle_single_solve": True, "pubkey_exposed_at_rest": True},
    },
    "puzzle_creator_sweep": {
        "tier": "6B", "chain": "BTC", "btc_amount": 75, "block_height": 978793,
        "label": "Bitcoin Puzzle cohort movement",
        "address": None, "fingerprints": {"puzzle_mass_move": True, "p2wsh_consolidation": True},
    },
    "eth_lost_eoa_move": {
        "tier": "ETH", "chain": "ETH", "btc_amount": 0, "eth_amount": 1200, "block_height": None,
        "label": "Dormant Ethereum EOA movement",
        "address": None, "fingerprints": {"pubkey_exposed_at_rest": True, "skipped_test_send": True},
    },
}


class Preferences(BaseModel):
    min_severity: Severity = "INFO"
    webhook_url: str | None = Field(default=None, max_length=4096)
    ntfy_topic: str | None = Field(default=None, max_length=128)

    _webhook_url = field_validator("webhook_url")(notification_url)
    _ntfy_topic = field_validator("ntfy_topic")(sanitize_topic)


class PushKeys(BaseModel):
    p256dh: str = Field(min_length=1, max_length=512)
    auth: str = Field(min_length=1, max_length=512)


class PushSubscription(BaseModel):
    endpoint: str = Field(max_length=4096)
    keys: PushKeys
    user_agent: str | None = Field(default=None, max_length=2048)

    @field_validator("endpoint")
    @classmethod
    def validate_endpoint(cls, value):
        if not value.startswith("https://"):
            raise ValueError("A Web Push endpoint must use HTTPS")
        return notification_url(value)


class PushRemoval(BaseModel):
    endpoint: str | None = None


class Simulation(BaseModel):
    scenario: Scenario


class OracleVerification(BaseModel):
    event: dict


def _is_private(value):
    return any(str(value.get(field, "")).strip().upper() == "4B" for field in ("tier", "subtier"))


def _redact_registry(value):
    if isinstance(value, list):
        return [_redact_registry(item) for item in value]
    if isinstance(value, dict):
        if _is_private(value):
            safe = {key: value[key] for key in PRIVATE_TOTAL_FIELDS if key in value}
            if "label" in safe:
                safe["label"] = "Private Tier 4B stealth ladder"
            return {**safe, "redacted": True, "note": PRIVATE_NOTE}
        return {key: _redact_registry(item) for key, item in value.items()}
    return value


def _public_event(event, keys):
    if not _is_private(event):
        return event
    fields = ("created_at", "created_at_ts", "is_simulated", "chain",
              "severity", "verdict", "p_break", "p_owner")
    # Upstream identifiers can embed locators. Keep a stable public identifier for SSE deduplication.
    public_id = hmac.new(keys["oracle_private_pem"].encode(), ("event:" + str(event["id"])).encode(),
                         hashlib.sha256).hexdigest()
    return {
        "id": public_id, **{key: event[key] for key in fields if key in event},
        "tier": "4B", "label": "Private Tier 4B movement", "redacted": True,
        "fingerprint_tags": [], "reason_short": PRIVATE_NOTE, "oracle": None,
        "verdict_locked": False, "alarm_only": False,
    }


def _normalize_legacy_event(event, keys):
    verified = verdict_engine.verify_oracle_envelope(event, keys["oracle_public_b64"])
    event = dict(event, verdict_locked=False, alarm_only=False)
    for field in ("verdict_unlock_at_ts", "unlock_at_ts", "unlock_in_seconds", "oracle"):
        event.pop(field, None)
    return verdict_engine.sign_event(event, keys) if verified else {**event, "oracle": None}


def _confidence_assessment(db, registry_summary):
    proof_hits = elevated_hits = watch_hits = high_probability_hits = anomalies = 0
    with db.connect() as connection:
        for row in connection.execute("SELECT payload_json FROM events WHERE is_simulated = 0"):
            event = json.loads(row["payload_json"])
            if event.get("is_simulated"):
                continue
            tier = str(event.get("subtier") or event.get("tier", "")).upper()
            verdict = event.get("verdict")
            p_break = float(event.get("p_break") or 0)
            high_probability = p_break >= 0.85
            proof = tier in PROOF_TIERS and (verdict == "BREAK" or high_probability)
            elevated = verdict == "HIGH" or 0.50 <= p_break < 0.85
            watch = verdict == "WATCH" or 0.15 <= p_break < 0.50
            proof_hits += proof
            elevated_hits += elevated
            watch_hits += watch
            high_probability_hits += high_probability
            anomalies += tier in LOST_PATOSHI_TIERS and (high_probability or elevated or watch)

    control_ratio = float(registry_summary["control_ratio"]["current"])
    control_level = 2 if control_ratio >= 3.0 else 1 if control_ratio >= 2.0 else 0
    if proof_hits or high_probability_hits:
        level = 3
    elif elevated_hits or control_level == 2:
        level = 2
    elif watch_hits or control_level == 1:
        level = 1
    else:
        level = 0

    proof_count = registry_summary["proof_canaries_count"]
    tier_counts = {tier["tier"]: tier["count"] for tier in registry_summary["tiers"]}
    lost_btc = tier_counts["1"]
    patoshi = tier_counts["3"]
    eth = registry_summary["eth_watch"]["count"]
    control_value = f"{control_ratio:.2f}x"
    if level == 0:
        summary = (f"0 of {proof_count:,} proof canaries have moved, control ratio is {control_value} "
                   f"(normal 0.5x-2.0x), and 0 anomalies are recorded across {lost_btc + patoshi:,} lost and Patoshi anchors.")
    else:
        summary = (f"The control ratio is {control_value}. Recorded signals include {proof_hits:,} proof canary hits, "
                   f"{high_probability_hits:,} moves with a key-break estimate of at least 85%, "
                   f"{elevated_hits:,} elevated signals, and {watch_hits:,} watch signals.")

    gates = [
        dict(id="proof", label="Proof canaries", value=f"{proof_hits:,} / {proof_count:,}",
             state="break" if proof_hits else "clear",
             detail="Tier 0 burns, 6A NUMS key-path, 6B puzzles #140-#160"),
        dict(id="control", label="Control index", value=control_value,
             state=CONFIDENCE_SCALE[control_level]["tone"],
             detail="Movement of dormant exposed coins compared with hidden coins of the same age (normal 0.5x-2.0x)"),
        dict(id="lost_patoshi", label="Lost & Patoshi",
             value=f"{anomalies:,} {'anomaly' if anomalies == 1 else 'anomalies'}",
             state="watch" if anomalies else "clear",
             detail=f"{patoshi:,} Patoshi + {lost_btc:,} lost BTC + {eth:,} ETH"),
    ]
    return {**{key: CONFIDENCE_SCALE[level][key] for key in ("level", "code", "label", "tone")},
            "summary": summary, "gates": gates, "scale": CONFIDENCE_SCALE}


def _alert_profile(request):
    return request.app.state.db.profile(request.cookies.get(ALERT_COOKIE))


def _alert_status(response, db, profile):
    response.headers["Cache-Control"] = "private, no-store"
    if profile and profile["webhook_url"]:
        response.headers["X-Canary-Webhook-Secret"] = profile["webhook_secret"]
    return {
        "configured": profile is not None,
        "min_severity": profile["min_severity"] if profile else "INFO",
        "webhook_url": profile["webhook_url"] if profile else None,
        "ntfy_topic": profile["ntfy_topic"] if profile else None,
        "push_devices_count": db.device_count(profile["id"]) if profile else 0,
    }


def _set_alert_cookie(response, request, profile):
    response.set_cookie(ALERT_COOKIE, profile["cookie_id"], httponly=True, samesite="lax",
                        secure=request.url.scheme == "https", path="/", max_age=60 * 60 * 24 * 365)


class SecurityHeadersMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in SECURITY_HEADERS.items():
                    headers[name] = value
            await send(message)

        await self.app(scope, receive, send_with_headers)


def create_app(settings=None):
    @asynccontextmanager
    async def lifespan(application):
        config = settings if settings is not None else Settings()
        db = Database(config.db_path)
        keys = load_or_create_keys(config.keys_path)
        db.initialize(lambda event: _normalize_legacy_event(event, keys))
        registry = RegistryStore(Path(config.registry_dir), config)
        exposure = load_exposure(config.p11_metrics_path, config.btc_census_path, config.p11_addresses_path)
        db.seed_if_empty(lambda: build_seed_events(keys))
        application.state.db = db
        application.state.keys = keys
        application.state.registry = registry
        application.state.exposure = exposure
        application.state.recent_pulse = RecentPulse(
            exposure["history"], db, live_approved=os.getenv("CANARY_RECENT_PULSE_LIVE_APPROVED") == "1",
        )
        application.state.hub = SSEHub()
        application.state.push = PushService(db, keys, config.vapid_subject)
        try:
            yield
        finally:
            await application.state.push.close()

    application = FastAPI(title="Crypto Canary", lifespan=lifespan)

    @application.middleware("http")
    async def reject_cross_origin_changes(request: Request, call_next):
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            origin = request.headers.get("origin")
            if (request.headers.get("sec-fetch-site") == "cross-site"
                    or (origin is not None and origin != f"{request.url.scheme}://{request.url.netloc}")):
                return Response(status_code=403, headers={"Cache-Control": "no-store"})
        return await call_next(request)

    application.add_middleware(SecurityHeadersMiddleware)
    application.mount("/static", StaticFiles(directory=FRONTEND), name="static")

    @application.get("/", include_in_schema=False)
    def index():
        return FileResponse(FRONTEND / "index.html")

    @application.get("/sw.js", include_in_schema=False)
    def service_worker():
        return FileResponse(FRONTEND / "sw.js", media_type="application/javascript",
                            headers={"Service-Worker-Allowed": "/"})

    @application.get("/api/health")
    def health(request: Request):
        state = request.app.state
        return {"ok": True, "access_mode": ACCESS_MODE,
                "tip_height": state.registry.get_summary()["tip_height"]}

    @application.get("/api/status")
    def status(request: Request, response: Response):
        state = request.app.state
        summary = _redact_registry(state.registry.get_summary())
        summary["proof_break_events"] = state.db.proof_break_events()
        if summary["proof_break_events"]:
            summary["status"] = "CODE_BLACK"
        exposure = state.exposure["global_summary"]
        tier7 = next(tier for tier in summary["tiers"] if tier["tier"] == "7")
        tier7.update(exposed_addresses_ge1btc=exposure["exposed_addresses_ge1btc"],
                     exposed_addresses_total=exposure["exposed_addresses_total"],
                     global_exposed_btc=exposure["exposed_btc"])
        response.headers["Cache-Control"] = "private, no-store"
        return {
            **summary, "server_time_utc": utc_iso(), "access_mode": ACCESS_MODE,
            "push_subscribers_count": state.db.subscriber_count(),
            "vapid_public_key": state.keys["vapid_public_b64url"],
            "oracle_key_id": state.keys["oracle_key_id"],
            "oracle_public_key_b64": state.keys["oracle_public_b64"],
            "global_exposure_summary": exposure,
            "db_indexed_addresses": state.registry.index.total_rows,
            "confidence_assessment": _confidence_assessment(state.db, summary),
        }

    @application.get("/api/tiers/{tier}")
    def tier_records(request: Request, response: Response, tier: str,
                     limit: int = Query(50, ge=1, le=1000), q: str = Query("", max_length=256),
                     offset: int = Query(0, ge=0)):
        response.headers["Cache-Control"] = "private, no-store"
        return request.app.state.registry.get_tier_records(
            tier, limit=limit, q=q, offset=offset,
        )

    @application.get("/api/lookup")
    def lookup(request: Request, response: Response, q: str = Query(max_length=256),
               chain: Literal["BTC", "ETH"] | None = None, limit: int = Query(25, ge=1, le=100)):
        index = request.app.state.registry.index
        response.headers["Cache-Control"] = "private, no-store"
        return dict(query=q, total_indexed=index.total_rows,
                    matches=index.lookup(q.strip(), chain, limit),
                    note="Search by address, address prefix, or label.")

    @application.get("/api/exposure")
    def exposure(request: Request):
        return request.app.state.exposure

    @application.get("/api/recent-pulse")
    async def recent_pulse(request: Request, live: bool = True):
        return await request.app.state.recent_pulse.report(live)

    @application.post("/api/wallet-check")
    async def wallet_check(request: Request, response: Response):
        cache_headers = {"Cache-Control": "private, no-store"}
        try:
            body = await request.json()
            address, chain, script_type = wallet_checker.validate_address(
                body.get("address") if isinstance(body, dict) else None
            )
        except ValueError:
            raise HTTPException(400, wallet_checker.INVALID_ADDRESS, headers=cache_headers) from None
        response.headers.update(cache_headers)
        return await wallet_checker.check_wallet(
            request.app.state.registry.index, address, chain, script_type, body.get("approve_live_lookup")
        )

    @application.get("/api/puzzles")
    def puzzles(request: Request):
        return {"items": request.app.state.registry.get_puzzle_ladder()}

    @application.get("/api/control-index")
    def control_index(request: Request):
        return request.app.state.registry.get_control_index()

    @application.get("/api/events")
    def events(request: Request, response: Response, limit: int = Query(50, ge=1)):
        response.headers["Cache-Control"] = "private, no-store"
        state = request.app.state
        return [_public_event(event, state.keys) for event in state.db.recent_events(min(limit, 1000))]

    @application.get("/api/alerts/me")
    def alerts_me(request: Request, response: Response):
        return _alert_status(response, request.app.state.db, _alert_profile(request))

    @application.post("/api/alerts/preferences")
    def alert_preferences(request: Request, response: Response, body: Preferences):
        db = request.app.state.db
        profile = db.save_preferences(request.cookies.get(ALERT_COOKIE), body.model_dump(exclude_unset=True))
        _set_alert_cookie(response, request, profile)
        return _alert_status(response, db, profile)

    @application.get("/api/push/vapid-public-key")
    def vapid_public_key(request: Request):
        return {"public_key": request.app.state.keys["vapid_public_b64url"]}

    @application.post("/api/push/subscribe")
    def subscribe_push(request: Request, response: Response, body: PushSubscription):
        try:
            profile, device_id, count = request.app.state.db.save_device(
                request.cookies.get(ALERT_COOKIE), body.endpoint, body.keys.p256dh,
                body.keys.auth, body.user_agent,
            )
        except DeviceAlreadyRegistered:
            raise HTTPException(409, "Push endpoint is already registered") from None
        _set_alert_cookie(response, request, profile)
        response.headers["Cache-Control"] = "private, no-store"
        return {"ok": True, "id": device_id, "push_devices_count": count}

    @application.delete("/api/push/subscribe")
    def unsubscribe_push(request: Request, body: PushRemoval | None = None, endpoint: str | None = None):
        profile = _alert_profile(request)
        if endpoint is None and body is not None:
            endpoint = body.endpoint
        count = request.app.state.db.delete_devices(profile["id"], endpoint) if profile else 0
        return {"ok": True, "push_devices_count": count}

    @application.post("/api/push/test")
    async def test_push(request: Request):
        state = request.app.state
        event = {"id": str(uuid4()), "title": "Crypto Canary", "body": "Test notification",
                 "created_at": utc_iso(), "type": "push_test"}
        state.hub.publish("push_test", event)
        results = await state.push.send_notifications(_alert_profile(request), event)
        return {"ok": True, "delivery_results": results}

    @application.get("/api/stream")
    async def stream(request: Request):
        hub = request.app.state.hub

        async def frames():
            client = hub.connect()
            try:
                yield ": connected\n\n"
                while True:
                    try:
                        name, event = await asyncio.wait_for(client.queue.get(), 15)
                    except TimeoutError:
                        yield ": heartbeat\n\n"
                        continue
                    yield hub.frame(name, _public_event(event, request.app.state.keys))
            finally:
                hub.disconnect(client)

        return StreamingResponse(frames(), media_type="text/event-stream", headers={
            "Cache-Control": "private, no-store, no-transform", "X-Accel-Buffering": "no",
        })

    @application.post("/api/simulate")
    async def simulate(request: Request, response: Response, body: Simulation):
        state = request.app.state
        now = time.time()
        payload = {
            **SCENARIOS[body.scenario], "scenario": body.scenario,
            "fingerprints": dict(SCENARIOS[body.scenario]["fingerprints"]),
            "id": str(uuid4()), "txid": uuid4().hex + uuid4().hex,
            "created_at": utc_iso(now), "created_at_ts": now,
            "is_simulated": True,
        }
        if payload["chain"] == "ETH":
            payload["txid"] = "0x" + payload["txid"]
        if body.scenario == "puzzle_150_solve":
            for puzzle in state.registry.get_puzzle_ladder():
                if puzzle["number"] == 150:
                    payload["address"] = puzzle["address"]
                    break
        event = verdict_engine.score_event(payload, state.keys)
        state.db.save_event(event)
        visible = _public_event(event, state.keys)
        state.hub.publish("event", event)
        state.push.dispatch(visible)
        response.headers["Cache-Control"] = "private, no-store"
        return visible

    @application.get("/api/oracle/pubkey")
    def oracle_pubkey(request: Request):
        keys = request.app.state.keys
        return {"key_id": keys["oracle_key_id"], "algorithm": "Ed25519",
                "public_key_b64": keys["oracle_public_b64"]}

    @application.post("/api/oracle/verify")
    def oracle_verify(request: Request, body: OracleVerification):
        keys = request.app.state.keys
        return {
            "valid": verdict_engine.verify_oracle_envelope(body.event, keys["oracle_public_b64"]),
            "key_id": keys["oracle_key_id"],
        }

    return application


app = create_app()
