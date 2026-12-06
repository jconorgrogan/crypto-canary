"""FastAPI entry point for the Crypto Canary dashboard."""

import asyncio
import hashlib
import hmac
import json
import os
import time
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Literal
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Query, Request, Response
from fastapi.responses import FileResponse, HTMLResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from starlette.datastructures import MutableHeaders

from backend import verdict_engine, wallet_checker
from backend.config import Settings, load_or_create_keys
from backend.db import Database, DeviceAlreadyRegistered, utc_iso
from backend.exposure_analytics import load_exposure
from backend.live_heartbeat import HEARTBEAT_PATH, LiveHeartbeat, build_atom_feed, embed_heartbeat_seed, wakeup_summary
from backend.push_service import PushService, SSEHub, notification_url, sanitize_topic
from backend.recent_pulse import RecentPulse
from backend.metrics import CHECKPOINT_PATH, ORIGINS, Metrics, empty_checkpoint, validate_checkpoint
from backend.registry_loader import PRIVATE_NOTE, RegistryStore
from backend.seed_events import build_seed_events


import aiohttp

async def read_bounded_body(request, limit, headers):
    body = bytearray()
    async for chunk in request.stream():
        if len(body) + len(chunk) > limit:
            raise HTTPException(413, headers=headers)
        body.extend(chunk)
    return body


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
    dict(level=0, code="NO_SIGNAL", label="No flagged events", tone="clear",
         rule="The comparison ratio is below 2 and no recorded event triggers a higher level. "
              "Simulated events are excluded. The highest matching level wins."),
    dict(level=1, code="LOW_CONFIDENCE", label="Watch", tone="watch",
         rule="The comparison ratio is at least 2 but below 3, a move is flagged for review, "
              "or a move scores at least 15% but below 50%."),
    dict(level=2, code="ELEVATED_CONFIDENCE", label="Elevated alert", tone="watch",
         rule="The comparison ratio reaches 3, a move is classified as an elevated alert, "
              "or a move scores at least 50% but below 85%."),
    dict(level=3, code="HIGH_CONFIDENCE", label="High alert", tone="break",
         rule="A move scores at least 85%, or a move in burn groups 0A or 0B, vault group 6A, "
              "or puzzle group 6B is classified as a possible key compromise."),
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


class MetricHit(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    event: Literal["pageview", "tab_overview", "tab_migration", "tab_wallet", "tab_canaries",
                   "wallet_check", "tipjar_open", "tipjar_copy", "citation_copy"]
    site: Literal["pages", "render", "other"]
    referrer_host: str | None = None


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
                safe["label"] = "Private watch group (4B)"
            return {**safe, "redacted": True, "note": PRIVATE_NOTE}
        return {key: _redact_registry(item) for key, item in value.items()}
    return value


def _public_event(event, keys):
    if not _is_private(event):
        return event
    fields = ("created_at", "created_at_ts", "is_simulated", "chain",
              "severity", "verdict", "p_break", "p_owner")
    # Source IDs can reveal private records. A stable public ID lets clients recognize repeat events.
    public_id = hmac.new(keys["oracle_private_pem"].encode(), ("event:" + str(event["id"])).encode(),
                         hashlib.sha256).hexdigest()
    return {
        "id": public_id, **{key: event[key] for key in fields if key in event},
        "tier": "4B", "label": "Activity in private watch group 4B", "redacted": True,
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
    proof_events = set()
    qualifying_events = set()
    anomaly_events = set()
    event_level = 0
    event_reason = ""
    with db.connect() as connection:
        for row in connection.execute("SELECT id, payload_json FROM events WHERE is_simulated = 0"):
            event = json.loads(row["payload_json"])
            if event.get("is_simulated") or event.get("simulated"):
                continue
            event_id = row["id"]
            tier = str(event.get("subtier") or event.get("tier", "")).upper()
            verdict = event.get("verdict")
            score = float(event.get("p_break") or 0)
            proof = tier in PROOF_TIERS and (verdict == "BREAK" or score >= 0.85)
            if proof:
                proof_events.add(event_id)
            if proof or score >= 0.85:
                trigger = 3
                reason = ("a move scored at least 85%" if score >= 0.85
                          else "a burn, vault, or puzzle event was classified as a possible key compromise")
            elif verdict == "HIGH" or 0.50 <= score < 0.85:
                trigger = 2
                reason = ("a move was classified as an elevated alert" if verdict == "HIGH"
                          else "a move scored at least 50% but below 85%")
            elif verdict == "WATCH" or 0.15 <= score < 0.50:
                trigger = 1
                reason = ("a move was flagged for review" if verdict == "WATCH"
                          else "a move scored at least 15% but below 50%")
            else:
                continue
            if trigger > event_level:
                event_level, event_reason = trigger, reason
            qualifying_events.add(event_id)
            if tier in LOST_PATOSHI_TIERS:
                anomaly_events.add(event_id)

    control_ratio = float(registry_summary["control_ratio"]["current"])
    control_level = 2 if control_ratio >= 3.0 else 1 if control_ratio >= 2.0 else 0
    level = max(event_level, control_level)
    if level == 0:
        summary = "No recorded events meet the alert rules. The comparison chart uses illustrative quarterly values."
    else:
        trigger_label = f"the example comparison ratio reached {2 if control_level == 1 else 3}" if control_level > event_level else event_reason
        summary = f"Highest alert trigger: {trigger_label}. Qualifying events: {len(qualifying_events):,}."

    gates = [
        dict(id="proof", label="Flagged burn, vault, or puzzle events", value=f"{len(proof_events):,}",
             state="break" if proof_events else "clear",
             detail="Includes burn groups 0A and 0B, vault group 6A, and puzzle group 6B."),
        dict(id="control", label="Comparison ratio (example)", value=f"{control_ratio:.2f}x",
             state=CONFIDENCE_SCALE[control_level]["tone"],
             detail="Illustrative reference range: 0.5 to below 2. A ratio of 2 starts the watch range."),
        dict(id="lost_patoshi", label="Flagged loss, early-mining, and Ethereum events",
             value=f"{len(anomaly_events):,}",
             state="watch" if anomaly_events else "clear",
             detail="Counts qualifying events from selected Bitcoin and Ethereum groups."),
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


def versioned_asset_url(url, asset):
    version = hashlib.sha256(asset.read_bytes()).hexdigest()[:8]
    return f"{url}?v={version}"


def create_app(settings=None):
    @asynccontextmanager
    async def lifespan(application):
        config = settings if settings is not None else Settings()
        html = (FRONTEND / "index.html").read_text(encoding="utf-8")
        for name in ("styles.css", "app.js"):
            url = f"/static/{name}"
            html = html.replace(url, versioned_asset_url(url, FRONTEND / name))
        application.state.index_html = embed_heartbeat_seed(html)
        metrics_html = (FRONTEND / "metrics.html").read_text(encoding="utf-8")
        for name in ("styles.css", "metrics.js"):
            url = f"/static/{name}"
            metrics_html = metrics_html.replace(url, versioned_asset_url(url, FRONTEND / name))
        application.state.metrics_html = metrics_html
        db = Database(config.db_path)
        keys = load_or_create_keys(config.keys_path)
        db.initialize(lambda event: _normalize_legacy_event(event, keys))
        registry = RegistryStore(Path(config.registry_dir), config)
        exposure = load_exposure(config.p11_metrics_path, config.btc_census_path, config.p11_addresses_path)
        db.seed_if_empty(lambda: build_seed_events(keys))
        application.state.db = db
        application.state.metrics = Metrics(db)
        application.state.metrics_checkpoint = empty_checkpoint()
        if CHECKPOINT_PATH.is_file():
            checkpoint = json.loads(CHECKPOINT_PATH.read_bytes())
            validate_checkpoint(checkpoint)
            application.state.metrics_checkpoint = checkpoint
        application.state.metrics_checkpoint_lock = asyncio.Lock()
        application.state.metrics_checkpoint_checked = -120.0
        application.state.keys = keys
        application.state.registry = registry
        application.state.exposure = exposure
        application.state.recent_pulse = RecentPulse(
            exposure["history"], db, live_approved=os.getenv("CANARY_RECENT_PULSE_LIVE_APPROVED") == "1",
        )
        application.state.live_heartbeat = LiveHeartbeat(
            HEARTBEAT_PATH, live_approved=os.getenv("CANARY_RECENT_PULSE_LIVE_APPROVED") == "1",
        )
        application.state.hub = SSEHub()
        application.state.push = PushService(db, keys, config.vapid_subject)
        async def rotate_metrics():
            from datetime import UTC, datetime, timedelta
            while True:
                now = datetime.now(UTC)
                midnight = (now + timedelta(days=1)).replace(hour=0, minute=0, second=0, microsecond=0)
                await asyncio.sleep((midnight - now).total_seconds())
                await asyncio.to_thread(application.state.metrics.rotate)

        def heartbeat_update(heartbeat, new_wakeups):
            application.state.hub.publish("heartbeat", dict(wakeup_summary(heartbeat),
                                          blocks=heartbeat["blocks"], btc_usd_live=heartbeat["btc_usd_live"],
                                          activated_moves=heartbeat["activated_moves"],
                                          new_activations_24h=heartbeat["new_activations_24h"],
                                          migration_last_height=application.state.live_heartbeat.migration_last_height,
                                          migration_last_hash=application.state.live_heartbeat.migration_last_hash))
            for wakeup in new_wakeups:
                application.state.hub.publish("wakeup", wakeup)
                if wakeup.get("concern") != "critical" or wakeup.get("verdict") != "BREAK":
                    continue
                state = application.state
                created = datetime.fromisoformat(wakeup["block_time_utc"]).timestamp()
                score = wakeup["rule_score"]
                saved = verdict_engine.sign_event(dict(
                    wakeup, created_at=utc_iso(created), created_at_ts=created,
                    is_simulated=False, btc_amount=wakeup["amount_btc"],
                    p_break=score, p_owner=round(1 - score, 4),
                    reason_short=wakeup["description"], fingerprint_tags=wakeup["tags"],
                    verdict_locked=False, alarm_only=False,
                ), state.keys)
                if state.db.save_event_once(saved):
                    visible = _public_event(saved, state.keys)
                    state.hub.publish("event", visible)
                    state.push.dispatch(visible)

        rotation = asyncio.create_task(rotate_metrics())
        await application.state.live_heartbeat.start(on_update=heartbeat_update)
        try:
            yield
        finally:
            await application.state.live_heartbeat.stop()
            rotation.cancel()
            await asyncio.gather(rotation, return_exceptions=True)
            await application.state.push.close()

    application = FastAPI(title="Crypto Canary", lifespan=lifespan)

    @application.middleware("http")
    async def reject_cross_origin_changes(request: Request, call_next):
        if request.method in {"POST", "PUT", "PATCH", "DELETE"}:
            origin = request.headers.get("origin")
            same_origin = f"{request.url.scheme}://{request.url.netloc}"
            if (request.method == "POST" and request.url.path == "/api/metrics/hit"
                    and origin in ORIGINS | {same_origin}):
                return await call_next(request)
            if (request.headers.get("sec-fetch-site") == "cross-site"
                    or (origin is not None and origin != f"{request.url.scheme}://{request.url.netloc}")):
                return Response(status_code=403, headers={"Cache-Control": "no-store"})
        return await call_next(request)

    application.add_middleware(SecurityHeadersMiddleware)
    application.mount("/static", StaticFiles(directory=FRONTEND), name="static")

    @application.get("/", include_in_schema=False)
    def index(request: Request):
        return HTMLResponse(request.app.state.index_html, headers={"Cache-Control": "no-cache"})

    @application.get("/metrics", include_in_schema=False)
    def metrics_page(request: Request):
        return HTMLResponse(request.app.state.metrics_html, headers={"Cache-Control": "no-cache"})

    @application.post("/api/metrics/hit", status_code=204)
    async def metrics_hit(request: Request):
        headers = {"Cache-Control": "no-store", "Vary": "Origin"}
        origin = request.headers.get("origin")
        if origin in ORIGINS | {f"{request.url.scheme}://{request.url.netloc}"}:
            headers["Access-Control-Allow-Origin"] = origin
        if request.headers.get("content-type", "").split(";")[0].strip().lower() not in (
            "application/json", "text/plain"
        ):
            return Response(status_code=415, headers=headers)
        try:
            body = await read_bounded_body(request, 512, headers)
            hit = MetricHit.model_validate_json(body)
        except ValidationError:
            # Never echo untrusted fields or values in validation errors.
            return Response(status_code=422, headers=headers)
        await asyncio.to_thread(request.app.state.metrics.hit, hit.event, hit.site, hit.referrer_host,
                                request.client.host if request.client else "",
                                request.headers.get("user-agent", ""))
        return Response(status_code=204, headers=headers)

    @application.get("/api/metrics")
    def metrics_summary(request: Request, response: Response):
        response.headers.update({"Cache-Control": "no-store", "Access-Control-Allow-Origin": "*"})
        return request.app.state.metrics.summary()

    @application.get("/api/site-metrics.json", include_in_schema=False)
    async def metrics_checkpoint(request: Request, response: Response):
        # Render does not rebuild each hour. Read the public Pages checkpoint
        # server-side, without forwarding client headers, and retain the baked fallback.
        state = request.app.state
        response.headers["Cache-Control"] = "no-store"
        if os.getenv("CANARY_METRICS_CHECKPOINT_LIVE") == "1":
            async with state.metrics_checkpoint_lock:
                if time.monotonic() - state.metrics_checkpoint_checked >= 60:
                    state.metrics_checkpoint_checked = time.monotonic()
                    try:
                        async with aiohttp.ClientSession(
                            timeout=aiohttp.ClientTimeout(total=8), cookie_jar=aiohttp.DummyCookieJar(),
                            skip_auto_headers={"User-Agent"},
                        ) as session:
                            async with session.get(
                                "https://jconorgrogan.github.io/crypto-canary/api/site-metrics.json",
                                allow_redirects=False,
                            ) as remote:
                                if remote.status == 200:
                                    candidate = await remote.json()
                                    validate_checkpoint(candidate)
                                    if (candidate["updated_at_utc"] or "") >= (state.metrics_checkpoint["updated_at_utc"] or ""):
                                        state.metrics_checkpoint = candidate
                    except (aiohttp.ClientError, TimeoutError, OSError, ValueError, TypeError):
                        pass
        return state.metrics_checkpoint

    @application.get("/sw.js", include_in_schema=False)
    def service_worker():
        return FileResponse(FRONTEND / "sw.js", media_type="application/javascript",
                            headers={"Service-Worker-Allowed": "/"})

    @application.get("/api/health")
    async def health(request: Request, response: Response):
        state = request.app.state
        response.headers["Access-Control-Allow-Origin"] = "*"
        response.headers["Cache-Control"] = "no-store"
        registry_tip = state.registry.get_summary()["tip_height"]
        telemetry = state.live_heartbeat.health_status()
        return {"ok": True, "access_mode": ACCESS_MODE,
                "tip_height": max(registry_tip, telemetry["btc_tip_height"]),
                "registry_tip_height": registry_tip, **telemetry}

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
    async def recent_pulse(request: Request, response: Response, live: bool = True):
        response.headers.update({"Access-Control-Allow-Origin": "*", "Cache-Control": "no-store"})
        heartbeat = await request.app.state.live_heartbeat.report()
        return await request.app.state.recent_pulse.report(live, heartbeat=heartbeat)

    @application.get("/api/live-heartbeat")
    async def live_heartbeat(request: Request, response: Response):
        response.headers.update({"Access-Control-Allow-Origin": "*", "Cache-Control": "no-store"})
        return await request.app.state.live_heartbeat.report()

    @application.get("/api/migration")
    async def migration(request: Request, response: Response):
        response.headers.update({"Access-Control-Allow-Origin": "*", "Cache-Control": "public, max-age=15"})
        return await request.app.state.live_heartbeat.migration_report()

    @application.get("/api/wakeups")
    async def wakeups(request: Request, response: Response):
        response.headers.update({"Access-Control-Allow-Origin": "*", "Cache-Control": "no-store"})
        return wakeup_summary(await request.app.state.live_heartbeat.report())

    @application.get("/feed.xml")
    async def atom_feed(request: Request):
        heartbeat = await request.app.state.live_heartbeat.report()
        return Response(build_atom_feed(heartbeat), media_type="application/atom+xml; charset=utf-8",
                        headers={"Cache-Control": "no-store"})

    @application.post("/api/wallet-check")
    async def wallet_check(request: Request, response: Response):
        cache_headers = {"Cache-Control": "private, no-store"}
        try:
            body = json.loads(await read_bounded_body(request, 4096, cache_headers))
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
