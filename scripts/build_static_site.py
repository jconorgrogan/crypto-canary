#!/usr/bin/env python3
"""Build the public Crypto Canary snapshot for GitHub Pages."""

import asyncio
import json
import os
import re
import shutil
import sys
from dataclasses import replace
from decimal import Decimal
from html import escape
from pathlib import Path
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from backend.app import ACCESS_MODE, _confidence_assessment, versioned_asset_url
from backend.config import BUNDLE_DATA, Settings, load_or_create_keys
from backend.db import Database, utc_iso
from backend.exposure_analytics import load_exposure as build_exposure_report
from backend.live_heartbeat import (
    FEED_PATH, HEARTBEAT_PATH, build_atom_feed, build_fallback_heartbeat, embed_heartbeat_seed,
    load_public_watches, read_heartbeat, validate_atom_feed,
)
from backend.recent_pulse import RecentPulse
from backend.migration_tracker import (MIGRATION_PATH, build_empty_migration_state,
                                       encode_migration, read_migration_state)
from backend.metrics import CHECKPOINT_PATH, empty_checkpoint, validate_checkpoint
from backend.registry_loader import PRIVATE_ARCHIVE, PRIVATE_NOTE, RegistryStore
from backend.seed_events import build_seed_events
from backend.verdict_engine import sign_event, verify_oracle_envelope


# This tuple order is decoded by staticNotableIndex in frontend/app.js.
NOTABLE_FIELDS = ("address", "tier", "subtier", "label", "script_type",
                  "exposure_class", "balance_native", "status")
NOTABLE_TIERS = {
    "0A": None, "0B": None, "1": None, "2": None, "4A": None, "4C": None,
    "4D": None, "6A": None, "6B": None, "ETH-1": None, "ETH-2": None,
    "3": 500, "5": 500, "7": 1000, "ETH-0": 500,
}
WITHHELD = dict(tier="4B", redacted=True, total=2000, items=[], note=PRIVATE_NOTE)


def write_json(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    encoded = json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(",", ":"), sort_keys=True)
    path.write_text(encoded.replace(chr(0x2014), "-") + "\n", encoding="utf-8")


def notable_index(registry):
    rows = {}

    def add(items):
        for item in items:
            rows[item["chain"], item["address"].lower() if item["chain"] == "ETH" else item["address"]] = item

    for tier, cap in NOTABLE_TIERS.items():
        offset = 0
        while True:
            page = registry.get_tier_records(tier, limit=cap or 1000, offset=offset)
            add(page["items"])
            offset += len(page["items"])
            if cap is not None or offset >= page["total"] or not page["items"]:
                break

    # Keep these loss references even if their audited balances drop below the cutoff.
    for address in (
        "0x3bfc20f0b9afcace800d73d2191166ff16540258",  # Parity
        "0x1e143b2588705dfea63a17f2032ca123df995ce0",  # Quadriga
        "0xf4e11b89519eccd988a56749f1c64ad9bfe0298f",  # Prime Trust
        "0x0000000000000000000000000000000000000000",
        "0x000000000000000000000000000000000000dead",
    ):
        add(registry.index.lookup(address, "ETH", 1, exact_only=True))

    # Burn candidates fill the remaining slots after the selected watch groups.
    if len(rows) < 3000:
        add(registry.get_tier_records("0C", limit=3000 - len(rows))["items"])

    ordered = sorted(rows.values(), key=lambda item: (-(item["balance_native"] or 0), item["address"]))
    return [[item[field] for field in NOTABLE_FIELDS] for item in ordered]


async def build_recent_pulse(exposure, db):
    return await RecentPulse(exposure["history"], db, live_approved=False).report(live=False)


def public_summary(registry, exposure, db, keys, notable_count):
    summary = registry.get_summary()
    btc_tiers = [tier for tier in summary["tiers"] if tier["tier"] in "0123456"]
    tier4 = next(tier for tier in btc_tiers if tier["tier"] == "4")
    public_subtiers = [item for item in tier4["subtiers"] if item["subtier"] != "4B"]
    tier4["subtiers"] = public_subtiers + [dict(subtier="4B", count=WITHHELD["total"], redacted=True)]
    tier4["count"] = sum(item["count"] for item in public_subtiers)
    for field, overall in (("btc", "total_btc"), ("usd", "total_usd")):
        tier4[field] = float(sum(Decimal(str(item[field])) for item in public_subtiers))
        summary[overall] = float(sum(Decimal(str(tier[field])) for tier in btc_tiers))
    summary["total_records"] = sum(tier["count"] for tier in btc_tiers)
    global_exposure = exposure["global_summary"]
    tier7 = next(tier for tier in summary["tiers"] if tier["tier"] == "7")
    tier7.update(exposed_addresses_ge1btc=global_exposure["exposed_addresses_ge1btc"],
                 exposed_addresses_total=global_exposure["exposed_addresses_total"],
                 global_exposed_btc=global_exposure["exposed_btc"])
    return dict(
        summary, server_time_utc=utc_iso(), access_mode=ACCESS_MODE,
        proof_break_events=db.proof_break_events(), oracle_key_id=keys["oracle_key_id"],
        oracle_public_key_b64=keys["oracle_public_b64"], global_exposure_summary=global_exposure,
        db_indexed_addresses=notable_count, confidence_assessment=_confidence_assessment(db, summary),
    )


def write_frontend(output, status, heartbeat):
    frontend = ROOT / "frontend"
    html = embed_heartbeat_seed((frontend / "index.html").read_text(encoding="utf-8"), heartbeat)
    for name in ("styles.css", "app.js", "metrics.js", "og-card.png", "favicon.svg"):
        shutil.copyfile(frontend / name, output / name)
    for name in ("styles.css", "app.js"):
        html = html.replace(f"/static/{name}", versioned_asset_url(f"./{name}", output / name))
    html = html.replace('<script src="./app.js', '<script>window.__CANARY_STATIC__ = true;</script>\n'
                        '  <script src="./app.js')
    html = html.replace('href="/static/favicon.svg"', 'href="./favicon.svg"')

    html = html.replace('href="/feed.xml"', 'href="./feed.xml"')
    html = html.replace('href="/api/live-heartbeat"', 'href="./api/live-heartbeat.json"')

    pages_url = "https://jconorgrogan.github.io/crypto-canary/"
    live_url = "https://crypto-canary.onrender.com/"
    html = html.replace(live_url + "static/og-card.png",
                        versioned_asset_url(pages_url + "og-card.png", output / "og-card.png"))
    html = html.replace(f'rel="canonical" href="{live_url}"', f'rel="canonical" href="{pages_url}"')
    html = html.replace(f'property="og:url" content="{live_url}"', f'property="og:url" content="{pages_url}"')

    assessment = status["confidence_assessment"]
    level = assessment["level"]
    html = html.replace("<body>", f'<body data-confidence="{level}">')
    gates = {gate["id"]: gate["value"] for gate in assessment["gates"]}
    headline = "No credible key-break signal" if level == 0 else assessment["label"]
    values = {
        "system-status": ["Clear", "Watch", "Elevated", "High alert"][level],
        "confidence-label": headline,
        "confidence-summary": assessment["summary"],
        "gate-proof": gates["proof"],
        "gate-control": gates["control"],
        "gate-lost": gates["lost_patoshi"],
        "registry-indexed": f'Addresses searchable here: {status["db_indexed_addresses"]:,}',
    }
    for element_id, value in values.items():
        html = re.sub(rf'(<[^<>]+ id="{element_id}"[^<>]*>)[^<]*',
                      lambda match: match[1] + escape(value), html, count=1)
    rules = "".join(f'<div><dt>{rule["level"]} · {escape(rule["label"])}</dt><dd>{escape(rule["rule"])}</dd></div>'
                    for rule in assessment["scale"])
    html = html.replace('<dl id="confidence-rules-list"></dl>', f'<dl id="confidence-rules-list">{rules}</dl>')
    html = html.replace('id="rules-unavailable">Loading alert rules…', 'id="rules-unavailable" hidden>Alert rules unavailable.')

    html = html.replace("Registry checks go to Crypto Canary.", "Registry checks stay in this browser.")
    html = html.replace('href="/metrics"', 'href="./metrics.html"')
    (output / "index.html").write_text(html, encoding="utf-8")
    metrics = (frontend / "metrics.html").read_text(encoding="utf-8")
    for name in ("styles.css", "metrics.js"):
        metrics = metrics.replace(f"/static/{name}", versioned_asset_url(f"./{name}", output / name))
    metrics = metrics.replace('href="/static/favicon.svg"', 'href="./favicon.svg"').replace('href="/"', 'href="./"')
    metrics = metrics.replace('<script src="./metrics.js', '<script>window.__CANARY_STATIC__ = true;</script>\n'
                              '  <script src="./metrics.js')
    metrics = metrics.replace(f'rel="canonical" href="{live_url}metrics"',
                              f'rel="canonical" href="{pages_url}metrics.html"')
    (output / "metrics.html").write_text(metrics, encoding="utf-8")
    (output / ".nojekyll").touch()


def validate_output(output):
    mark = chr(0x2014)
    forbidden = (b"inner" + b"HTML", mark.encode(), (chr(92) + "u" + "2014").encode(),
                 PRIVATE_ARCHIVE.encode(), b"PRIVATE" + b" KEY-----")
    total = 0
    for path in output.rglob("*"):
        if path.is_file():
            data = path.read_bytes()
            total += len(data)
            if any(term in data for term in forbidden):
                raise ValueError(f"Forbidden content in {path.relative_to(output)}")
    if total >= 3_000_000:
        raise ValueError(f"Static site exceeds 3 MB ({total:,} bytes)")
    if (output / "api/notable_lookup.json").stat().st_size >= 400_000:
        raise ValueError("Notable lookup exceeds 400 KB")
    return total


def build():
    settings = Settings(
        registry_dir=Path(os.getenv("CANARY_REGISTRY_DIR", BUNDLE_DATA / "registry")),
        exposure_data_dir=Path(os.getenv("CANARY_EXPOSURE_DATA_DIR", BUNDLE_DATA)),
    )
    if (settings.registry_dir / PRIVATE_ARCHIVE).exists():
        raise ValueError("Static builds require a public registry without the private archive")
    exposure = build_exposure_report(settings.p11_metrics_path, settings.btc_census_path, settings.p11_addresses_path)
    keys = load_or_create_keys(settings.keys_path)
    events = []
    for seed in build_seed_events(keys):
        event = {name: value for name, value in seed.items() if name != "oracle"}
        # Use the same JSON number spelling as the browser for integral timestamps.
        event["created_at_ts"] = int(seed["created_at_ts"])
        events.append(sign_event(event, keys))
    if not all(verify_oracle_envelope(event, keys["oracle_public_b64"]) for event in events):
        raise ValueError("Static events do not verify with the published oracle key")
    with TemporaryDirectory(prefix=".canary-static-", dir=ROOT) as work:
        work = Path(work)
        registry = RegistryStore(settings.registry_dir, replace(settings, data_dir=work / "runtime"))
        notable = notable_index(registry)
        output = work / "docs"
        output.mkdir()
        db = Database(work / "seed-events.db")
        db.initialize(lambda event: event)
        db.seed_if_empty(lambda: events)
        status = public_summary(registry, exposure, db, keys, len(notable))
        api_dir = output / "api"
        routes = {
            "status": status, "exposure": exposure, "recent-pulse": asyncio.run(build_recent_pulse(exposure, db)),
            "control-index": registry.get_control_index(), "puzzles": {"items": registry.get_puzzle_ladder()},
            "events": db.recent_events(50), "notable_lookup": notable,
            "oracle/pubkey": dict(key_id=keys["oracle_key_id"], algorithm="Ed25519",
                                  public_key_b64=keys["oracle_public_b64"]),
        }
        for tier in status["tiers"]:
            for name in [tier["tier"], *(item["subtier"] for item in tier["subtiers"])]:
                routes[f"tiers/{name}"] = (WITHHELD if name == "4B" else registry.get_tier_records(name, limit=100))
        for route, payload in routes.items():
            write_json(api_dir / (route + ".json"), payload)
        checkpoint = api_dir / CHECKPOINT_PATH.name
        if CHECKPOINT_PATH.is_file():
            existing = CHECKPOINT_PATH.read_bytes()
            existing_metrics = json.loads(existing)
            validate_checkpoint(existing_metrics)
            if existing_metrics == json.loads(existing):
                checkpoint.write_bytes(existing)
            else:
                write_json(checkpoint, existing_metrics)
        else:
            write_json(checkpoint, empty_checkpoint())
        migration = api_dir / MIGRATION_PATH.name
        if MIGRATION_PATH.is_file():
            existing_migration = MIGRATION_PATH.read_bytes()
            migration.write_bytes(encode_migration(read_migration_state(existing_migration)))
        else:
            write_json(migration, build_empty_migration_state())
        heartbeat = api_dir / HEARTBEAT_PATH.name
        if HEARTBEAT_PATH.is_file():
            existing = HEARTBEAT_PATH.read_bytes()
            payload = read_heartbeat(existing, load_public_watches(BUNDLE_DATA))
            if json.loads(existing) == payload:
                heartbeat.write_bytes(existing)
            else:
                write_json(heartbeat, payload)
        else:
            payload = build_fallback_heartbeat()
            write_json(heartbeat, payload)
        write_frontend(output, status, payload)
        feed = build_atom_feed(payload)
        if FEED_PATH.is_file():
            existing_feed = FEED_PATH.read_bytes()
            validate_atom_feed(existing_feed)
            # Keep the hourly feed byte-for-byte when it describes this heartbeat.
            if existing_feed == feed:
                feed = existing_feed
        (output / "feed.xml").write_bytes(feed)
        size = validate_output(output)
        docs = ROOT / "docs"
        previous = work / "previous"
        if docs.exists():
            docs.rename(previous)
        try:
            output.rename(docs)
        except OSError:
            if previous.exists():
                previous.rename(docs)
            raise
    print(f"Built docs/ ({size:,} bytes, {len(notable):,} notable addresses).")
    print(f'Exposure snapshot: block {exposure["snapshot_block"]:,}, {exposure["snapshot_utc"]}.')
    print(f'Archived pulse tip: {routes["recent-pulse"]["hours"]["tip_height"]:,}. '
          f'Published Ed25519 signatures verified: {len(events)}.')


if __name__ == "__main__":
    build()
