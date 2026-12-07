"""Public watch allowlist, offline heartbeat, and cached Pages refresh."""

import asyncio
import json
import re
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import UTC, datetime, timedelta
from itertools import chain
from math import isfinite
from pathlib import Path
from time import monotonic

import aiohttp

from backend.migration_tracker import (MIGRATION_PATH, MIGRATION_URL, MAX_BYTES, BoundedSpent,
                                       build_empty_migration_state, load_exposed_address_map,
                                       read_migration_state)
from backend.canary_db import _eth_exposed_rows, _eth_rows
from backend.recent_pulse import AUDIT_BLOCKS, BLOCK_LIMIT, _block
from backend.wallet_checker import validate_address
from backend.wakeup_scanner import (FLAGGED, SEVERITIES, WAKEUP_FIELDS, classify_output_script,
                                    load_full_public_btc_watches)

ROOT = Path(__file__).resolve().parents[1]
HEARTBEAT_PATH = ROOT / "docs" / "api" / "live-heartbeat.json"
HEARTBEAT_URL = "https://jconorgrogan.github.io/crypto-canary/api/live-heartbeat.json"
FEED_PATH = ROOT / "docs" / "feed.xml"
PAGES_URL = "https://jconorgrogan.github.io/crypto-canary/"
ATOM_NS = "http://www.w3.org/2005/Atom"
HEARTBEAT_LIMIT = 350_000
BLOCK_POLL_SECONDS = 20
BLOCK_REFRESH_SECONDS = 180
BTC_WATCH_FILES = {
    "tier0_physics_burns.json": ({"0A", "0B"}, 19),
    "tier1_confirmed_lost.json": ({"1A", "1B", "1C"}, 24),
    "tier2_satoshi_canonical.json": ({"2A"}, 3),
    "tier6_math_canaries.json": ({"6A", "6B"}, 81),
}
WATCH_TOTALS = {"BTC": 127, "ETH": 8}
PUBLIC_ADDRESS = re.compile(r"(?<![\w])(?:0x[0-9a-f]{40}|bc1[qp][02-9ac-hj-np-z]{38,58}|"
                            r"[13][1-9A-HJ-NP-Za-km-z]{25,34})(?![\w])", re.IGNORECASE)
PRIVATE_MARKER = re.compile(r"\b4B\b|tier4_stealth_ladder|PRIVATE KEY", re.IGNORECASE)
HASH = re.compile(r"[0-9a-f]{64}")
HOUR_FIELDS = {"hour_utc", "checked_at_utc", "btc_tip", "eth_tip", "watches_total",
               "watches_checked", "btc_checked", "eth_checked", "new_activations"}
BLOCK_FIELDS = {"height", "hash", "block_url", "timestamp", "time_utc", "tx_count",
                "size_mb", "median_fee_sat_vb", "activations", "wakeups"}
MOVE_FIELDS = {"address", "chain", "tier", "label", "address_url", "block_height", "note"}


def load_public_watches(bundle_dir):
    """Read only the four BTC watch files and the two public ETH cohorts."""
    bundle_dir = Path(bundle_dir)
    watches = []
    for filename, (tiers, expected_count) in BTC_WATCH_FILES.items():
        records = json.loads((bundle_dir / "registry" / filename).read_bytes())["records"]
        rows = []
        for record in records:
            tier = record["subtier"]
            if tier not in tiers or str(record["tier"]) != tier[0]:
                raise ValueError("Unexpected tier in the public BTC watch registry")
            # The historical 135-address balance-poll baseline is fixed.
            # New curated records are covered by the full block scanner instead.
            if record.get("details", {}).get("intake_snapshot") == "2026-12-07":
                continue
            # A details address can be an alias for a P2PK outpoint. Query only
            # records whose canonical locator is itself an on-chain address.
            try:
                address, network, _ = validate_address(record["address_or_locator"])
            except ValueError:
                continue
            if network == "BTC":
                rows.append(dict(address=address, chain=network, tier=tier, label=record["label"]))
        if len(rows) != expected_count:
            raise ValueError(f"Unexpected queryable address count in {filename}")
        watches.extend(rows)

    eth = _eth_rows(bundle_dir / "Lost Eth.csv", bundle_dir / "lost_eth_live_audit_2026-12-04.json")
    for row in chain((row for row in eth if row[3] == "ETH-1"), _eth_exposed_rows()):
        address, _, network, tier, _, _, label, *_ = row
        normalized, validated_chain, _ = validate_address(address)
        if network != "ETH" or validated_chain != network or tier not in {"ETH-1", "ETH-2"}:
            raise ValueError("Invalid public ETH watch")
        watches.append(dict(address=normalized, chain=network, tier=tier, label=label))

    counts = Counter(watch["tier"] for watch in watches)
    expected = {"6A": 4, "6B": 77, "ETH-1": 2, "ETH-2": 6}
    if (any(counts[tier] != count for tier, count in expected.items())
            or Counter(watch["chain"] for watch in watches) != WATCH_TOTALS
            or len({watch["address"] for watch in watches}) != len(watches)):
        raise ValueError("Unexpected public watch coverage")
    for watch in watches:
        watch["label"] = watch["label"].replace(chr(0x2014), "-")
    return watches


def build_fallback_heartbeat():
    blocks = []
    for height, observed in AUDIT_BLOCKS:
        block = _block(height, int(datetime.fromisoformat(observed).timestamp()))
        blocks.append(dict(block, hash=None, block_url=f"https://mempool.space/block/{height}", activations=0, wakeups=0))
    return dict(
        schema_version=1, source="audit_snapshot", generated_utc=AUDIT_BLOCKS[-1][1],
        baseline_at_utc=None, btc_tip_height=blocks[-1]["height"], eth_tip_block=None,
        watches_total=sum(WATCH_TOTALS.values()), btc_watches=WATCH_TOTALS["BTC"], eth_watches=WATCH_TOTALS["ETH"],
        hourly=[], blocks=blocks, new_activations_24h=0, activated_moves=[], recent_verified_moves=[],
        btc_usd_live=None, btc_usd_source="coinbase",
        block_scan_watches=len(load_full_public_btc_watches(ROOT / "bundle_data")),
        last_scanned_btc_height=None, wakeups_24h=0, flagged_wakeups_24h=0, recent_wakeups=[],
    )


def validate_atom_feed(data):
    root = ET.fromstring(data)
    if root.tag != f"{{{ATOM_NS}}}feed":
        raise ValueError("Invalid Atom feed")
    nodes = list(root.iter())
    for value in strings([node.attrib for node in nodes] + [node.text or "" for node in nodes]
                         + [node.tail or "" for node in nodes]):
        if PRIVATE_MARKER.search(value) or chr(0x2014) in value:
            raise ValueError("Forbidden feed content")
    return root


def move_key(move):
    return move.get("txid"), move.get("address")


def is_alert_eligible_move(move, wakeup_by_key=None):
    if move["tier"] == "ETH-2":
        return False
    if move["chain"] != "BTC":
        return True
    if (not move.get("txid") or move.get("block_height") is None
            or (move["tier"] == "6A" and "Taproot script-path spend" in move.get("note", ""))):
        return False
    return (wakeup_by_key or {}).get(move_key(move), {}).get("concern") != "low"


def canonical_moves(moves, blocks):
    """Discard BTC activations inconsistent with the current block window."""
    hashes = {block["height"]: block["hash"] for block in blocks if block["hash"]}
    return [move for move in moves if move["chain"] != "BTC" or (
        move.get("block_height") not in hashes
        or move.get("block_url") == f"https://mempool.space/block/{hashes[move['block_height']]}")]


def discard_unclassified_moves(moves, previous_wakeups, retained_wakeups):
    # Do not turn a known routine movement into an alert when its display
    # classification is evicted to make room for more important wakeups.
    retained = {move_key(wake) for wake in retained_wakeups}
    dropped = {move_key(wake) for wake in previous_wakeups if wake["concern"] == "low"} - retained
    return [move for move in moves if move["chain"] != "BTC" or move_key(move) not in dropped]


def fit_heartbeat_budget(payload, max_bytes=300_000):
    """Prioritize alert details over routine traffic and keep counters coherent."""
    state = dict(payload)
    recent = list(state["recent_wakeups"])
    moves = list(state["activated_moves"])
    state.update(recent_wakeups=recent, activated_moves=moves)

    def update_counts():
        state.update(wakeups_24h=len(recent),
                     flagged_wakeups_24h=sum(wake["concern"] in FLAGGED for wake in recent),
                     new_activations_24h=len(moves))
        wakeup_by_key = {move_key(wake): wake for wake in recent}
        counts = Counter(timestamp(move["observed_at_utc"]).replace(minute=0, second=0, microsecond=0)
                         for move in moves if is_alert_eligible_move(move, wakeup_by_key))
        state["hourly"] = [dict(hour, new_activations=counts[timestamp(hour["hour_utc"])])
                           for hour in state["hourly"]]

    def size():
        return len(json.dumps(state, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode("utf-8")) + 1

    update_counts()
    while size() >= max_bytes:
        routine = min((wake for wake in recent if wake["concern"] == "low"),
                      key=lambda wake: timestamp(wake["block_time_utc"]), default=None)
        if routine is not None:
            recent.remove(routine)
            moves[:] = discard_unclassified_moves(moves, [routine], recent)
        else:
            controller = min((move for move in moves if move["tier"] == "ETH-2"),
                             key=lambda move: timestamp(move["observed_at_utc"]), default=None)
            if controller is not None:
                moves.remove(controller)
            elif moves:
                # An extreme activation burst can also exhaust the budget.
                moves.remove(min(moves, key=lambda move: timestamp(move["observed_at_utc"])))
            elif recent:
                # If protected records alone exceed the transport budget, retain
                # the most severe and newest records. Critical events are also
                # persisted separately by the heartbeat callback.
                priority = {"review": 0, "high": 1, "critical": 2}
                recent.remove(min(recent, key=lambda wake: (
                    priority[wake["concern"]], timestamp(wake["block_time_utc"]))))
            else:
                break  # The fixed heartbeat metadata cannot be trimmed.
        update_counts()
    return state


def build_atom_feed(heartbeat):
    """Build an Atom 1.0 feed from a validated public heartbeat."""
    ET.register_namespace("", ATOM_NS)
    def child(parent, tag, text=None, **attrs):
        node = ET.SubElement(parent, f"{{{ATOM_NS}}}{tag}", attrs)
        if text is not None:
            node.text = str(text).replace(chr(0x2014), "-")
        return node

    updated = heartbeat["generated_utc"]
    feed = ET.Element(f"{{{ATOM_NS}}}feed")
    child(feed, "title", "Crypto Canary | Live Key-Compromise Watch")
    child(feed, "id", PAGES_URL + "feed.xml")
    child(feed, "updated", updated)
    child(feed, "link", rel="self", href=PAGES_URL + "feed.xml")
    child(feed, "link", rel="alternate", href=PAGES_URL)
    child(child(feed, "author"), "name", "Crypto Canary")

    def entry(identity, title, when, url, summary):
        item = child(feed, "entry")
        child(item, "id", "urn:crypto-canary:" + identity)
        child(item, "title", title)
        child(item, "updated", when)
        child(item, "link", rel="alternate", href=url)
        child(item, "summary", summary)

    def move_entry(move, activated):
        chain = move["chain"]
        amount = move.get("amount_btc" if chain == "BTC" else "delta_eth")
        quantity = f"{amount:.8f}".rstrip("0").rstrip(".") + " " + chain if amount is not None else "Amount unknown"
        title = f"{'[ACTIVATED]' if activated else '[VERIFIED]'} {move['tier']} {chain}: {quantity} moved"
        when = (move.get("observed_at_utc") if activated else move.get("block_time_utc")) or updated
        identity = ("activation:" + move["id"] if activated
                    else f"verified:{chain}:{move['address']}:{move.get('txid') or when}")
        entry(identity, title, when, move.get("tx_url") or move["address_url"],
              f"{move['label']}. {move['note']} Movement alone does not establish key compromise.")

    for wakeup in heartbeat.get("recent_wakeups", []):
        if wakeup["concern"] in FLAGGED:
            entry("wakeup:" + wakeup["id"], wakeup["classification"], wakeup["block_time_utc"],
                  wakeup["tx_url"], wakeup["description"])
    wakeup_by_key = {move_key(wake): wake for wake in heartbeat.get("recent_wakeups", [])}
    eligible = [move for move in heartbeat["activated_moves"] if is_alert_eligible_move(move, wakeup_by_key)]
    for move in eligible:
        move_entry(move, True)
    check = heartbeat["hourly"][-1] if heartbeat["hourly"] else {}
    checked = check.get("watches_checked", 0)
    tip = check.get("btc_tip", heartbeat["btc_tip_height"])
    entry("heartbeat:" + updated,
          f"Canary sweep: {len(eligible)} new activations across {checked} watches (BTC #{tip})",
          updated, PAGES_URL + "#live-activity-strip",
          f"{heartbeat.get('flagged_wakeups_24h', 0)} flagged wakeups and "
          f"{heartbeat.get('wakeups_24h', 0)} total wakeups in the last 24 hours.")
    for move in heartbeat["recent_verified_moves"]:
        move_entry(move, False)
    ET.indent(feed, space="  ")
    data = ET.tostring(feed, encoding="utf-8", xml_declaration=True) + b"\n"
    validate_atom_feed(data)
    return data


def embed_heartbeat_seed(html, heartbeat=None):
    seed = json.dumps(heartbeat if heartbeat is not None else build_fallback_heartbeat(), separators=(",", ":")).replace("<", "\\u003c")
    return html.replace('id="live-heartbeat-seed">{}</script>', f'id="live-heartbeat-seed">{seed}</script>')


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        yield from value
        for child in value.values():
            yield from strings(child)
    elif isinstance(value, list):
        for child in value:
            yield from strings(child)


def read_heartbeat(data, watches, full_watches=None):
    """Validate the serialized public artifact before preserving or serving it."""
    if len(data) >= HEARTBEAT_LIMIT:
        raise ValueError("Heartbeat exceeds size limit")
    raw = data.decode("utf-8")
    payload = json.loads(raw, parse_constant=_invalid_constant)
    # Accept older published snapshots while Pages and the backend roll forward.
    if isinstance(payload, dict):
        payload.setdefault("btc_usd_live", None)
        payload.setdefault("btc_usd_source", "mempool.space")
    full_watches = load_full_public_btc_watches(ROOT / "bundle_data") if full_watches is None else full_watches
    required = build_fallback_heartbeat()
    required["block_scan_watches"] = len(full_watches)
    if isinstance(payload, dict):
        for key in ("block_scan_watches", "last_scanned_btc_height", "wakeups_24h",
                    "flagged_wakeups_24h", "recent_wakeups"):
            payload.setdefault(key, required[key])
        for block in payload.get("blocks", []) if isinstance(payload.get("blocks"), list) else []:
            if isinstance(block, dict) and "wakeups" not in block:
                block["wakeups"] = 0
                # Legacy activations counted balance changes, not flagged spends.
                if "activations" in block:
                    block["activations"] = 0
    if (not isinstance(payload, dict) or required.keys() - payload.keys()
            or payload.keys() - (required.keys() | {"watch_state"})
            or payload["schema_version"] != 1 or payload["source"] not in {"audit_snapshot", "live_sweep", "live_scan"}
            or (payload["watches_total"], payload["btc_watches"], payload["eth_watches"]) != (135, 127, 8)
            or any(not isinstance(payload[key], list) or len(payload[key]) > limit
                   for key, limit in (("hourly", 24), ("blocks", BLOCK_LIMIT), ("recent_verified_moves", 6)))
            or not payload["blocks"] or not isinstance(payload["activated_moves"], list)
            or payload["new_activations_24h"] != len(payload["activated_moves"])):
        raise ValueError("Invalid heartbeat schema")
    price = payload["btc_usd_live"]
    if (payload["btc_usd_source"] not in {"mempool.space", "coinbase"}
            or (price is not None and (type(price) not in {int, float} or not isfinite(price) or price <= 0))):
        raise ValueError("Invalid BTC/USD price")
    heartbeat_time(payload)
    if payload["source"] == "live_scan" and len(payload["blocks"]) != BLOCK_LIMIT:
        raise ValueError("Incomplete Bitcoin scan window")
    if payload["source"] == "live_sweep":
        timestamp(payload["baseline_at_utc"])
        if len(payload["blocks"]) != BLOCK_LIMIT or not payload["hourly"] or "watch_state" not in payload:
            raise ValueError("Incomplete live heartbeat")
        integer(payload["eth_tip_block"])
    for entry in payload["hourly"]:
        if not isinstance(entry, dict) or entry.keys() != HOUR_FIELDS:
            raise ValueError("Invalid heartbeat hour")
        timestamp(entry["hour_utc"])
        timestamp(entry["checked_at_utc"])
        for key in HOUR_FIELDS - {"hour_utc", "checked_at_utc"}:
            integer(entry[key])
    for block in payload["blocks"]:
        if not isinstance(block, dict) or block.keys() != BLOCK_FIELDS:
            raise ValueError("Invalid heartbeat block")
        for key in ("height", "timestamp", "activations", "wakeups"):
            integer(block[key])
        if payload["last_scanned_btc_height"] is not None and block["activations"] > block["wakeups"]:
            raise ValueError("Invalid block wakeup counts")
        if block["tx_count"] is not None:
            integer(block["tx_count"])
        for key in ("size_mb", "median_fee_sat_vb"):
            if block[key] is not None and (type(block[key]) not in {int, float} or not isfinite(block[key])):
                raise ValueError("Invalid block metric")
        digest = block["hash"]
        if digest is not None and (not isinstance(digest, str) or not HASH.fullmatch(digest)):
            raise ValueError("Invalid block hash")
        if block["block_url"] != f"https://mempool.space/block/{digest or block['height']}":
            raise ValueError("Invalid block link")
        if not isinstance(block["time_utc"], str):
            raise ValueError("Invalid block time")
    if payload["btc_tip_height"] != payload["blocks"][-1]["height"]:
        raise ValueError("Invalid heartbeat tip")
    if chr(92) + "u2014" in raw.lower():
        raise ValueError("Forbidden heartbeat content")
    allowed = {watch["address"]: watch for watch in watches}
    validate_wakeups(payload, full_watches)
    for value in strings(payload):
        if PRIVATE_MARKER.search(value) or chr(0x2014) in value:
            raise ValueError("Forbidden heartbeat content")
    for value in strings({key: value for key, value in payload.items() if key != "recent_wakeups"}):
        for match in PUBLIC_ADDRESS.finditer(value):
            try:
                address, _, _ = validate_address(match.group())
            except ValueError:
                continue
            if address not in allowed:
                raise ValueError("Address outside the public heartbeat allowlist")
    for move in payload["activated_moves"] + payload["recent_verified_moves"]:
        if not isinstance(move, dict) or move.get("address") not in allowed:
            raise ValueError("Invalid heartbeat watch")
        watch = allowed[move["address"]]
        if any(move.get(field) != watch[field] for field in ("tier", "chain", "label")):
            raise ValueError("Invalid heartbeat watch tier")
        origin = "https://mempool.space" if watch["chain"] == "BTC" else "https://etherscan.io"
        if (move.get("address_url") != f"{origin}/address/{watch['address']}"
                or not isinstance(move.get("note"), str)):
            raise ValueError("Invalid heartbeat move")
        fields = MOVE_FIELDS.copy()
        if move in payload["activated_moves"]:
            fields.update({"id", "observed_at_utc"})
            timestamp(move["observed_at_utc"])
            if move["id"] != f"{watch['chain']}:{watch['address']}:{move['observed_at_utc']}":
                raise ValueError("Invalid activation identity")
        height = move.get("block_height")
        if height is not None:
            integer(height)
        if move.get("txid") is not None:
            fields.update({"txid", "tx_url", "amount_btc", "block_url", "block_time_utc"})
            if not isinstance(move["txid"], str) or not HASH.fullmatch(move["txid"]):
                raise ValueError("Invalid transaction hash")
            if move.get("tx_url") != f"{origin}/tx/{move['txid']}":
                raise ValueError("Invalid transaction link")
            amount = move["amount_btc"]
            if type(amount) not in {float, int} or not isfinite(amount) or amount < 0:
                raise ValueError("Invalid transaction amount")
            if height is not None:
                timestamp(move["block_time_utc"])
                prefix = origin + "/block/"
                link = move["block_url"]
                if not isinstance(link, str) or not link.startswith(prefix) or not HASH.fullmatch(link[len(prefix):]):
                    raise ValueError("Invalid transaction block link")
            elif move["block_url"] is not None or move["block_time_utc"] is not None:
                raise ValueError("Invalid unconfirmed transaction")
        elif watch["chain"] == "ETH":
            fields.update({"block_url", "delta_eth", "nonce"})
            if height is None or move["block_url"] != f"{origin}/block/{height}":
                raise ValueError("Invalid Ethereum block link")
            integer(move["nonce"])
            if type(move["delta_eth"]) not in {int, float} or not isfinite(move["delta_eth"]):
                raise ValueError("Invalid Ethereum balance delta")
        if move.keys() != fields:
            raise ValueError("Invalid move fields")
    if "watch_state" in payload:
        if not isinstance(payload["watch_state"], dict) or payload["watch_state"].keys() != allowed.keys():
            raise ValueError("Invalid heartbeat watch state")
        for address, state in payload["watch_state"].items():
            fields = {"balance_sats", "total_received_sats", "total_sent_sats", "n_tx"}
            legacy = {"spent_txo_count", "funded_txo_count", "confirmed_spent_txo_count", "balance_sats"}
            if allowed[address]["chain"] == "ETH":
                fields = {"nonce", "balance_wei"}
                legacy = fields
                fields = fields | {"eth_block"}
            if not isinstance(state, dict) or state.keys() not in (fields, legacy):
                raise ValueError("Invalid heartbeat watch counters")
            for field, value in state.items():
                if field == "balance_sats" and state.keys() == legacy:
                    if type(value) is not int:
                        raise ValueError("Invalid Bitcoin balance")
                else:
                    integer(value)
            if "eth_block" in state and state["eth_block"] > payload["eth_tip_block"]:
                raise ValueError("Ethereum observation above finalized tip")
            if "total_sent_sats" in state and state["total_received_sats"] != state["balance_sats"] + state["total_sent_sats"]:
                raise ValueError("Inconsistent Bitcoin balance counters")
    return payload


def _invalid_constant(value):
    raise ValueError(f"Invalid JSON constant {value}")


def timestamp(text):
    value = datetime.fromisoformat(text)
    if value.tzinfo is None:
        raise ValueError("Heartbeat datetime must include a timezone")
    return value.astimezone(UTC)


def heartbeat_time(payload):
    return timestamp(payload["generated_utc"])


def integer(value):
    if type(value) is not int or value < 0:
        raise ValueError("Invalid heartbeat counter")


def validate_wakeups(payload, full_watches):
    recent = payload["recent_wakeups"]
    for key in ("block_scan_watches", "wakeups_24h", "flagged_wakeups_24h"):
        integer(payload[key])
    cursor = payload["last_scanned_btc_height"]
    if cursor is not None:
        integer(cursor)
        if cursor > payload["btc_tip_height"]:
            raise ValueError("Scan cursor above tip")
    # Preserve the actual coverage of archived scans preceding the curated intake.
    historical_coverage = (payload["block_scan_watches"] == 43053
                           and len(full_watches) == 43109
                           and (cursor is None or cursor <= 978987))
    if ((payload["block_scan_watches"] != len(full_watches) and not historical_coverage)
            or not isinstance(recent, list)
            or payload["wakeups_24h"] != len(recent)
            or (len(recent) > 200 and any(not isinstance(wake, dict) or wake.get("concern") == "low" for wake in recent))):
        raise ValueError("Invalid wakeup counters")
    seen = set()
    sort_keys = []
    visible_blocks = {block["height"]: block for block in payload["blocks"]}
    for wakeup in recent:
        if not isinstance(wakeup, dict) or wakeup.keys() != WAKEUP_FIELDS:
            raise ValueError("Invalid wakeup fields")
        address = wakeup["address"]
        if not isinstance(address, str) or address not in full_watches:
            raise ValueError("Unknown public wakeup watch")
        watch = full_watches[address]
        if any(wakeup[key] != watch[key] for key in ("tier", "label", "origin_height")) or wakeup["chain"] != "BTC":
            raise ValueError("Invalid wakeup watch metadata")
        for field in ("txid", "block_hash"):
            if not isinstance(wakeup[field], str) or not HASH.fullmatch(wakeup[field]):
                raise ValueError("Invalid wakeup hash")
        txid, digest = wakeup["txid"], wakeup["block_hash"]
        if (wakeup["id"] != f"BTC:{txid}:{address}" or wakeup["id"] in seen
                or wakeup["tx_url"] != f"https://mempool.space/tx/{txid}"
                or wakeup["address_url"] != f"https://mempool.space/address/{address}"
                or wakeup["block_url"] != f"https://mempool.space/block/{digest}"):
            raise ValueError("Invalid wakeup identity or link")
        seen.add(wakeup["id"])
        for key in ("block_height", "input_count", "output_count"):
            integer(wakeup[key])
        if not wakeup["input_count"] or wakeup["block_height"] > payload["btc_tip_height"]:
            raise ValueError("Invalid wakeup block or inputs")
        visible = visible_blocks.get(wakeup["block_height"])
        if visible and visible["hash"] is not None and visible["hash"] != digest:
            raise ValueError("Wakeup belongs to a different block")
        observed = timestamp(wakeup["block_time_utc"])
        if observed < heartbeat_time(payload) - timedelta(hours=24):
            raise ValueError("Expired wakeup")
        sort_keys.append((wakeup["block_height"], observed))
        for key in ("amount_btc", "rule_score"):
            num = wakeup[key]
            if type(num) not in {int, float} or not isfinite(num) or num < 0:
                raise ValueError("Invalid wakeup metric")
        if wakeup["rule_score"] > 1:
            raise ValueError("Invalid wakeup score")
        nonce = wakeup["nonce_lsb"]
        if nonce is not None and (type(nonce) is not int or not 0 <= nonce <= 255):
            raise ValueError("Invalid nonce byte")
        dest = wakeup["dest_address"]
        if dest is not None:
            normalized, network, _ = validate_address(dest)
            if network != "BTC" or normalized != dest:
                raise ValueError("Invalid wakeup destination")
        if wakeup["dest_script_type"] != classify_output_script(dest):
            raise ValueError("Invalid wakeup output type")
        verdict = wakeup["verdict"]
        if (not isinstance(verdict, str) or verdict not in SEVERITIES
                or wakeup["severity"] != SEVERITIES[verdict]
                or wakeup["concern"] != {"BREAK": "critical", "HIGH": "high", "WATCH": "review"}.get(verdict, "low")):
            raise ValueError("Invalid wakeup classification")
        for key in ("description", "classification"):
            if not isinstance(wakeup[key], str) or not wakeup[key] or len(wakeup[key]) > 2000:
                raise ValueError("Invalid wakeup text")
        if (not isinstance(wakeup["tags"], list) or len(wakeup["tags"]) > 30
                or any(not isinstance(tag, str) or len(tag) > 100 for tag in wakeup["tags"])):
            raise ValueError("Invalid wakeup tags")
        for value in strings({k: v for k, v in wakeup.items() if k != "dest_address"}):
            for match in PUBLIC_ADDRESS.finditer(value):
                try:
                    found, _, _ = validate_address(match.group())
                except ValueError:
                    continue
                if found != address:
                    raise ValueError("Unexpected address in wakeup text")
    if sort_keys != sorted(sort_keys, reverse=True) or payload["flagged_wakeups_24h"] != sum(
            wakeup["concern"] in FLAGGED for wakeup in recent):
        raise ValueError("Invalid wakeup ordering or flagged count")


WAKEUP_SUMMARY_FIELDS = ("generated_utc", "btc_tip_height", "last_scanned_btc_height",
                         "block_scan_watches", "wakeups_24h", "flagged_wakeups_24h", "recent_wakeups")


def wakeup_summary(heartbeat):
    return {key: heartbeat[key] for key in WAKEUP_SUMMARY_FIELDS}


class LiveHeartbeat:
    def __init__(self, path, live_approved):
        self.path = Path(path)
        self.live_approved = live_approved
        self._watches = load_public_watches(ROOT / "bundle_data")
        self._full_watches = load_full_public_btc_watches(ROOT / "bundle_data")
        self._local = build_fallback_heartbeat()
        self._mtime = None
        self._live = None
        self._task = None
        self._nonce_cache = {}
        self._observed_tip = None
        self._consecutive_errors = 0
        self._last_error = None
        self._loop_errors = {}
        self._migration = build_empty_migration_state()
        self._seen_spent = BoundedSpent()
        self._migration_path = (MIGRATION_PATH if self.path == HEARTBEAT_PATH
                                else self.path.with_name(MIGRATION_PATH.name))
        try:
            self._migration = read_migration_state(self._migration_path.read_bytes())
        except (OSError, ValueError):
            pass
        self._load_local()

    async def migration_report(self):
        return self._migration

    @property
    def migration_last_height(self):
        return self._migration["last_height"]

    @property
    def migration_last_hash(self):
        return self._migration["last_hash"]

    def _load_local(self):
        try:
            stat = self.path.stat()
            version = (stat.st_mtime_ns, stat.st_size)
            if version != self._mtime:
                self._local = read_heartbeat(self.path.read_bytes(), self._watches, self._full_watches)
                self._mtime = version
        except (OSError, ValueError, TypeError, LookupError, OverflowError):
            pass

    def _current(self):
        self._load_local()
        if self._live is not None and heartbeat_time(self._live) >= heartbeat_time(self._local):
            return self._live
        return self._local

    async def report(self):
        return self._current()

    def health_status(self):
        current = self._current()
        tip = max(current["btc_tip_height"], self._observed_tip or 0)
        scanned = current["last_scanned_btc_height"]
        return dict(
            scanner_running=self._task is not None and not self._task.done(),
            btc_tip_height=tip,
            last_scanned_btc_height=scanned,
            scan_lag_blocks=max(0, tip - scanned) if scanned is not None else None,
            migration_last_height=self.migration_last_height,
            migration_last_hash=self.migration_last_hash,
            migration_lag_blocks=max(0, tip - self.migration_last_height) if self.migration_last_height is not None else None,
            heartbeat_age_seconds=max(0, int((datetime.now(UTC) - heartbeat_time(current)).total_seconds())),
            wakeups_24h=current["wakeups_24h"],
            flagged_wakeups_24h=current["flagged_wakeups_24h"],
            consecutive_errors=self._consecutive_errors,
            last_error=self._last_error,
        )

    def _record_error(self, exc, source="block"):
        name = type(exc).__name__
        safe_name = (name if re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}", name)
                     and not PRIVATE_MARKER.search(name) else "Exception")
        count = self._loop_errors.pop(source, (0, None))[0] + 1
        self._loop_errors[source] = (count, safe_name)
        self._sync_errors()

    def _clear_error(self, source):
        self._loop_errors.pop(source, None)
        self._sync_errors()

    def _sync_errors(self):
        self._consecutive_errors = sum(count for count, _ in self._loop_errors.values())
        self._last_error = next(reversed(self._loop_errors.values()))[1] if self._loop_errors else None

    async def _hydrate(self, session):
        await self._hydrate_migration(session)
        try:
            async with asyncio.timeout(4):
                async with session.get(
                    HEARTBEAT_URL, allow_redirects=False, timeout=aiohttp.ClientTimeout(total=4),
                ) as response:
                    if response.status != 200:
                        return
                    data = bytearray()
                    async for chunk in response.content.iter_chunked(65536):
                        data.extend(chunk)
                        if len(data) >= HEARTBEAT_LIMIT:
                            return
                    remote = read_heartbeat(bytes(data), self._watches, self._full_watches)
                    if heartbeat_time(remote) > heartbeat_time(self._current()):
                        self._live = remote
        except asyncio.CancelledError:
            raise
        except Exception:
            # Startup remote hydration is optional; retain the validated local seed.
            pass

    async def _hydrate_migration(self, session):
        try:
            async with asyncio.timeout(4):
                async with session.get(MIGRATION_URL, allow_redirects=False,
                                       timeout=aiohttp.ClientTimeout(total=4)) as response:
                    if response.status != 200:
                        return
                    data = bytearray()
                    async for chunk in response.content.iter_chunked(65536):
                        data.extend(chunk)
                        if len(data) > MAX_BYTES:
                            return
                    remote = read_migration_state(data)
                    local = self._migration
                    if remote["blocks_scanned"] and (not local["blocks_scanned"] or
                            datetime.fromisoformat(remote["generated_utc"]) > datetime.fromisoformat(local["generated_utc"])):
                        self._migration = remote
                        self._seen_spent = BoundedSpent()
        except asyncio.CancelledError:
            raise
        except Exception:
            pass

    async def start(self, on_update=None):
        self._load_local()
        if self.live_approved and (self._task is None or self._task.done()):
            self._task = asyncio.create_task(self._run(on_update))

    async def stop(self):
        if self._task is not None:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
            self._task = None

    async def _run(self, on_update):
        try:
            await self._run_loops(on_update)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            self._record_error(exc)

    async def _run_loops(self, on_update):
        from scripts.live_canary_sweep import (
            PublicChainClient, SCAN_LIMIT, refresh_blocks, sweep_addresses, encode, iso, merge_wakeups, rolling_moves,
        )

        block_ready = asyncio.Event()

        async def publish(state, new):
            # Update only after the same publication gate used by Pages passes.
            state = fit_heartbeat_budget(state)
            read_heartbeat(encode(state), self._watches, self._full_watches)
            self._live = state
            if len(state["blocks"]) == BLOCK_LIMIT:
                block_ready.set()
            if on_update is not None:
                result = on_update(state, new)
                if asyncio.iscoroutine(result):
                    await result

        async def publish_blocks(scanned, new):
            # Address sweeps run separately. Do not overwrite one that finished
            # while raw blocks were downloading.
            latest = await self.report()
            fields = (*WAKEUP_SUMMARY_FIELDS, "blocks", "btc_usd_live", "btc_usd_source")
            state = dict(latest, **{key: scanned[key] for key in fields})
            state["source"] = "live_sweep" if "watch_state" in state else "live_scan"
            state["generated_utc"] = iso(max(heartbeat_time(latest), heartbeat_time(scanned)))
            now = heartbeat_time(state)
            recent = merge_wakeups([], state["recent_wakeups"], now)
            state.update(recent_wakeups=recent, wakeups_24h=len(recent),
                         flagged_wakeups_24h=sum(wake["concern"] in FLAGGED for wake in recent))
            state["activated_moves"] = canonical_moves(
                rolling_moves(state["activated_moves"], now), state["blocks"])
            state["activated_moves"] = discard_unclassified_moves(
                state["activated_moves"], latest["recent_wakeups"] + scanned["recent_wakeups"] + new, recent)
            state["new_activations_24h"] = len(state["activated_moves"])
            await publish(state, new)

        async def block_loop(client):
            first_run = True
            last_refresh = -float("inf")
            while True:
                started = monotonic()
                try:
                    current = await self.report()
                    poll_error = None
                    try:
                        tip = await client.tip_height()
                        self._observed_tip = tip
                    except asyncio.CancelledError:
                        raise
                    except Exception as exc:
                        tip, poll_error = None, exc
                    if (first_run or (tip is not None and (
                            tip > (current.get("last_scanned_btc_height") or 0)
                            or tip > current["btc_tip_height"]
                            or (self.migration_last_height is not None and tip > self.migration_last_height)))
                            or started - last_refresh >= BLOCK_REFRESH_SECONDS):
                        scanned = await refresh_blocks(client, current, self._full_watches,
                                                       nonce_cache=self._nonce_cache, on_update=publish_blocks,
                                                       migration=self._migration,
                                                       exposed_map=load_exposed_address_map(ROOT / "bundle_data"),
                                                       seen_spent=self._seen_spent)
                        first_run = False
                        last_refresh = monotonic()
                        prev_scanned = current.get("last_scanned_btc_height")
                        new_scanned = scanned.get("last_scanned_btc_height")
                        if new_scanned == scanned["btc_tip_height"]:
                            self._clear_error("block")
                        elif (new_scanned is not None and prev_scanned is not None
                              and new_scanned - prev_scanned >= SCAN_LIMIT):
                            self._clear_error("block")
                            await asyncio.sleep(1)
                            continue
                        else:
                            self._record_error(RuntimeError("Incomplete Bitcoin scan"))
                    elif poll_error is not None:
                        self._record_error(poll_error)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self._record_error(exc)
                await asyncio.sleep(max(0, BLOCK_POLL_SECONDS - (monotonic() - started)))

        async def address_loop(client):
            # A cold audit snapshot has only five blocks. Wait for the live
            # block window before creating a complete address-sweep heartbeat.
            first_run = True
            fields = ("baseline_at_utc", "eth_tip_block", "watch_state", "hourly",
                      "new_activations_24h", "activated_moves", "recent_verified_moves")
            while True:
                started = monotonic()
                try:
                    if first_run:
                        await block_ready.wait()
                        hourly = (await self.report())["hourly"]
                        if hourly:
                            age = (datetime.now(UTC) - timestamp(hourly[-1]["checked_at_utc"])).total_seconds()
                            if age < 300:
                                await asyncio.sleep(300 - age)
                        first_run = False
                        started = monotonic()
                    swept, _ = await sweep_addresses(client, ROOT / "bundle_data", self._watches,
                                                      await self.report())
                    latest = await self.report()
                    state = dict(latest, **{key: swept[key] for key in fields},
                                 source="live_sweep")
                    now = datetime.now(UTC)
                    state["generated_utc"] = iso(now)
                    recent = merge_wakeups([], state["recent_wakeups"], now)
                    state.update(recent_wakeups=recent, wakeups_24h=len(recent),
                                 flagged_wakeups_24h=sum(wake["concern"] in FLAGGED for wake in recent))
                    state["activated_moves"] = canonical_moves(
                        rolling_moves(state["activated_moves"], now), state["blocks"])
                    state["activated_moves"] = discard_unclassified_moves(
                        state["activated_moves"], swept["recent_wakeups"], recent)
                    await publish(state, [])
                    self._clear_error("address")
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    self._record_error(exc, "address")
                await asyncio.sleep(max(0, 300 - (monotonic() - started)))

        async with aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=18), cookie_jar=aiohttp.DummyCookieJar(),
            skip_auto_headers={"User-Agent"},
        ) as session:
            await self._hydrate(session)
            if len((await self.report())["blocks"]) == BLOCK_LIMIT:
                block_ready.set()
            client = PublicChainClient(session)
            async with asyncio.TaskGroup() as tasks:
                tasks.create_task(block_loop(client))
                tasks.create_task(address_loop(client))
