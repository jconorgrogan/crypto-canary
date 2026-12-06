"""Public Bitcoin exposure-flow accounting, in integer satoshis.

Hash-hidden outputs are a proxy for reduced key exposure, not post-quantum
cryptography. The snapshot and bounded in-window spend history are incomplete.
"""

import csv
import gzip
import json
import re
from collections import OrderedDict
from copy import deepcopy
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path

from backend.wakeup_scanner import classify_output_script, load_full_public_btc_watches

ROOT = Path(__file__).resolve().parents[1]
MIGRATION_PATH = ROOT / "docs/api/migration-tracker.json"
MIGRATION_URL = "https://jconorgrogan.github.io/crypto-canary/api/migration-tracker.json"
SAT = 100_000_000
BASELINE_EXPOSED = 7222124.85
MAX_BYTES = 250_000
MAX_SEEN = 100_000
SAFE_SCRIPTS = {"P2WPKH", "P2WSH", "P2PKH", "P2SH"}
STRUCT_EXPOSED = {"P2PK", "P2TR", "P2MS"}
SCRIPT_CODES = dict(zip(("pubkey", "pubkeyhash", "witness_v0_keyhash",
                        "witness_v1_taproot", "scripthash", "witness_v0_scripthash", "multisig"), range(1, 8)))
TYPE_CODES = dict(zip(("P2PK", "P2PKH", "P2WPKH", "P2TR", "P2SH", "P2WSH", "P2MS"), range(1, 8)))
COUNTERS = ("converted_sats", "newly_exposed_sats", "net_sats", "from_reused_sats",
            "from_p2tr_sats", "from_p2pk_sats", "to_p2tr_sats", "to_reuse_sats", "tx_count_ge1btc")
MILESTONES = [
    dict(id="rumor_start", label="Initial ECC rumor", time_utc="2026-12-04T00:00:00Z"),
    dict(id="headline_25m", label="$25M headline & AI lab statements", time_utc="2026-12-05T14:57:00Z"),
]
RUMOR = MILESTONES[0]["time_utc"]
HEADLINE = "2026-12-05T14:00:00Z"
HASH = re.compile(r"[0-9a-f]{64}")
FORBIDDEN = re.compile(r"inner" r"HTML|\b4B\b|tier4_stealth_ladder|PRIVATE KEY", re.I)


@lru_cache(maxsize=4)
def load_exposed_address_map(bundle_dir):
    exposed = {}
    with gzip.open(Path(bundle_dir) / "p11_risq_addresses_ge1btc_2026-12-04.csv.gz",
                   "rt", encoding="utf-8", newline="") as stream:
        for row in csv.DictReader(stream):
            exposed[row["address"]] = SCRIPT_CODES[row["script_type"]]
    # Stream the same public allowlist as the wakeup scanner, without retaining
    # a second full registry of labels, IDs and dataclass instances.
    for address, script in load_full_public_btc_watches(bundle_dir, address_scripts_only=True, exposed_only=True):
        code = TYPE_CODES.get(script.upper()) or TYPE_CODES.get(classify_script({"addr": address}))
        if code:
            exposed.setdefault(address, code)
    return exposed


def classify_script(output):
    script = (output.get("script") or "").lower()
    if script:
        n = len(script)
        if script.startswith("6a"):
            return "OTHER"
        if (n == 70 and script.startswith("21") or n == 134 and script.startswith("41")) and script.endswith("ac"):
            return "P2PK"
        if n == 68 and script.startswith("5120"):
            return "P2TR"
        if n == 44 and script.startswith("0014"):
            return "P2WPKH"
        if n == 68 and script.startswith("0020"):
            return "P2WSH"
        if n == 50 and script.startswith("76a914") and script.endswith("88ac"):
            return "P2PKH"
        if n == 46 and script.startswith("a914") and script.endswith("87"):
            return "P2SH"
        if script[:2] in {"51", "52", "53"} and script.endswith("ae"):
            return "P2MS"
        return "OTHER"
    return classify_output_script(output.get("addr"))


def _split(total, weights):
    """Largest-remainder apportionment, deterministic on ties."""
    denominator = sum(weights)
    parts = [divmod(total * weight, denominator) for weight in weights]
    result = [part[0] for part in parts]
    order = sorted(range(len(weights)), key=lambda i: -parts[i][1])
    for i in order[:total - sum(result)]:
        result[i] += 1
    return result


def _iso(value):
    return value.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _value(output):
    val = output["value"]
    if type(val) is not int or val < 0:
        raise ValueError("Invalid satoshi amount")
    return val


class BoundedSpent:
    """FIFO spend history with height-aware rollback for the live scanner."""
    def __init__(self, limit=MAX_SEEN):
        self.limit = limit
        self._addresses = OrderedDict()
        self.height = None

    def __contains__(self, address):
        return address in self._addresses

    def __len__(self):
        return len(self._addresses)

    def update(self, addresses):
        for address in addresses:
            self._addresses.setdefault(address, self.height)
        while len(self._addresses) > self.limit:
            self._addresses.popitem(last=False)

    def rollback(self, height):
        # Entries are inserted in chronological order.
        while self._addresses:
            last = next(reversed(self._addresses))
            if self._addresses[last] < height:
                break
            self._addresses.popitem()


def _is_coinbase_inputs(tx_idx, vins):
    if tx_idx != 0 or not isinstance(vins, list) or len(vins) != 1 or not isinstance(vins[0], dict):
        return False
    po = vins[0].get("prev_out")
    if po is None:
        return True
    return (isinstance(po, dict) and po.get("value") == 0 and po.get("script") == ""
            and po.get("n") == 4294967295 and not po.get("addr"))


def extract_block_migration(rawblock, block_meta, exposed_map, seen_spent=None):
    if rawblock.get("hash") != block_meta["hash"]:
        raise ValueError("Mismatched raw block hash")
    txs = rawblock.get("tx")
    if not isinstance(txs, list) or not txs:
        raise ValueError("Incomplete raw block transactions")
    # Validate completeness before changing the spend history.
    for tx_idx, tx in enumerate(txs):
        vins = tx.get("inputs")
        if _is_coinbase_inputs(tx_idx, vins):
            continue
        if not isinstance(vins, list) or not vins or any(not isinstance(vin.get("prev_out"), dict) or not vin["prev_out"] for vin in vins):
            raise ValueError("Incomplete raw block prev_out")
    if isinstance(seen_spent, BoundedSpent):
        seen_spent.height = block_meta["height"]
    ts = block_meta["timestamp"]
    dt = datetime.fromtimestamp(ts, UTC)
    result = dict(height=block_meta["height"], hash=block_meta["hash"], timestamp=ts,
                  time_utc=_iso(dt), hour_utc=_iso(dt.replace(minute=0, second=0)),
                  **dict.fromkeys(COUNTERS, 0), notable=[])
    def exposed(addr):
        return bool(addr and (addr in exposed_map or (seen_spent is not None and addr in seen_spent)))

    for tx_idx, tx in enumerate(txs):
        vins = tx["inputs"]
        if _is_coinbase_inputs(tx_idx, vins):
            continue
        inputs = [vin["prev_out"] for vin in vins]
        in_addrs = {prev["addr"] for prev in inputs if prev.get("addr")}
        reused = p2tr = p2pk = hidden_in = 0
        for prev in inputs:
            sc, val = classify_script(prev), _value(prev)
            if sc == "P2PK":
                p2pk += val
            elif sc == "P2TR":
                p2tr += val
            elif sc == "P2MS" or exposed(prev.get("addr")):
                reused += val
            else:
                hidden_in += val
        e_in = reused + p2tr + p2pk
        out_tr = out_reuse = hidden_out = 0
        largest = (None, None, 0)
        for out in tx.get("out", []):
            sc, val, addr = classify_script(out), _value(out), out.get("addr")
            if sc == "P2TR":
                out_tr += val
            elif sc in STRUCT_EXPOSED:
                out_reuse += val
            elif sc in SAFE_SCRIPTS:
                if exposed(addr) or addr in in_addrs:
                    out_reuse += val
                else:
                    hidden_out += val
                    if addr and val > largest[2]:
                        largest = (addr, sc, val)
        e_out = out_tr + out_reuse
        if e_in > e_out and hidden_out > hidden_in:
            converted = min(e_in - e_out, max(0, hidden_out - hidden_in))
            parts = _split(converted, (reused, p2tr, p2pk))
            result["converted_sats"] += converted
            for key, amount in zip(COUNTERS[3:6], parts):
                result[key] += amount
            result["tx_count_ge1btc"] += int(converted >= SAT)
            if converted >= 10 * SAT and largest[0]:
                source = max(zip((reused, p2tr, p2pk), ("Reused", "Taproot P2TR", "Early P2PK")),
                             key=lambda pair: pair[0])[1]
                result["notable"].append(dict(txid=tx["hash"], block_height=result["height"],
                    block_hash=result["hash"], block_time_utc=result["time_utc"], amount_btc=converted / SAT,
                    dest_output_btc=largest[2] / SAT, source_type=source, dest_address=largest[0], dest_script_type=largest[1], dest_verified_fresh=None))
        elif e_out > e_in:
            new = e_out - e_in
            result["newly_exposed_sats"] += new
            for key, amount in zip(COUNTERS[6:8], _split(new, (out_tr, out_reuse))):
                result[key] += amount
        if seen_spent is not None:
            seen_spent.update(in_addrs)
    result["net_sats"] = result["converted_sats"] - result["newly_exposed_sats"]
    result["notable"] = sorted(result["notable"], key=lambda entry: -entry["amount_btc"])[:25]
    return result


def _rollup(buckets):
    sums = {key: sum(row[key] for row in buckets) for key in COUNTERS}
    hours = len(buckets)
    result = dict(hours=hours, blocks=sum(row["blocks"] for row in buckets),
                  tx_count_ge1btc=sums["tx_count_ge1btc"])
    result.update({key.replace("_sats", "_btc"): sats / SAT for key, sats in sums.items() if key.endswith("_sats")})
    # Express the net reduction as a percentage of the baseline exposed stock.
    result.update(converted_btc_per_hour=result["converted_btc"] / hours if hours else 0,
                  net_btc_per_hour=result["net_btc"] / hours if hours else 0,
                  pct_of_exposed=result["net_btc"] / BASELINE_EXPOSED * 100)
    return result


def _summary(hourly):
    return dict(since_rumor=_rollup([b for b in hourly if b["hour_utc"] >= RUMOR]),
                since_headline=_rollup([b for b in hourly if b["hour_utc"] >= HEADLINE]),
                pre_rumor_baseline=_rollup([b for b in hourly if b["hour_utc"] < RUMOR]),
                all_tracked=_rollup(hourly))


def build_empty_migration_state():
    return dict(schema_version=1, generated_utc=_iso(datetime.now(UTC)), baseline_snapshot_block=978177,
                baseline_exposed_btc=BASELINE_EXPOSED, baseline_circulating_btc=20119256.25,
                start_height=None, start_utc=None, last_height=None, last_hash=None, last_utc=None,
                blocks_scanned=0, first_retained_utc=None, milestones=deepcopy(MILESTONES), hourly=[], recent_blocks=[],
                top_migrations=[], summary=_summary([]))


def merge_top_migrations(previous, candidates, limit=25):
    entries = {entry["txid"]: dict(entry) for entry in previous}
    for entry in candidates:
        if entry.get("dest_verified_fresh") is not False:
            entries[entry["txid"]] = dict(entry, tx_url=f"https://mempool.space/tx/{entry['txid']}",
                                          block_url=f"https://mempool.space/block/{entry['block_hash']}")
    return sorted(entries.values(), key=lambda entry: (-entry["amount_btc"], entry["txid"]))[:limit]


def apply_block_migrations(state, new_block_records, *, replaced_blocks=None):
    """Update state in place and return it. A conflicting height rolls back its suffix."""
    recent = {b["height"]: b for b in state["recent_blocks"]}
    hourly = {b["hour_utc"]: b for b in state["hourly"]}
    incoming = sorted(new_block_records, key=lambda b: b["height"])
    conflicts = [b["height"] for b in incoming if b["height"] in recent
                 and b["hash"] != recent[b["height"]]["hash"]]
    if replaced_blocks:
        conflicts.extend(b["height"] if isinstance(b, dict) else b for b in replaced_blocks)
    cursor = state["last_height"]
    if conflicts:
        cursor = min(conflicts) - 1
    for block in incoming:
        height = block["height"]
        if cursor is not None and height <= cursor:
            continue
        if cursor is not None and height != cursor + 1:
            raise ValueError("Non-contiguous migration heights")
        cursor = height
    changed = bool(conflicts)
    if conflicts:
        fork = min(conflicts)
        if recent and fork < min(recent):
            raise ValueError("Migration reorg exceeds retained history")
        orphans = [b for h, b in recent.items() if h >= fork]
        hashes = {b["hash"] for b in orphans}
        for block in orphans:
            del recent[block["height"]]
            bucket = hourly.get(block["hour_utc"])
            if bucket is not None:
                bucket["blocks"] -= 1
                for key in COUNTERS:
                    bucket[key] -= block[key]
                if not bucket["blocks"]:
                    del hourly[block["hour_utc"]]
        for hour, bucket in hourly.items():
            removed = [b["height"] for b in orphans if b["hour_utc"] == hour]
            if removed:
                remaining = [b["height"] for b in recent.values() if b["hour_utc"] == hour]
                if bucket["last_height"] in removed:
                    bucket["last_height"] = max(remaining, default=min(removed)-1)
        state["top_migrations"] = [b for b in state["top_migrations"] if b["block_hash"] not in hashes]
        state["blocks_scanned"] -= len(orphans)
        last = max(recent.values(), key=lambda b: b["height"], default=None)
        state.update(last_height=last["height"] if last else (fork-1 if state["blocks_scanned"] else None),
                     last_hash=last["hash"] if last else None, last_utc=last["time_utc"] if last else None)
        if not state["blocks_scanned"]:
            state.update(start_height=None, start_utc=None)
    candidates = []
    for block in incoming:
        height = block["height"]
        if state["last_height"] is not None and height <= state["last_height"]:
            continue
        changed = True
        hour = block["hour_utc"]
        bucket = hourly.setdefault(hour, dict(hour_utc=hour, blocks=0, first_height=height,
                                               last_height=height, **dict.fromkeys(COUNTERS, 0)))
        bucket["blocks"] += 1
        bucket["first_height"] = min(bucket["first_height"], height)
        bucket["last_height"] = max(bucket["last_height"], height)
        for key in COUNTERS:
            bucket[key] += block[key]
        recent[height] = {key: value for key, value in block.items() if key != "notable"}
        candidates.extend(block.get("notable", []))
        if state["start_height"] is None:
            state.update(start_height=height, start_utc=block["time_utc"])
        state.update(last_height=height, last_hash=block["hash"], last_utc=block["time_utc"])
        state["blocks_scanned"] += 1
    if changed:
        state["hourly"] = sorted(hourly.values(), key=lambda b: b["hour_utc"])[-720:]
        state["recent_blocks"] = sorted(recent.values(), key=lambda b: b["height"])[-24:]
        state["top_migrations"] = merge_top_migrations(state["top_migrations"], candidates)
        state["summary"] = _summary(state["hourly"])
        state["generated_utc"] = _iso(datetime.now(UTC))
        # Keep the full 720 buckets when they fit; very large counter values
        # can increase the JSON size, so expire the oldest buckets if needed.
        state["first_retained_utc"] = state["hourly"][0]["hour_utc"] if state["hourly"] else None
        while len(encode_migration(state)) > MAX_BYTES and len(state["hourly"]) > 1:
            state["hourly"].pop(0)
            state["first_retained_utc"] = state["hourly"][0]["hour_utc"]
            state["summary"] = _summary(state["hourly"])
    state["first_retained_utc"] = state["hourly"][0]["hour_utc"] if state["hourly"] else None
    return state


def encode_migration(state):
    return (json.dumps(state, ensure_ascii=False, allow_nan=False, separators=(",", ":")) + "\n").encode()


def read_migration_state(data):
    if len(data) > MAX_BYTES:
        raise ValueError("Oversized migration artifact")
    payload = json.loads(data)
    # Legacy seeds have no retained coverage or individual output amounts.
    # Preserve the published transaction totals without inventing output values.
    if isinstance(payload, dict) and "first_retained_utc" not in payload:
        hourly = payload.get("hourly", [])
        payload["first_retained_utc"] = hourly[0]["hour_utc"] if hourly else None
        for entry in payload.get("top_migrations", []):
            entry.setdefault("dest_output_btc", None)
    return validate_migration_state(payload)


def validate_migration_state(payload, max_bytes=MAX_BYTES):
    """Reject malformed or non-public data before any publication."""
    try:
        data = encode_migration(payload)
        decoded = data.decode()
        if len(data) > max_bytes or FORBIDDEN.search(decoded) or chr(0x2014) in decoded:
            raise ValueError("Unsafe migration payload")
        if set(payload) != set(build_empty_migration_state()) or payload["schema_version"] != 1:
            raise ValueError("Invalid migration schema")
        if (payload["baseline_snapshot_block"], payload["baseline_exposed_btc"], payload["baseline_circulating_btc"]) != (978177, BASELINE_EXPOSED, 20119256.25) or payload["milestones"] != MILESTONES:
            raise ValueError("Invalid migration baseline")
        def timestamp(value):
            if not isinstance(value, str) or not value.endswith("Z"):
                raise ValueError("Invalid UTC timestamp")
            return datetime.fromisoformat(value)
        def integer(value):
            if type(value) is not int or value < 0:
                raise ValueError("Invalid migration count")
        def digest(value):
            if not isinstance(value, str) or not HASH.fullmatch(value):
                raise ValueError("Invalid migration hash")
        def counters(row):
            for key in COUNTERS:
                if key != "net_sats":
                    integer(row[key])
            if (type(row["net_sats"]) is not int or row["net_sats"] != row["converted_sats"] - row["newly_exposed_sats"]
                    or sum(row[k] for k in COUNTERS[3:6]) != row["converted_sats"]
                    or sum(row[k] for k in COUNTERS[6:8]) != row["newly_exposed_sats"]):
                raise ValueError("Invalid conservation accounting")
        timestamp(payload["generated_utc"])
        integer(payload["blocks_scanned"])
        if payload["blocks_scanned"]:
            for key in ("start_height", "last_height"):
                integer(payload[key])
            digest(payload["last_hash"])
            timestamp(payload["start_utc"])
            timestamp(payload["last_utc"])
            if payload["last_height"] - payload["start_height"] + 1 != payload["blocks_scanned"]:
                raise ValueError("Invalid migration range")
        elif any(payload[key] is not None for key in ("start_height", "start_utc", "last_height", "last_hash", "last_utc")):
            raise ValueError("Invalid empty migration")
        hourly, recent, top = (payload[key] for key in ("hourly", "recent_blocks", "top_migrations"))
        if not all(isinstance(rows, list) for rows in (hourly, recent, top)) or len(hourly) > 720 or len(recent) > 24 or len(top) > 25:
            raise ValueError("Invalid migration history length")
        if payload["first_retained_utc"] != (hourly[0]["hour_utc"] if hourly else None):
            raise ValueError("Invalid retained coverage")
        if any(b["height"] != a["height"] + 1 for a, b in zip(recent, recent[1:])):
            raise ValueError("Non-contiguous recent migration heights")
        for bucket in hourly:
            if set(bucket) != set(COUNTERS) | {"hour_utc", "blocks", "first_height", "last_height"}:
                raise ValueError("Invalid bucket")
            counters(bucket)
            hour = timestamp(bucket["hour_utc"])
            if hour.minute or hour.second or hour.microsecond:
                raise ValueError("Invalid bucket timestamp")
            for key in ("blocks", "first_height", "last_height"):
                integer(bucket[key])
            if not bucket["blocks"] or bucket["first_height"] > bucket["last_height"]:
                raise ValueError("Invalid bucket bounds")
        for block in recent:
            if set(block) != set(COUNTERS) | {"height", "hash", "timestamp", "hour_utc", "time_utc"}:
                raise ValueError("Invalid recent block")
            counters(block)
            integer(block["height"])
            integer(block["timestamp"])
            digest(block["hash"])
            dt = datetime.fromtimestamp(block["timestamp"], UTC)
            if block["time_utc"] != _iso(dt) or block["hour_utc"] != _iso(dt.replace(minute=0, second=0)):
                raise ValueError("Invalid block time")
        for rows, key in ((hourly, "hour_utc"), (recent, "height")):
            values = [row[key] for row in rows]
            if values != sorted(set(values)):
                raise ValueError("Unordered migration history")
        if (len(recent) > payload["blocks_scanned"] or bool(recent) != bool(payload["blocks_scanned"])
                or sum(bucket["blocks"] for bucket in hourly) > payload["blocks_scanned"]
                or bool(hourly) != bool(payload["blocks_scanned"])):
            raise ValueError("Inconsistent migration history")
        if recent and (recent[-1]["height"], recent[-1]["hash"], recent[-1]["time_utc"]) != (payload["last_height"], payload["last_hash"], payload["last_utc"]):
            raise ValueError("Invalid migration tip")
        for entry in top:
            if set(entry) != {"txid", "block_height", "block_hash", "block_time_utc", "amount_btc", "source_type",
                              "dest_address", "dest_script_type", "dest_verified_fresh", "dest_output_btc", "tx_url", "block_url"}:
                raise ValueError("Invalid notable migration")
            digest(entry["txid"])
            digest(entry["block_hash"])
            integer(entry["block_height"])
            timestamp(entry["block_time_utc"])
            if (type(entry["amount_btc"]) not in (int, float) or entry["amount_btc"] < 10
                    or (entry["dest_output_btc"] is not None and (type(entry["dest_output_btc"]) not in (int, float) or entry["dest_output_btc"] <= 0))
                    or entry["source_type"] not in {"Reused", "Taproot P2TR", "Early P2PK"}
                    or entry["dest_script_type"] not in SAFE_SCRIPTS
                    or entry["dest_verified_fresh"] is not None and entry["dest_verified_fresh"] is not True
                    or not re.fullmatch(r"[A-Za-z0-9]{1,90}", entry["dest_address"])
                    or entry["tx_url"] != f"https://mempool.space/tx/{entry['txid']}"
                    or entry["block_url"] != f"https://mempool.space/block/{entry['block_hash']}"):
                raise ValueError("Invalid notable migration data")
        recent_hashes = {block["height"]: block["hash"] for block in recent}
        if any(entry["block_height"] < payload["start_height"] or entry["block_height"] > payload["last_height"]
               or recent_hashes.get(entry["block_height"], entry["block_hash"]) != entry["block_hash"]
               for entry in top):
            raise ValueError("Noncanonical notable migration")
        if top != merge_top_migrations([], top) or payload["summary"] != _summary(hourly):
            raise ValueError("Invalid migration rollup")
    except (KeyError, TypeError, AttributeError, OverflowError) as exc:
        raise ValueError("Invalid migration payload") from exc
    return payload
