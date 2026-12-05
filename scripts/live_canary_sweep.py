#!/usr/bin/env python3
"""Poll the public canary cohort and publish a bounded hourly heartbeat."""

import argparse
import asyncio
import json
import os
import re
import sys
from collections import Counter
from datetime import UTC, datetime, timedelta
from email.utils import parsedate_to_datetime
from math import isfinite
from pathlib import Path
from tempfile import NamedTemporaryFile

import aiohttp

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.live_heartbeat import (
    FEED_PATH, HEARTBEAT_PATH, ROOT, WATCH_TOTALS, build_atom_feed, build_fallback_heartbeat,
    load_public_watches, read_heartbeat, validate_atom_feed,
)
from backend.recent_pulse import BLOCK_LIMIT
from backend.metrics import CHECKPOINT_PATH, LIVE_URL, empty_checkpoint, merge_site_metrics, validate_checkpoint

MEMPOOL = "https://mempool.space"
BALANCE_URL = "https://blockchain.info/balance"
BLOCKSTREAM = "https://blockstream.info/api"
BLOCKS_URL = BLOCKSTREAM + "/blocks"
PRICES_URL = "https://api.coinbase.com/v2/prices/BTC-USD/spot"
BTC_BATCH_SIZE = 45
ETH_RPC = "https://ethereum.publicnode.com"
ETHERSCAN = "https://etherscan.io"
HASH = re.compile(r"[0-9a-f]{64}")
BTC_STATS = ("balance_sats", "total_received_sats", "total_sent_sats", "n_tx")


def iso(value):
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def utc_time(value):
    return iso(datetime.fromtimestamp(value, UTC))


def count(value):
    if type(value) is not int or value < 0:
        raise ValueError("Invalid on-chain counter")
    return value


def quantity(value):
    if not isinstance(value, str) or not re.fullmatch(r"0x[0-9a-fA-F]+", value):
        raise ValueError("Invalid Ethereum RPC quantity")
    return int(value, 16)


def block_hash(value):
    if not isinstance(value, str) or not HASH.fullmatch(value):
        raise ValueError("Invalid Bitcoin hash")
    return value


class PublicChainClient:
    def __init__(self, session, concurrency=3):
        self.session = session
        self.semaphore = asyncio.Semaphore(concurrency)
        self.tx_semaphore = asyncio.Semaphore(2)

    async def request(self, method, url, **kwargs):
        last_error = None
        for attempt in range(5):
            delay = 2 ** attempt
            try:
                async with self.semaphore:
                    async with self.session.request(method, url, allow_redirects=False, **kwargs) as response:
                        status = response.status
                        if status == 200:
                            return await response.json()
                        if status != 429 and not 500 <= status <= 599:
                            raise RuntimeError(f"Chain provider returned HTTP {status}")
                        last_error = RuntimeError(f"Chain provider still returned HTTP {status} after retries")
                        retry_after = response.headers.get("Retry-After", "")
                        if retry_after.isdecimal():
                            delay = max(delay, int(retry_after))
                        elif retry_after:
                            try:
                                retry_at = parsedate_to_datetime(retry_after)
                                delay = max(delay, (retry_at - datetime.now(UTC)).total_seconds())
                            except (ValueError, TypeError, OverflowError):
                                pass
            except (TimeoutError, asyncio.TimeoutError, aiohttp.ClientError) as error:
                last_error = error
            if attempt < 4:
                await asyncio.sleep(delay)
        raise last_error or RuntimeError("Chain provider request failed after retries")

    async def btc_usd(self):
        try:
            data = await self.request("GET", PRICES_URL)
            price = float(data["data"]["amount"])
            if isfinite(price) and price > 0:
                return price
        except (aiohttp.ClientError, OSError, RuntimeError, ValueError, TypeError, KeyError, OverflowError):
            pass
        return None

    async def blocks(self):
        rows = await self.request("GET", BLOCKS_URL)
        if not rows:
            raise ValueError("Empty Bitcoin block window")
        by_height = {count(row["height"]): row for row in rows}
        if len(by_height) < BLOCK_LIMIT:
            more = await self.request("GET", f"{BLOCKS_URL}/{min(by_height) - 1}")
            by_height.update({count(row["height"]): row for row in more})
        tip = max(by_height)
        blocks = []
        for height in range(tip - BLOCK_LIMIT + 1, tip + 1):
            row = by_height[height]
            digest = block_hash(row["id"])
            timestamp = count(row["timestamp"])
            median_fee = (row.get("extras") or {}).get("medianFee")
            blocks.append(dict(
                height=height, hash=digest, block_url=f"{MEMPOOL}/block/{digest}", timestamp=timestamp,
                time_utc=utc_time(timestamp), tx_count=count(row["tx_count"]), size_mb=count(row["size"]) / 1_000_000,
                median_fee_sat_vb=round(float(median_fee), 2) if median_fee is not None else None, activations=0,
            ))
        return blocks

    async def btc_addresses(self, addresses):
        totals = {}
        for offset in range(0, len(addresses), BTC_BATCH_SIZE):
            if offset:
                await asyncio.sleep(0.5)
            batch = addresses[offset:offset + BTC_BATCH_SIZE]
            rows = await self.request("GET", BALANCE_URL, params={"active": "|".join(batch)})
            if not isinstance(rows, dict) or rows.keys() != set(batch):
                raise ValueError("Incomplete or unexpected Bitcoin balance batch")
            for address, row in rows.items():
                balance = count(row["final_balance"])
                received = count(row["total_received"])
                totals[address] = dict(
                    balance_sats=balance, total_received_sats=received,
                    total_sent_sats=count(received - balance), n_tx=count(row["n_tx"]),
                )
        return totals

    async def ethereum(self, addresses):
        calls = [dict(jsonrpc="2.0", id=0, method="eth_blockNumber", params=[])]
        for address in addresses:
            for method in ("eth_getTransactionCount", "eth_getBalance"):
                calls.append(dict(jsonrpc="2.0", id=len(calls), method=method, params=[address, "latest"]))
        rows = await self.request("POST", ETH_RPC, json=calls)
        results = {row["id"]: quantity(row["result"]) for row in rows}
        if len(rows) != len(calls) or results.keys() != set(range(len(calls))):
            raise ValueError("Incomplete Ethereum RPC batch")
        return results[0], {
            address: dict(nonce=results[index], balance_wei=results[index + 1])
            for index, address in zip(range(1, len(calls), 2), addresses)
        }

    async def outgoing(self, watch, *, confirmed_only=False, after_height=None, pending_ids=()):
        url = f"{BLOCKSTREAM}/address/{watch['address']}/txs"
        outgoing = []
        cursor = None
        while True:
            async with self.tx_semaphore:
                rows = await self.request("GET", url if cursor is None else f"{url}/chain/{cursor}")
            confirmed = [tx for tx in rows if tx["status"]["confirmed"]]
            for tx in confirmed if confirmed_only else rows:
                status = tx["status"]
                if (after_height is not None and status["confirmed"]
                        and status["block_height"] <= after_height and tx["txid"] not in pending_ids):
                    continue
                move = btc_move(watch, tx)
                if move:
                    outgoing.append(move)
            if confirmed_only and outgoing:
                return [max(outgoing, key=lambda move: move["block_height"])]
            if len(confirmed) < 25:
                return outgoing
            oldest = confirmed[-1]
            if after_height is not None and oldest["status"]["block_height"] <= after_height:
                return outgoing
            next_cursor = block_hash(oldest["txid"])
            if next_cursor == cursor:
                raise ValueError("Repeated Bitcoin transaction page")
            cursor = next_cursor


def btc_move(watch, tx):
    address = watch["address"]
    inputs = [prevout for vin in tx["vin"] if (prevout := vin.get("prevout"))
              and prevout.get("scriptpubkey_address") == address]
    if not inputs:
        return None
    txid = block_hash(tx["txid"])
    status = tx["status"]
    confirmed = status["confirmed"]
    height = count(status["block_height"]) if confirmed else None
    digest = block_hash(status["block_hash"]) if confirmed else None
    return dict(
        watch, txid=txid, tx_url=f"{MEMPOOL}/tx/{txid}",
        address_url=f"{MEMPOOL}/address/{address}", block_height=height,
        block_url=f"{MEMPOOL}/block/{digest}" if digest else None,
        block_time_utc=utc_time(count(status["block_time"])) if confirmed else None,
        amount_btc=sum(count(prevout["value"]) for prevout in inputs) / 100_000_000,
        note=("Confirmed outgoing spend. Amount is the value of watched inputs."
              if confirmed else "Unconfirmed outgoing spend. Amount is the value of watched inputs."),
    )


def activated(watch, before, current):
    if watch["chain"] == "BTC":
        # Legacy output counts and satoshi totals are not comparable.
        return (current["balance_sats"] < before["balance_sats"]
                or any(key in before and key in current and current[key] > before[key]
                       for key in ("total_sent_sats", "spent_txo_count")))
    return current["nonce"] > before["nonce"] or current["balance_wei"] < before["balance_wei"]


def observations(watches, stats):
    fields = {"BTC": BTC_STATS, "ETH": ("nonce", "balance_wei")}
    return {
        watch["address"]: {key: stats[watch["address"]][key] for key in fields[watch["chain"]]}
        for watch in watches
    }


def rolling_hourly(previous, sweep, now):
    hour = now.replace(minute=0, second=0, microsecond=0)
    first_hour = hour - timedelta(hours=23)
    buckets = {}
    for entry in (*previous, sweep):
        key = entry["hour_utc"]
        if first_hour <= datetime.fromisoformat(key) <= hour:
            if (key not in buckets or datetime.fromisoformat(entry["checked_at_utc"])
                    >= datetime.fromisoformat(buckets[key]["checked_at_utc"])):
                buckets[key] = entry
    return sorted(buckets.values(), key=lambda entry: entry["hour_utc"])[-24:]


def rolling_moves(previous, now):
    cutoff = now - timedelta(hours=24)
    return [
        move for move in previous if cutoff <= datetime.fromisoformat(move["observed_at_utc"]) <= now
    ]


def make_heartbeat(previous, blocks, eth_tip, stats, baseline_at, moves, verified, now):
    checked_at = iso(now)
    hour = now.replace(minute=0, second=0, microsecond=0)
    activations = Counter(move["block_height"] for move in moves if move["chain"] == "BTC")
    blocks = [dict(block, activations=activations[block["height"]]) for block in blocks]
    for_bucket = sum(datetime.fromisoformat(move["observed_at_utc"]) >= hour for move in moves)
    sweep = dict(
        hour_utc=iso(hour), checked_at_utc=checked_at, btc_tip=blocks[-1]["height"], eth_tip=eth_tip,
        watches_total=len(stats), watches_checked=len(stats), btc_checked=WATCH_TOTALS["BTC"],
        eth_checked=WATCH_TOTALS["ETH"], new_activations=for_bucket,
    )
    return dict(
        build_fallback_heartbeat(), source="live_sweep", generated_utc=checked_at, baseline_at_utc=baseline_at,
        btc_tip_height=sweep["btc_tip"], eth_tip_block=eth_tip, watch_state=stats,
        hourly=rolling_hourly(previous["hourly"], sweep, now), blocks=blocks,
        new_activations_24h=len(moves), activated_moves=moves, recent_verified_moves=verified,
    )


def verified_priority(watch):
    return {"6A": 0, "6B": 1}.get(watch["tier"], 2)


async def verified_moves(client, watches, stats):
    spent = [watch for watch in watches if stats[watch["address"]]["total_sent_sats"] > 0]
    candidates = sorted(spent, key=verified_priority)[:6]
    groups = await asyncio.gather(*(client.outgoing(watch, confirmed_only=True) for watch in candidates))
    return [move for group in groups for move in group]


async def detect_moves(client, watches, before, current, previous_moves, btc_tip, eth_tip, now):
    moves = {move["id"]: move for move in previous_moves}
    changed = [watch for watch in watches if activated(watch, before[watch["address"]], current[watch["address"]])]
    pending = {}
    for move in previous_moves:
        if move["chain"] == "BTC" and move.get("txid") and move.get("block_height") is None:
            pending.setdefault(move["address"], set()).add(move["txid"])
    candidates = [watch for watch in watches
                  if watch["chain"] == "BTC" and (watch in changed or watch["address"] in pending)]
    btc = {watch["address"]: watch for watch in sorted(candidates, key=verified_priority)[:6]}
    groups = await asyncio.gather(*(
        client.outgoing(watch, after_height=btc_tip, pending_ids=pending.get(address, ()))
        for address, watch in btc.items()
    ))
    spends = dict(zip(btc, groups))
    known = {(move["address"], move["txid"]): key for key, move in moves.items() if move.get("txid")}
    for address, transactions in spends.items():
        for tx in transactions:
            key = known.get((address, tx["txid"]))
            if key and tx["block_height"] is not None:
                moves[key] = dict(moves[key], **tx)

    observed = iso(now)
    for watch in changed:
        address = watch["address"]
        if watch["chain"] == "BTC":
            transactions = spends.get(address, [])
            tx = next((candidate for candidate in transactions if (address, candidate["txid"]) not in known), None)
            sent_increased = ("total_sent_sats" in before[address]
                              and current[address]["total_sent_sats"] > before[address]["total_sent_sats"])
            if address in spends and tx is None and sent_increased:
                # The address index can catch up after the block tip was polled.
                recent = await client.outgoing(watch, confirmed_only=True)
                tx = next((candidate for candidate in recent if (address, candidate["txid"]) not in known), None)
            detail = tx or dict(
                address_url=f"{MEMPOOL}/address/{address}", block_height=None,
                note="Bitcoin counters changed. An outgoing transaction could not yet be matched.",
            )
        else:
            delta_wei = before[address]["balance_wei"] - current[address]["balance_wei"]
            detail = dict(
                address_url=f"{ETHERSCAN}/address/{address}", block_height=eth_tip,
                block_url=f"{ETHERSCAN}/block/{eth_tip}", delta_eth=delta_wei / 10**18,
                nonce=current[address]["nonce"],
                note="Ethereum nonce or balance changed. The block link shows the observed tip.",
            )
        key = f"{watch['chain']}:{address}:{observed}"
        moves[key] = dict(watch, **detail, id=key, observed_at_utc=observed)
    return sorted(moves.values(), key=lambda move: datetime.fromisoformat(move["observed_at_utc"]), reverse=True)


def encode(payload):
    return (json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(",", ":")) + "\n").encode("utf-8")


def atomic_write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    with NamedTemporaryFile(dir=path.parent, prefix=f".{path.name}.", delete=False) as handle:
        temporary = Path(handle.name)
        try:
            handle.write(data)
            handle.close()
            temporary.chmod(0o644)
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)


async def checkpoint_metrics(path):
    try:
        async with aiohttp.ClientSession(
            timeout=aiohttp.ClientTimeout(total=8), cookie_jar=aiohttp.DummyCookieJar(),
            skip_auto_headers={"User-Agent"},
        ) as session:
            async with session.get(LIVE_URL, allow_redirects=False) as response:
                if response.status != 200:
                    return
                live = await response.json()
        previous = json.loads(path.read_bytes()) if path.exists() else empty_checkpoint()
        merged = merge_site_metrics(previous, live)
        validate_checkpoint(merged)
        atomic_write(path, encode(merged))
    except (aiohttp.ClientError, TimeoutError, OSError, ValueError, TypeError, KeyError):
        # Never print request payloads or make analytics a canary sweep dependency.
        print("Site metrics checkpoint unavailable; keeping previous totals.")


async def run_sweep(bundle_dir=ROOT / "bundle_data", heartbeat_path=HEARTBEAT_PATH, *, init_baseline=False, now=None, feed_path=None):
    watches = load_public_watches(bundle_dir)
    btc = [watch for watch in watches if watch["chain"] == "BTC"]
    eth = [watch["address"] for watch in watches if watch["chain"] == "ETH"]
    baseline_path = Path(bundle_dir) / "live_watch_baseline.json"
    heartbeat_path = Path(heartbeat_path)
    feed_path = Path(feed_path) if feed_path is not None else (
        FEED_PATH if heartbeat_path == HEARTBEAT_PATH else heartbeat_path.with_name("feed.xml")
    )
    previous = build_fallback_heartbeat()
    if not init_baseline:
        baseline = json.loads(baseline_path.read_bytes())
        if baseline["watches"].keys() != {watch["address"] for watch in watches}:
            raise ValueError("Baseline does not match the public watch allowlist")
        if heartbeat_path.exists():
            previous = read_heartbeat(heartbeat_path.read_bytes(), watches)
        if previous["baseline_at_utc"] != baseline["baseline_at_utc"]:
            previous = build_fallback_heartbeat()

    async with aiohttp.ClientSession(
        timeout=aiohttp.ClientTimeout(total=18), cookie_jar=aiohttp.DummyCookieJar(), skip_auto_headers={"User-Agent"},
    ) as session:
        client = PublicChainClient(session)
        async with asyncio.TaskGroup() as tasks:
            btc_blocks = tasks.create_task(client.blocks())
            btc_price = tasks.create_task(client.btc_usd())
            eth_state = tasks.create_task(client.ethereum(eth))
            btc_stats = tasks.create_task(client.btc_addresses([watch["address"] for watch in btc]))
        blocks, (eth_tip, eth_stats) = btc_blocks.result(), eth_state.result()
        stats = btc_stats.result() | eth_stats
        latest = observations(watches, stats)
        now = now or datetime.now(UTC)
        if init_baseline:
            baseline = dict(baseline_at_utc=iso(now), btc_tip_height=blocks[-1]["height"],
                            eth_tip_block=eth_tip, watches=latest)
            moves, verified = [], await verified_moves(client, btc, stats)
        else:
            moves = await detect_moves(
                client, watches, previous.get("watch_state", baseline["watches"]), latest,
                rolling_moves(previous["activated_moves"], now),
                previous["btc_tip_height"] if "watch_state" in previous else baseline["btc_tip_height"], eth_tip, now,
            )
            verified = previous["recent_verified_moves"]

    heartbeat = make_heartbeat(previous, blocks, eth_tip, latest, baseline["baseline_at_utc"], moves, verified, now)
    heartbeat.update(btc_usd_live=btc_price.result(), btc_usd_source="coinbase")
    serialized = encode(heartbeat)
    read_heartbeat(serialized, watches)
    feed = build_atom_feed(heartbeat)
    if init_baseline:
        atomic_write(baseline_path, encode(baseline))
    atomic_write(heartbeat_path, serialized)
    atomic_write(feed_path, feed)
    # Custom paths are used by offline sweep fixtures; production uses the public checkpoint.
    if heartbeat_path == HEARTBEAT_PATH:
        await checkpoint_metrics(CHECKPOINT_PATH)
    return heartbeat


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--init-baseline", action="store_true", help="Record the initial public on-chain state")
    mode.add_argument("--validate-heartbeat", action="store_true", help="Validate the published artifact offline")
    args = parser.parse_args()
    if args.validate_heartbeat:
        heartbeat = read_heartbeat(HEARTBEAT_PATH.read_bytes(), load_public_watches(ROOT / "bundle_data"))
        feed = FEED_PATH.read_bytes()
        validate_atom_feed(feed)
        if feed != build_atom_feed(heartbeat):
            raise ValueError("Atom feed does not match the public heartbeat")
        validate_checkpoint(json.loads(CHECKPOINT_PATH.read_bytes()))
        print("Validated public heartbeat, Atom feed and site metrics.")
        return
    try:
        heartbeat = asyncio.run(run_sweep(init_baseline=args.init_baseline))
    except FileNotFoundError:
        parser.exit(1, "Missing snapshot or baseline. Initialize with --init-baseline before scheduled sweeps.\n")
    print(f"Checked {heartbeat['watches_total']} public watches. "
          f"{heartbeat['new_activations_24h']} activations in the last 24h.")


if __name__ == "__main__":
    main()
