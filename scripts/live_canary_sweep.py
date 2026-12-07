#!/usr/bin/env python3
"""Poll the public canary cohort and publish a bounded hourly heartbeat."""

import argparse
import asyncio
import json
import os
import re
import sys
from copy import deepcopy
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
    load_public_watches, read_heartbeat, validate_atom_feed, canonical_moves, discard_unclassified_moves,
    fit_heartbeat_budget, is_alert_eligible_move, move_key,
)
from backend.recent_pulse import BLOCK_LIMIT
from backend.wakeup_scanner import (BTC_RPC_URL, MAX_RESPONSE_BYTES, FLAGGED, FETCH_ERRORS, corroborated_key_path, fetch_tx_witness_info,
                                    load_full_public_btc_watches, parse_taproot_witness, scan_new_blocks)
from backend.migration_tracker import (
    MIGRATION_PATH, BoundedSpent, apply_block_migrations, encode_migration,
    load_exposed_address_map, read_migration_state, validate_migration_state,
)
from backend.metrics import CHECKPOINT_PATH, LIVE_URL, empty_checkpoint, merge_site_metrics, validate_checkpoint

MEMPOOL = "https://mempool.space"
BALANCE_URL = "https://blockchain.info/balance"
BLOCKSTREAM = "https://blockstream.info/api"
BLOCKS_URL = MEMPOOL + "/api/v1/blocks"
SCAN_LIMIT = 18
PRICES_URL = "https://api.coinbase.com/v2/prices/BTC-USD/spot"
BTC_BATCH_SIZE = 45
ETH_RPC = "https://ethereum.publicnode.com"
ETH_RPC_OPERATORS = (("publicnode", (ETH_RPC, "https://ethereum-rpc.publicnode.com")),
                     ("drpc", ("https://eth.drpc.org",)), ("meowrpc", ("https://eth.meowrpc.com",)))
ETH_RPC_PROVIDERS = ETH_RPC_OPERATORS
ETH_CONTRACT_WATCHES = {"0x00000000219ab540356cbb839cbe05303d7705fa"}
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
        self.price_source = "coinbase"
        self.eth_operator = None
        self.eth_block_hash = None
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
                            delay = max(delay, int(retry_after.lstrip("0") or "0") if len(retry_after.lstrip("0")) <= 2 else 30)
                        elif retry_after:
                            try:
                                retry_at = parsedate_to_datetime(retry_after)
                                delay = max(delay, (retry_at - datetime.now(UTC)).total_seconds())
                            except (ValueError, TypeError, OverflowError):
                                pass
            except (TimeoutError, asyncio.TimeoutError, aiohttp.ClientError) as error:
                last_error = error
            if attempt < 4:
                await asyncio.sleep(min(delay, 30))
        raise last_error or RuntimeError("Chain provider request failed after retries")

    async def _btc_rpc(self, payload, *, timeout=12):
        async with self.semaphore:
            async with self.session.post(
                BTC_RPC_URL, json=payload, allow_redirects=False,
                timeout=aiohttp.ClientTimeout(total=timeout),
                headers={"Accept-Encoding": "gzip"},
            ) as response:
                if response.status != 200:
                    raise ValueError(f"Bitcoin RPC status {response.status}")
                body = bytearray()
                async for chunk in response.content.iter_chunked(65536):
                    if len(body) + len(chunk) > MAX_RESPONSE_BYTES:
                        raise ValueError("Oversized Bitcoin RPC response")
                    body.extend(chunk)
        return json.loads(body)

    @staticmethod
    def _rpc_call(method, params, request_id=0):
        return dict(jsonrpc="2.0", id=request_id, method=method, params=params)

    async def _rpc_tip(self):
        row = await self._btc_rpc(self._rpc_call("getblockcount", []))
        if row.get("error"):
            raise ValueError("Bitcoin RPC tip error")
        return count(row["result"])

    async def _rpc_batch(self, method, params):
        calls = [self._rpc_call(method, args, i) for i, args in enumerate(params)]
        rows = await self._btc_rpc(calls)
        if not isinstance(rows, list) or len(rows) != len(calls):
            raise ValueError("Incomplete Bitcoin RPC batch")
        results = {}
        for row in rows:
            index = count(row["id"])
            if index >= len(calls) or index in results or row.get("error"):
                raise ValueError("Invalid Bitcoin RPC batch")
            results[index] = row["result"]
        return [results[i] for i in range(len(calls))]

    async def tip_height(self):
        for url, plain in (
            (MEMPOOL + "/api/blocks/tip/height", True),
            (BLOCKSTREAM + "/blocks/tip/height", True),
            ("https://blockchain.info/latestblock", False),
        ):
            try:
                async with self.session.request(
                    "GET", url, allow_redirects=False, timeout=aiohttp.ClientTimeout(total=4),
                ) as response:
                    if response.status != 200:
                        continue
                    if plain:
                        return count(int((await response.text()).strip()))
                    return count((await response.json())["height"])
            except FETCH_ERRORS:
                continue
        try:
            return await self._rpc_tip()
        except FETCH_ERRORS:
            raise ValueError("Bitcoin tip unavailable")

    async def btc_usd(self):
        try:
            data = await asyncio.wait_for(self.request("GET", PRICES_URL), timeout=6)
            price = float(data["data"]["amount"])
            if isfinite(price) and price > 0:
                self.price_source = "coinbase"
                return price
        except (aiohttp.ClientError, OSError, RuntimeError, ValueError, TypeError, KeyError, OverflowError):
            pass
        try:
            data = await asyncio.wait_for(self.request("GET", MEMPOOL + "/api/v1/prices"), timeout=6)
            price = float(data["USD"])
            if isfinite(price) and price > 0:
                self.price_source = "mempool.space"
                return price
        except FETCH_ERRORS:
            pass
        return None

    async def blocks(self, *, end_height=None):
        for url in (BLOCKS_URL, BLOCKSTREAM + "/blocks"):
            try:
                return await asyncio.wait_for(self._blocks(url if end_height is None else f"{url}/{end_height}",
                                                          end_height=end_height), timeout=12)
            except FETCH_ERRORS:
                continue
        try:
            return await asyncio.wait_for(self._blocks_rpc(end_height=end_height), timeout=15)
        except FETCH_ERRORS:
            raise ValueError("Bitcoin block window unavailable")

    async def _blocks_rpc(self, *, end_height=None):
        tip = count(end_height) if end_height is not None else await self._rpc_tip()
        if tip < SCAN_LIMIT - 1:
            raise ValueError("Incomplete Bitcoin RPC window")
        heights = list(range(tip - SCAN_LIMIT + 1, tip + 1))

        def metadata(height, digest, timestamp, txs, size, fee):
            digest = block_hash(digest)
            timestamp = count(timestamp)
            return dict(height=height, hash=digest, block_url=f"{MEMPOOL}/block/{digest}",
                        timestamp=timestamp, time_utc=utc_time(timestamp), tx_count=count(txs),
                        size_mb=size, median_fee_sat_vb=fee, activations=0, wakeups=0)

        try:
            fields = ["height", "blockhash", "time", "txs", "total_size", "feerate_percentiles"]
            rows = await self._rpc_batch("getblockstats", [[height, fields] for height in heights])
            blocks = []
            for height, row in zip(heights, rows):
                if count(row["height"]) != height:
                    raise ValueError("Unexpected Bitcoin RPC block height")
                pcts = row.get("feerate_percentiles")
                fee = None
                if isinstance(pcts, list) and len(pcts) >= 3 and pcts[2] is not None:
                    try:
                        value = float(pcts[2])
                        if isfinite(value):
                            fee = round(value, 2)
                    except (ValueError, TypeError, OverflowError):
                        pass
                blocks.append(metadata(height, row["blockhash"], row["time"], row["txs"],
                                       count(row["total_size"]) / 1_000_000, fee))
            if len({row["hash"] for row in blocks}) != len(heights):
                raise ValueError("Duplicate Bitcoin RPC block hash")
            return blocks
        except FETCH_ERRORS:
            pass

        hashes = [block_hash(digest) for digest in
                  await self._rpc_batch("getblockhash", [[height] for height in heights])]
        if len(set(hashes)) != len(heights):
            raise ValueError("Duplicate Bitcoin RPC block hash")
        headers = await self._rpc_batch("getblockheader", [[digest, True] for digest in hashes])
        blocks = []
        for i, (height, digest, header) in enumerate(zip(heights, hashes, headers)):
            if (count(header["height"]) != height or header["hash"] != digest
                    or (i and header.get("previousblockhash", hashes[i - 1]) != hashes[i - 1])):
                raise ValueError("Discontinuous Bitcoin RPC headers")
            blocks.append(metadata(height, digest, header["time"], header["nTx"], 0.0, None))
        return blocks

    async def _blocks(self, url, *, end_height=None):
        rows = await self.request("GET", url)
        if not rows:
            raise ValueError("Empty Bitcoin block window")
        by_height = {count(row["height"]): row for row in rows}
        if len(by_height) < SCAN_LIMIT:
            base = url if end_height is None else url.rsplit("/", 1)[0]
            more = await self.request("GET", f"{base}/{min(by_height) - 1}")
            by_height.update({count(row["height"]): row for row in more})
        tip = max(by_height)
        if end_height is not None and tip != end_height:
            raise ValueError("Unexpected historical block window")
        blocks = []
        for height in range(tip - SCAN_LIMIT + 1, tip + 1):
            row = by_height[height]
            digest = block_hash(row["id"])
            timestamp = count(row["timestamp"])
            median_fee = (row.get("extras") or {}).get("medianFee")
            blocks.append(dict(
                height=height, hash=digest, block_url=f"{MEMPOOL}/block/{digest}", timestamp=timestamp,
                time_utc=utc_time(timestamp), tx_count=count(row["tx_count"]), size_mb=count(row["size"]) / 1_000_000,
                median_fee_sat_vb=round(float(median_fee), 2) if median_fee is not None else None, activations=0, wakeups=0,
            ))
        return blocks

    async def btc_addresses(self, addresses):
        totals = {}
        for offset in range(0, len(addresses), BTC_BATCH_SIZE):
            if offset:
                await asyncio.sleep(0.5)
            batch = addresses[offset:offset + BTC_BATCH_SIZE]
            rows = await asyncio.wait_for(
                self.request("GET", BALANCE_URL, params={"active": "|".join(batch)}), timeout=12)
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

    async def btc_address_spent(self, address):
        for url in (f"{MEMPOOL}/api/address/{address}", f"{BLOCKSTREAM}/address/{address}"):
            try:
                row = await asyncio.wait_for(self.request("GET", url), timeout=12)
                stats = [row[key] for key in ("chain_stats", "mempool_stats")]
                return tuple(sum(count(stat[key]) for stat in stats)
                             for key in ("spent_txo_count", "spent_txo_sum"))
            except FETCH_ERRORS:
                continue
        return None

    async def _ethereum_at_block(self, provider, addresses):
        call = dict(jsonrpc="2.0", id=0, method="eth_getBlockByNumber", params=["finalized", False])
        row = await self.request("POST", provider, json=call)
        block = row["result"]
        tip = quantity(block["number"])
        digest = block["hash"]
        if not isinstance(digest, str) or not re.fullmatch(r"0x[0-9a-fA-F]{64}", digest):
            raise ValueError("Invalid Ethereum block hash")
        calls = []
        for address in addresses:
            for method in ("eth_getTransactionCount", "eth_getBalance"):
                calls.append(dict(jsonrpc="2.0", id=len(calls), method=method, params=[address, hex(tip)]))
        if not calls:
            return tip, digest, {}
        rows = await self.request("POST", provider, json=calls)
        results = {row["id"]: quantity(row["result"]) for row in rows}
        if len(rows) != len(calls) or results.keys() != set(range(len(calls))):
            raise ValueError("Incomplete Ethereum RPC batch")
        return tip, digest, {
            address: dict(nonce=results[index], balance_wei=results[index + 1])
            for index, address in zip(range(0, len(calls), 2), addresses)
        }

    async def ethereum(self, addresses):
        self.eth_operator = self.eth_block_hash = None
        for operator, providers in ETH_RPC_OPERATORS:
            for provider in providers:
                try:
                    tip, digest, stats = await self._ethereum_at_block(provider, addresses)
                    self.eth_operator, self.eth_block_hash = operator, digest
                    return tip, stats
                except FETCH_ERRORS:
                    continue
        raise ValueError("Ethereum RPC providers unavailable")

    async def confirm_eth_change(self, watch, before, current, eth_tip, primary_operator,
                                 *, block_hash=None, previous_eth_tip=None):
        if primary_operator is None:
            return False
        address = watch["address"]
        block_hash = block_hash or self.eth_block_hash
        for operator, providers in ETH_RPC_OPERATORS:
            if operator == primary_operator:
                continue
            for provider in providers:
                try:
                    # Verify the independent operator has finalized the exact height.
                    tip, _, _ = await self._ethereum_at_block(provider, [])
                    if tip < eth_tip:
                        continue
                    if block_hash:
                        row = await self.request("POST", provider, json=dict(
                            jsonrpc="2.0", id=0, method="eth_getBlockByNumber", params=[hex(eth_tip), False]))
                        block = row["result"]
                        if quantity(block["number"]) != eth_tip or block["hash"].lower() != block_hash.lower():
                            continue

                    async def account_at(tag):
                        calls = [dict(jsonrpc="2.0", id=i, method=method, params=[address, tag])
                                 for i, method in enumerate(("eth_getTransactionCount", "eth_getBalance"))]
                        return await self.request("POST", provider, json=calls)

                    rows = await account_at(block_hash or hex(eth_tip))
                    # Some RPC implementations only accept a block number. The
                    # canonical hash at that height was checked above.
                    errors = [row.get("error") or {} for row in (rows if isinstance(rows, list) else [rows])]
                    if block_hash and any(error.get("code") == -32602
                                          or any(term in str(error.get("message", "")).lower()
                                                 for term in ("unsupported", "not supported", "invalid block"))
                                          for error in errors):
                        rows = await account_at(hex(eth_tip))
                    results = {row["id"]: quantity(row["result"]) for row in rows}
                    if len(rows) != 2 or results.keys() != {0, 1}:
                        continue
                    if results[0] != current["nonce"] or results[1] != current["balance_wei"]:
                        continue
                    if address.lower() in ETH_CONTRACT_WATCHES and current["balance_wei"] < before["balance_wei"]:
                        if previous_eth_tip is not None:
                            row = await self.request("POST", provider, json=dict(
                                jsonrpc="2.0", id=0, method="eth_getBalance", params=[address, hex(previous_eth_tip)]))
                            second_before = quantity(row["result"])
                            if second_before != before["balance_wei"] or results[1] >= second_before:
                                continue
                        return True
                    if current["nonce"] > before["nonce"]:
                        return True
                except FETCH_ERRORS:
                    continue
        return False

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


def _is_taproot_script_path_spend(tx, address):
    matched = [vin for vin in tx.get("vin", [])
               if (vin.get("prevout") or {}).get("scriptpubkey_address") == address]
    if not matched:
        return False
    return all((parse_taproot_witness(vin.get("witness")) or {}).get("has_control_block")
               for vin in matched)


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
    script_path = watch.get("tier") == "6A" and _is_taproot_script_path_spend(tx, address)
    if script_path:
        note = ("Confirmed Taproot script-path spend (expected vault rules; low concern)."
                if confirmed else "Unconfirmed Taproot script-path spend (expected vault rules; low concern).")
    else:
        note = ("Confirmed outgoing spend. Amount is the value of watched inputs."
                if confirmed else "Unconfirmed outgoing spend. Amount is the value of watched inputs.")
    return dict(
        watch, txid=txid, tx_url=f"{MEMPOOL}/tx/{txid}",
        address_url=f"{MEMPOOL}/address/{address}", block_height=height,
        block_url=f"{MEMPOOL}/block/{digest}" if digest else None,
        block_time_utc=utc_time(count(status["block_time"])) if confirmed else None,
        amount_btc=sum(count(prevout["value"]) for prevout in inputs) / 100_000_000,
        note=note,
    )


def activated(watch, before, current):
    if watch["chain"] == "BTC":
        # Legacy output counts and satoshi totals are not comparable.
        if any(key in before and key in current and current[key] > before[key]
               for key in ("total_sent_sats", "spent_txo_count")):
            return True
        # Incoming mempool transactions can disappear without an outgoing spend.
        return (not ("total_sent_sats" in before and "total_sent_sats" in current)
                and current["balance_sats"] < before["balance_sats"])
    return (current["nonce"] > before["nonce"]
            or (watch.get("address", "").lower() in ETH_CONTRACT_WATCHES
                and current["balance_wei"] < before["balance_wei"]))


def monotonic_watch_state(watches, before, current):
    latest = dict(current)
    for watch in watches:
        address = watch["address"]
        if address not in before or address not in current:
            continue
        old, new = before[address], current[address]
        if watch["chain"] == "BTC":
            if ("total_sent_sats" in old and "total_sent_sats" in new
                    and new["total_sent_sats"] < old["total_sent_sats"]):
                # Retain a coherent observation, not a fabricated received total.
                # The heartbeat requires received == balance + sent.
                latest[address] = dict(old)
        else:
            latest[address] = dict(old) if new["nonce"] < old["nonce"] else dict(new)
    return latest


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
    def movement_time(move):
        if move.get("chain") == "BTC" and move.get("block_time_utc"):
            try:
                block_time = datetime.fromisoformat(move["block_time_utc"])
                if block_time.tzinfo is not None:
                    return block_time
            except (ValueError, TypeError):
                pass
        return datetime.fromisoformat(move["observed_at_utc"])

    return [
        move for move in previous if cutoff <= movement_time(move) <= now
        and not (move["chain"] == "BTC" and (not move.get("txid") or move.get("block_height") is None
                or (move.get("tier") == "6A" and "Taproot script-path spend" in move.get("note", ""))))
    ]


def make_heartbeat(previous, blocks, eth_tip, stats, baseline_at, moves, verified, now, *, btc_ok=True, eth_ok=True):
    moves = canonical_moves(moves, blocks)
    checked_at = iso(now)
    hour = now.replace(minute=0, second=0, microsecond=0)
    wakeup_by_key = {move_key(wake): wake for wake in previous["recent_wakeups"]}
    for_bucket = sum(datetime.fromisoformat(move["observed_at_utc"]) >= hour
                     and is_alert_eligible_move(move, wakeup_by_key) for move in moves)
    sweep = dict(
        hour_utc=iso(hour), checked_at_utc=checked_at, btc_tip=blocks[-1]["height"], eth_tip=eth_tip,
        watches_total=len(stats), watches_checked=sum(WATCH_TOTALS[c] for c, ok in (("BTC", btc_ok), ("ETH", eth_ok)) if ok),
        btc_checked=WATCH_TOTALS["BTC"] if btc_ok else 0,
        eth_checked=WATCH_TOTALS["ETH"] if eth_ok else 0, new_activations=for_bucket,
    )
    return fit_heartbeat_budget(dict(
        previous, source="live_sweep", generated_utc=checked_at, baseline_at_utc=baseline_at,
        btc_tip_height=sweep["btc_tip"], eth_tip_block=eth_tip, watch_state=stats,
        hourly=rolling_hourly(previous["hourly"], sweep, now), blocks=blocks,
        new_activations_24h=len(moves), activated_moves=moves, recent_verified_moves=verified,
    ))


def verified_priority(watch):
    return {"6A": 0, "6B": 1}.get(watch["tier"], 2)


async def verified_moves(client, watches, stats):
    spent = [watch for watch in watches if stats[watch["address"]]["total_sent_sats"] > 0]
    candidates = sorted(spent, key=verified_priority)[:6]
    groups = await asyncio.gather(*(client.outgoing(watch, confirmed_only=True) for watch in candidates))
    return [move for group in groups for move in group]


async def detect_moves(client, watches, before, current, previous_moves, btc_tip, eth_tip, now,
                       *, previous_eth_tip=None, retry_addresses=None, previous_verified=()):
    moves = {move["id"]: move for move in previous_moves
             if not (move["chain"] == "BTC" and (not move.get("txid") or move.get("block_height") is None
                or (move.get("tier") == "6A" and "Taproot script-path spend" in move.get("note", ""))))}
    changed = [watch for watch in watches if activated(watch, before[watch["address"]], current[watch["address"]])]
    btc = [watch for watch in changed if watch["chain"] == "BTC"]
    cutoff = max(0, btc_tip - 6)
    candidates = sorted(btc, key=verified_priority)[:6]
    groups = await asyncio.gather(*(
        client.outgoing(watch, confirmed_only=True, after_height=cutoff)
        for watch in candidates
    ), return_exceptions=True)
    spends = dict(zip((watch["address"] for watch in candidates), groups))
    known = {(move["address"], move["txid"]) for move in (*moves.values(), *previous_verified) if move.get("txid")}
    observed = iso(now)
    retry_addresses = set() if retry_addresses is None else retry_addresses
    for watch in changed:
        address = watch["address"]
        if watch["chain"] == "BTC":
            transactions = spends.get(address, [])
            if isinstance(transactions, FETCH_ERRORS):
                retry_addresses.add(address)
                continue
            if isinstance(transactions, BaseException):
                raise transactions
            tx = next((tx for tx in transactions if tx.get("txid")
                       and tx.get("block_height") is not None and tx["block_height"] > cutoff
                       and (address, tx["txid"]) not in known
                       and (not tx.get("block_time_utc") or datetime.fromisoformat(tx["block_time_utc"]) >= now - timedelta(hours=24))), None)
            if tx is None:
                retry_addresses.add(address)
                continue
            if watch["tier"] == "6A":
                if "Taproot script-path spend" in tx.get("note", ""):
                    continue
                witness = await fetch_tx_witness_info(client.session, tx["txid"], address,
                                                      expected_block_hash=(tx.get("block_url") or "").rsplit("/", 1)[-1] or None)
                if not corroborated_key_path(witness):
                    if not (witness or {}).get("has_control_block"):
                        retry_addresses.add(address)
                    continue
            detail = tx
        else:
            confirm = getattr(client, "confirm_eth_change", None)
            confirmed = False
            baseline_tip = before[address].get("eth_block", previous_eth_tip)
            if callable(confirm) and (baseline_tip is None or eth_tip > baseline_tip):
                try:
                    confirmed = await confirm(watch, before[address], current[address], eth_tip,
                                              getattr(client, "eth_operator", None),
                                              block_hash=getattr(client, "eth_block_hash", None),
                                              previous_eth_tip=baseline_tip)
                except FETCH_ERRORS:
                    pass
            if not confirmed:
                # Retry against the prior observation when independent confirmation is unavailable.
                retry_addresses.add(address)
                continue
            delta_wei = before[address]["balance_wei"] - current[address]["balance_wei"]
            detail = dict(
                address_url=f"{ETHERSCAN}/address/{address}", block_height=eth_tip,
                block_url=f"{ETHERSCAN}/block/{eth_tip}", delta_eth=delta_wei / 10**18,
                nonce=current[address]["nonce"],
                note=("Active controller EOA nonce increased. Movement by the known holder is not evidence of a key break."
                      if watch["tier"] == "ETH-2" else
                      "Ethereum movement corroborated by independent operators at finalized blocks."),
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


def merge_wakeups(previous, new, now):
    cutoff = now - timedelta(hours=24)
    merged = {entry["id"]: entry for entry in (*previous, *new)
              if datetime.fromisoformat(entry["block_time_utc"]) >= cutoff}
    ordered = sorted(merged.values(), key=lambda entry: (entry["block_height"], entry["block_time_utc"]),
                     reverse=True)
    protected = [entry for entry in ordered if entry["concern"] != "low"]
    routine = [entry for entry in ordered if entry["concern"] == "low"][:max(0, 200 - len(protected))]
    retained = {entry["id"] for entry in protected + routine}
    return [entry for entry in ordered if entry["id"] in retained]


async def refresh_blocks(client, previous, full_watches, *, now=None, nonce_cache=None, on_update=None,
                         migration=None, exposed_map=None, seen_spent=None):
    now = now or datetime.now(UTC)
    nonce_cache = {} if nonce_cache is None else nonce_cache
    blocks, price = await asyncio.gather(client.blocks(), client.btc_usd())
    cursor = previous["last_scanned_btc_height"]
    old_blocks = {block["hash"]: block for block in previous["blocks"]} if cursor is not None else {}
    # Reuse counters for blocks already scanned, including events outside the display cap.
    blocks = [dict(block, **{key: old_blocks.get(block["hash"], {}).get(key, 0)
                            for key in ("activations", "wakeups")}) for block in blocks]
    state = dict(previous, generated_utc=iso(now), btc_tip_height=blocks[-1]["height"],
                 blocks=blocks[-BLOCK_LIMIT:], block_scan_watches=len(full_watches),
                 source="live_sweep" if "watch_state" in previous else "live_scan")
    if price is not None:
        state.update(btc_usd_live=price, btc_usd_source=client.price_source)
    prior_by_height = {block["height"]: block["hash"] for block in previous["blocks"] if block["hash"]}
    current_by_height = {block["height"]: block["hash"] for block in blocks}
    state["recent_wakeups"] = [
        wake for wake in state["recent_wakeups"]
        if wake["block_height"] <= blocks[-1]["height"]
        and current_by_height.get(wake["block_height"], wake["block_hash"]) == wake["block_hash"]
    ]
    reorg = [block["height"] for block in blocks if block["height"] in prior_by_height
             and block["hash"] != prior_by_height[block["height"]]]
    if cursor is not None and (reorg or cursor > blocks[-1]["height"]):
        cursor = min(cursor, min(reorg) - 1 if reorg else blocks[-1]["height"])
        state["recent_wakeups"] = [wake for wake in state["recent_wakeups"] if wake["block_height"] <= cursor]
    state["activated_moves"] = canonical_moves(rolling_moves(previous["activated_moves"], now), blocks)
    state["new_activations_24h"] = len(state["activated_moves"])
    migration_cursor = None
    migration_fork = None
    if migration is not None:
        migration_cursor = migration["last_height"]
        retained = {b["height"]: b["hash"] for b in migration["recent_blocks"]}
        if retained:
            # If the first visible block disagrees, inspect the older retained
            # heights as well (the normal provider window is only 18 blocks).
            overlap = blocks
            if max(retained) < blocks[0]["height"]:
                # An outage may have hidden a fork behind the newest window.
                overlap = await client.blocks(end_height=max(retained))
            if (overlap[0]["height"] in retained
                    and retained[overlap[0]["height"]] != overlap[0]["hash"]
                    and min(retained) < overlap[0]["height"]):
                overlap = await client.blocks(end_height=overlap[0]["height"] - 1) + overlap
            conflicts = [b["height"] for b in overlap
                         if b["height"] in retained and b["hash"] != retained[b["height"]]]
            if migration_cursor > blocks[-1]["height"]:
                conflicts.append(blocks[-1]["height"] + 1)
            if conflicts:
                migration_fork = min(conflicts)
                migration_cursor = migration_fork - 1
                if isinstance(seen_spent, BoundedSpent):
                    seen_spent.rollback(migration_fork)
    scan_cursor = cursor
    if migration is not None:
        # An unseeded tracker starts at the current provider window. Otherwise
        # use the earlier cursor to share every rawblock download.
        migration_cursor = blocks[0]["height"] - 1 if migration_cursor is None else migration_cursor
        scan_cursor = min(cursor, migration_cursor) if cursor is not None else migration_cursor
    scan_window = blocks
    if scan_cursor is not None and scan_cursor + 1 < blocks[0]["height"]:
        # A long outage can move a gap outside the latest provider window.
        # Catch up from the cursor in bounded windows without skipping heights.
        scan_window = await client.blocks(end_height=min(scan_cursor + SCAN_LIMIT, blocks[-1]["height"]))
    selected = [block for block in scan_window if scan_cursor is None or block["height"] > scan_cursor][:SCAN_LIMIT]
    if migration_fork is not None and migration_fork > blocks[-1]["height"]:
        # A lower canonical tip can orphan blocks without replacement.
        # Publish the rollback before the heartbeat update, provided the
        # remaining tip is still represented by retained records.
        updated = deepcopy(migration)
        apply_block_migrations(updated, [], replaced_blocks=[migration_fork])
        if updated["last_hash"] is not None or not updated["blocks_scanned"]:
            validate_migration_state(updated)
            migration.update(updated)
            migration_fork = None
    known = {wake["id"]: wake["concern"] for wake in previous["recent_wakeups"]}
    gap = False
    # The daemon publishes incremental progress; the scheduled sweep uses the same batches.
    batches = [selected[i:i + 3] for i in range(0, len(selected), 3)] or [[]]
    for batch in batches:
        migration_blocks = []
        options = {}
        if migration is not None:
            options = dict(migration_blocks=migration_blocks if not gap else None,
                           exposed_map=exposed_map, seen_spent=seen_spent,
                           migration_after_height=migration_cursor, wakeup_after_height=cursor)
        try:
            scanned, new = await scan_new_blocks(client.session, batch, full_watches,
                                                  after_height=scan_cursor, max_blocks=3, nonce_cache=nonce_cache,
                                                  **options)
            if migration_blocks:
                updated = deepcopy(migration)
                apply_block_migrations(updated, migration_blocks,
                                       replaced_blocks=[migration_fork] if migration_fork is not None else None)
                validate_migration_state(updated)
                migration.update(updated)
                migration_fork = None
                migration_cursor = migration["last_height"]
        except (Exception, asyncio.CancelledError):
            # A failed batch must not classify its own inputs as prior spends
            # when the same heights are retried.
            if migration_cursor is not None and isinstance(seen_spent, BoundedSpent):
                seen_spent.rollback(migration_cursor + 1)
            raise
        if batch and scanned != batch[-1]["height"]:
            if not gap and scanned is not None:
                cursor = max(cursor if cursor is not None else scanned, scanned)
            gap = True
        elif not gap and scanned is not None:
            cursor = max(cursor if cursor is not None else scanned, scanned)
        # Continue scanning wakeup hits after a gap but do not advance either
        # contiguous migration cursor or the wakeup cursor past that gap.
        scan_cursor = batch[-1]["height"] if batch else scanned
        by_height = Counter(wake["block_height"] for wake in new)
        flagged = Counter(wake["block_height"] for wake in new if wake["concern"] in FLAGGED)
        for block in blocks:
            if block["height"] in by_height:
                block.update(wakeups=by_height[block["height"]], activations=flagged[block["height"]])
        recent = merge_wakeups(state["recent_wakeups"], new, now)
        state["activated_moves"] = discard_unclassified_moves(
            state["activated_moves"], state["recent_wakeups"] + new, recent)
        state = dict(state, last_scanned_btc_height=cursor, blocks=[dict(b) for b in blocks[-BLOCK_LIMIT:]],
                     recent_wakeups=recent, wakeups_24h=len(recent),
                     flagged_wakeups_24h=sum(wake["concern"] in FLAGGED for wake in recent))
        state = fit_heartbeat_budget(state)
        if on_update is not None:
            await on_update(state, [wake for wake in new if wake["id"] not in known
                                    or (known[wake["id"]] == "low" and wake["concern"] != "low")
                                    or (known[wake["id"]] not in FLAGGED and wake["concern"] in FLAGGED)
                                    or (known[wake["id"]] != "critical" and wake["concern"] == "critical")])
        known.update({wake["id"]: wake["concern"] for wake in new})
    return state


async def sweep_addresses(client, bundle_dir, watches, previous, *, init_baseline=False, now=None):
    btc = [watch for watch in watches if watch["chain"] == "BTC"]
    eth = [watch["address"] for watch in watches if watch["chain"] == "ETH"]
    now = now or datetime.now(UTC)
    if not init_baseline:
        baseline = json.loads((Path(bundle_dir) / "live_watch_baseline.json").read_bytes())
        if baseline["watches"].keys() != {watch["address"] for watch in watches}:
            raise ValueError("Baseline does not match the public watch allowlist")
    eth_result, btc_stats = await asyncio.gather(
        client.ethereum(eth), client.btc_addresses([watch["address"] for watch in btc]),
        return_exceptions=True)
    for result in (eth_result, btc_stats):
        if isinstance(result, BaseException) and not isinstance(result, Exception):
            raise result
    eth_ok = not isinstance(eth_result, Exception)
    btc_ok = not isinstance(btc_stats, Exception)
    previous_eth_tip = previous.get("eth_tip_block")
    if eth_ok and previous_eth_tip is not None and eth_result[0] < previous_eth_tip:
        eth_result = ValueError("Stale Ethereum block height")
        eth_ok = False
    if not eth_ok or not btc_ok:
        if init_baseline or not previous.get("watch_state") or not (eth_ok or btc_ok):
            raise eth_result if not eth_ok else btc_stats
    prior = previous.get("watch_state", {})
    if eth_ok:
        eth_tip, eth_stats = eth_result
        # Preserve same-block observations, except retained baselines awaiting
        # independent confirmation from an earlier block.
        eth_stats = {address: prior[address] if address in prior and
                     prior[address].get("eth_block", previous_eth_tip) == eth_tip else eth_stats[address]
                     for address in eth}
    else:
        print("Warning: Ethereum address sweep unavailable; retaining previous counters.")
        eth_tip = previous["eth_tip_block"]
        eth_stats = {address: prior[address] for address in eth}
    if not btc_ok:
        print("Warning: Bitcoin address sweep unavailable; retaining previous counters.")
        btc_stats = {watch["address"]: prior[watch["address"]] for watch in btc}
    stats = btc_stats | eth_stats
    # Preserve legacy counters for a degraded chain without inventing new fields.
    checked = [watch for watch in watches if (btc_ok if watch["chain"] == "BTC" else eth_ok)]
    latest = dict(prior, **observations(checked, stats))
    if eth_ok:
        for address in eth:
            latest[address]["eth_block"] = eth_tip
    blocks = previous["blocks"]
    if init_baseline:
        baseline = dict(baseline_at_utc=iso(now), btc_tip_height=blocks[-1]["height"],
                        eth_tip_block=eth_tip, watches=latest)
        moves, verified = [], await verified_moves(client, btc, stats)
    else:
        same_baseline = previous["baseline_at_utc"] == baseline["baseline_at_utc"]
        before = previous.get("watch_state", baseline["watches"]) if same_baseline else baseline["watches"]
        # The scan cursor is independent of the last address sweep tip.
        prior_tip = next((entry["btc_tip"] for entry in reversed(previous["hourly"])
                          if entry["btc_checked"]), baseline["btc_tip_height"]) if same_baseline else baseline["btc_tip_height"]
        retry_addresses = set()
        comparison_eth_tip = previous_eth_tip if same_baseline else baseline["eth_tip_block"]
        moves = await detect_moves(
            client, checked, before,
            latest, rolling_moves(previous["activated_moves"], now) if same_baseline else [],
            prior_tip, eth_tip, now, previous_eth_tip=comparison_eth_tip, retry_addresses=retry_addresses,
            previous_verified=previous["recent_verified_moves"] if same_baseline else (),
        )
        for address in retry_addresses:
            latest[address] = dict(before[address])
            if address in eth and comparison_eth_tip is not None:
                latest[address].setdefault("eth_block", comparison_eth_tip)
        latest = monotonic_watch_state(checked, before, latest)
        verified = previous["recent_verified_moves"] if same_baseline else []
    return make_heartbeat(previous, blocks, eth_tip, latest, baseline["baseline_at_utc"],
                          moves, verified, now, btc_ok=btc_ok, eth_ok=eth_ok), baseline


async def run_sweep(bundle_dir=ROOT / "bundle_data", heartbeat_path=HEARTBEAT_PATH, *, init_baseline=False, now=None, feed_path=None):
    watches = load_public_watches(bundle_dir)
    full_watches = load_full_public_btc_watches(bundle_dir)
    heartbeat_path = Path(heartbeat_path)
    feed_path = Path(feed_path) if feed_path is not None else (
        FEED_PATH if heartbeat_path == HEARTBEAT_PATH else heartbeat_path.with_name("feed.xml"))
    previous = build_fallback_heartbeat()
    if not init_baseline and heartbeat_path.exists():
        previous = read_heartbeat(heartbeat_path.read_bytes(), watches, full_watches)
    migration = None
    migration_path = (MIGRATION_PATH if heartbeat_path == HEARTBEAT_PATH
                      else heartbeat_path.with_name(MIGRATION_PATH.name))
    if migration_path.is_file():
        migration = read_migration_state(migration_path.read_bytes())
    migration_options = (dict(migration=migration, exposed_map=load_exposed_address_map(bundle_dir),
                              seen_spent=BoundedSpent()) if migration is not None else {})
    now = now or datetime.now(UTC)
    async with aiohttp.ClientSession(
        timeout=aiohttp.ClientTimeout(total=18), cookie_jar=aiohttp.DummyCookieJar(), skip_auto_headers={"User-Agent"},
    ) as session:
        client = PublicChainClient(session)
        previous = await refresh_blocks(client, previous, full_watches, now=now, nonce_cache={}, **migration_options)
        heartbeat, baseline = await sweep_addresses(client, bundle_dir, watches, previous,
                                                     init_baseline=init_baseline, now=now)
    serialized = encode(heartbeat)
    read_heartbeat(serialized, watches, full_watches)
    feed = build_atom_feed(heartbeat)
    if init_baseline:
        atomic_write(Path(bundle_dir) / "live_watch_baseline.json", encode(baseline))
    if migration is not None:
        validate_migration_state(migration)
        atomic_write(migration_path, encode_migration(migration))
    atomic_write(heartbeat_path, serialized)
    atomic_write(feed_path, feed)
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
        if MIGRATION_PATH.is_file():
            read_migration_state(MIGRATION_PATH.read_bytes())
        print("Validated public heartbeat, Atom feed, migration tracker and site metrics.")
        return
    try:
        heartbeat = asyncio.run(run_sweep(init_baseline=args.init_baseline))
    except FileNotFoundError:
        parser.exit(1, "Missing snapshot or baseline. Initialize with --init-baseline before scheduled sweeps.\n")
    print(f"Checked {heartbeat['watches_total']} public watches. "
          f"{heartbeat['new_activations_24h']} activations in the last 24h.")


if __name__ == "__main__":
    main()
