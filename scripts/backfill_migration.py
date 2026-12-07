#!/usr/bin/env python3
"""Backfill public Bitcoin exposure migration. Run on a network-approved host."""

import argparse
import asyncio
import json
import sys
from datetime import datetime
from pathlib import Path

import aiohttp

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.migration_tracker import (
    HASH, MIGRATION_PATH, ROOT, apply_block_migrations, build_empty_migration_state,
    encode_migration, extract_block_migration, load_exposed_address_map, merge_top_migrations,
    read_migration_state, validate_migration_state,
)
from backend.wallet_checker import validate_address
from backend.wakeup_scanner import BTC_RPC_URL, FETCH_ERRORS, fetch_rawblock, fetch_rawblock_rpc
from scripts.live_canary_sweep import PublicChainClient, atomic_write, BLOCKS_URL, BLOCKSTREAM, MEMPOOL

async def canonical_blocks(client, start_ts, *, prefer_rpc=False):
    """Walk provider pages backwards, requiring a gap-free chain of heights."""
    blocks = []
    end = None
    while True:
        page = None
        if prefer_rpc:
            try:
                rows = await asyncio.wait_for(client._blocks_rpc(end_height=end), timeout=15)
                page = [dict(height=row["height"], id=row["hash"], timestamp=row["timestamp"])
                        for row in sorted(rows, key=lambda row: row["height"], reverse=True)]
            except FETCH_ERRORS:
                page = None
        if page is None:
            for base in (BLOCKS_URL, BLOCKSTREAM + "/blocks"):
                try:
                    rows = await client.request("GET", base if end is None else f"{base}/{end}")
                    page = sorted(rows, key=lambda row: row["height"], reverse=True)
                    if not page or (end is not None and page[0]["height"] != end):
                        raise ValueError("Missing canonical block page")
                    expected = page[0]["height"]
                    for row in page:
                        if (type(row["height"]) is not int or row["height"] != expected
                                or not HASH.fullmatch(row["id"]) or type(row["timestamp"]) is not int):
                            raise ValueError("Invalid canonical block page")
                        expected -= 1
                    break
                except FETCH_ERRORS:
                    page = None
                    continue
        if page is None:
            rows = await asyncio.wait_for(client._blocks_rpc(end_height=end), timeout=15)
            page = [dict(height=row["height"], id=row["hash"], timestamp=row["timestamp"])
                    for row in sorted(rows, key=lambda row: row["height"], reverse=True)]
        for row in page:
            if row["timestamp"] <= start_ts:
                return list(reversed(blocks))
            blocks.append(dict(height=row["height"], hash=row["id"], timestamp=row["timestamp"]))
        end = page[-1]["height"] - 1
        if end < 0:
            return list(reversed(blocks))


async def verify_candidates(client, candidates, limit):
    verified = []
    cache = {}
    for entry in candidates:
        if len(verified) >= limit:
            break
        address = entry["dest_address"]
        if address not in cache:
            try:
                normalized, network, _ = validate_address(address)
                if network != "BTC":
                    raise ValueError("Invalid Bitcoin destination")
                row = None
                for base in (BLOCKSTREAM, f"{MEMPOOL}/api"):
                    try:
                        row = await asyncio.wait_for(client.request("GET", f"{base}/address/{normalized}"), timeout=8)
                        break
                    except FETCH_ERRORS:
                        continue
                if row is None:
                    raise RuntimeError("Address stats unavailable")
                counts = [row[key]["spent_txo_count"] for key in ("chain_stats", "mempool_stats")]
                if any(type(count) is not int or count < 0 for count in counts):
                    raise ValueError("Invalid address stats")
                cache[address] = all(count == 0 for count in counts)
                await asyncio.sleep(0.15)
            except FETCH_ERRORS:
                cache[address] = None
        entry["dest_verified_fresh"] = cache[address]
        if cache[address] is True:
            verified.append(entry)
    return verified


async def backfill(start_utc, concurrency=2, verify_top=25, output=MIGRATION_PATH, *, resume=False, prefer_rpc=False):
    start = datetime.fromisoformat(start_utc)
    if start.tzinfo is None:
        raise ValueError("Start must include a UTC offset")
    if not 1 <= concurrency <= 4 or not 0 <= verify_top <= 25:
        raise ValueError("Concurrency must be 1-4 and verify-top must be 0-25")
    exposed = load_exposed_address_map(ROOT / "bundle_data")
    out_path = Path(output)
    state = build_empty_migration_state()
    if resume and out_path.is_file():
        try:
            loaded = read_migration_state(out_path.read_bytes())
            if loaded["blocks_scanned"] > 0:
                state = loaded
        except (OSError, ValueError):
            state = build_empty_migration_state()
    seen = set()
    semaphore = asyncio.Semaphore(concurrency)
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=45),
                                     cookie_jar=aiohttp.DummyCookieJar(),
                                     skip_auto_headers={"User-Agent"}) as session:
        client = PublicChainClient(session, concurrency=concurrency)
        blocks = await canonical_blocks(client, start.timestamp(), prefer_rpc=prefer_rpc)
        if state["blocks_scanned"]:
            canonical_hash = next((b["hash"] for b in blocks if b["height"] == state["last_height"]), None)
            if canonical_hash != state["last_hash"] or not blocks or blocks[0]["height"] != state["start_height"]:
                state = build_empty_migration_state()
        candidates = list(state["top_migrations"])
        last_done = state["last_height"] if resume and state["blocks_scanned"] > 0 else None
        remaining = [block for block in blocks if last_done is None or block["height"] > last_done]
        total_blocks = len(blocks)
        already = total_blocks - len(remaining)
        if already:
            print(f"Resuming from height {last_done} ({already}/{total_blocks} already scanned)", flush=True)

        async def fetch(block):
            async with semaphore:
                for attempt, delay in enumerate((1, 3, 6, 12, 20, 35)):
                    try:
                        if prefer_rpc:
                            try:
                                raw = await fetch_rawblock_rpc(session, block["hash"])
                            except FETCH_ERRORS:
                                raw = await fetch_rawblock(session, block["hash"])
                        else:
                            raw = await fetch_rawblock(session, block["hash"])
                        if raw.get("hash") != block["hash"]:
                            raise ValueError("Mismatched raw block hash")
                        if not prefer_rpc:
                            await asyncio.sleep(0.25)
                        return raw
                    except FETCH_ERRORS:
                        if attempt == 5:
                            raise
                        await asyncio.sleep(delay)

        # Bounded batches, not one task/result per historical block. Consume
        # each batch in canonical height order regardless of download order.
        for offset in range(0, len(remaining), concurrency):
            batch = remaining[offset:offset + concurrency]
            raws = await asyncio.gather(*(fetch(block) for block in batch))
            for index, block in enumerate(batch):
                record = extract_block_migration(raws[index], block, exposed, seen)
                raws[index] = None
                candidates = merge_top_migrations(candidates, record["notable"], limit=40)
                apply_block_migrations(state, [record])
                done = already + offset + index + 1
                if done % 25 == 0 or done == total_blocks:
                    state["top_migrations"] = candidates[:25]
                    validate_migration_state(state)
                    atomic_write(out_path, encode_migration(state))
                    print(f"Scanned {done}/{total_blocks} blocks (height {block['height']})", flush=True)
        state["top_migrations"] = await verify_candidates(client, candidates, verify_top)
    validate_migration_state(state)
    data = encode_migration(state)
    atomic_write(out_path, data)
    print(f"Published {state['blocks_scanned']} blocks; {len(data):,} bytes")
    print(f"{'Window':24} {'Converted BTC':>16} {'New exposed BTC':>16} {'Net BTC':>16}")
    for name, row in state["summary"].items():
        print(f"{name:24} {row['converted_btc']:16,.8f} {row['newly_exposed_btc']:16,.8f} {row['net_btc']:16,.8f}")
    return state


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--start-utc", default="2026-12-03T00:00:00Z")
    parser.add_argument("--concurrency", type=int, default=2, choices=range(1, 5))
    parser.add_argument("--verify-top", type=int, default=25, choices=range(26))
    parser.add_argument("--output", type=Path, default=MIGRATION_PATH)
    parser.add_argument("--resume", action="store_true")
    parser.add_argument("--rpc", action="store_true", help="Prefer Bitcoin Core getblock(hash, 3) RPC")
    args = parser.parse_args()
    asyncio.run(backfill(args.start_utc, args.concurrency, args.verify_top, args.output,
                         resume=args.resume, prefer_rpc=args.rpc))


if __name__ == "__main__":
    main()
