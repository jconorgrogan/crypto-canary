"""Offline fixtures for migration accounting, publication, and shared scans."""

import asyncio
import copy
import json
import tempfile
import tracemalloc
import unittest
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

from fastapi.testclient import TestClient

from backend.app import create_app
from backend.config import BUNDLE_DATA
from backend.live_heartbeat import LiveHeartbeat, build_fallback_heartbeat
from backend.migration_tracker import (
    BoundedSpent, SAT, apply_block_migrations, build_empty_migration_state, classify_script,
    encode_migration, extract_block_migration, load_exposed_address_map, validate_migration_state,
)
from backend.wakeup_scanner import load_full_public_btc_watches, scan_new_blocks
from public_fixtures import public_settings
from scripts.backfill_migration import backfill, canonical_blocks, verify_candidates
from scripts.live_canary_sweep import refresh_blocks, run_sweep

A, B, C, D = ("bc1q" + char * 38 for char in "acde")
P2PK = "21" + "02" + "ab" * 32 + "ac"
P2TR = "5120" + "ab" * 32
P2MS = "51" + P2PK[:-2] + "51ae"
WPKH = "0014" + "ab" * 20
TIME = int(datetime(2026, 12, 4, tzinfo=UTC).timestamp())


def block(height=100, digest=None, ts=TIME):
    return dict(height=height, hash=digest or f"{height:064x}", timestamp=ts)


def out(addr, value, script=None):
    result = dict(value=value)
    if addr is not None:
        result["addr"] = addr
    if script is not None:
        result["script"] = script
    return result


def tx(inputs, outputs, txid="a" * 64):
    return dict(hash=txid, inputs=[dict(prev_out=prev) for prev in inputs], out=outputs)


def extract(txs, exposed=None, seen=None, meta=None):
    meta = meta or block()
    return extract_block_migration({"hash": meta["hash"], "tx": txs or [tx([None], [])]}, meta, exposed or {}, seen)


class AccountingTests(unittest.TestCase):
    def test_script_hex_precedes_address_and_fallback(self):
        for script, expected in [
            (P2PK, "P2PK"), ("41" + "04" + "ab" * 64 + "ac", "P2PK"),
            (P2TR, "P2TR"), (P2MS, "P2MS"), (WPKH, "P2WPKH"),
            ("0020" + "ab" * 32, "P2WSH"), ("76a914" + "ab" * 20 + "88ac", "P2PKH"),
            ("a914" + "ab" * 20 + "87", "P2SH"), ("6a", "OTHER"), ("ff", "OTHER"),
        ]:
            self.assertEqual(classify_script(out(A, 1, script)), expected)
        for address, expected in [(A, "P2WPKH"), ("bc1q" + "a"*58, "P2WSH"),
                                  ("bc1p" + "a"*58, "P2TR"), ("1abc", "P2PKH"), ("3abc", "P2SH")]:
            self.assertEqual(classify_script(out(address, 1)), expected)

    def test_conversion_each_source_excludes_fees(self):
        for script, key in [(P2PK, "from_p2pk_sats"), (P2TR, "from_p2tr_sats"),
                            (WPKH, "from_reused_sats"), (P2MS, "from_reused_sats")]:
            with self.subTest(script=script):
                record = extract([tx([out(A, 12*SAT, script)], [out(B, 11*SAT)])], {A: 3})
                self.assertEqual(record["converted_sats"], 11*SAT)
                self.assertEqual(record[key], 11*SAT)
                self.assertEqual(record["newly_exposed_sats"], 0)
                self.assertEqual(record["tx_count_ge1btc"], 1)
                self.assertEqual(record["notable"][0]["dest_address"], B)

    def test_hidden_to_hidden_and_exposed_to_exposed(self):
        for source, dest, exposed in [(A, B, {}), (A, A, {A: 3}), (A, B, {A: 3, B: 3})]:
            record = extract([tx([out(source, SAT)], [out(dest, SAT)])], exposed)
            self.assertEqual((record["converted_sats"], record["newly_exposed_sats"]), (0, 0))

    def test_new_exposure_to_structural_reused_and_change(self):
        for destination, exposed, key in [(out(B, SAT, P2TR), {}, "to_p2tr_sats"),
                                          (out(B, SAT), {B: 3}, "to_reuse_sats"),
                                          (out(A, SAT), {}, "to_reuse_sats")]:
            record = extract([tx([out(A, SAT+1)], [destination])], exposed)
            self.assertEqual(record["newly_exposed_sats"], SAT)
            self.assertEqual(record[key], SAT)
            self.assertEqual(record["converted_sats"], 0)

    def test_exact_mixed_source_split_and_partial_fresh_output(self):
        record = extract([tx([out(A, 3), out(None, 5, P2TR), out(None, 7, P2PK), out(B, 10)],
                             [out(C, 8), out(A, 4), out(None, 12, "6a")])], {A: 3})
        self.assertEqual(record["converted_sats"], 0)
        reverse = extract([tx([out(A, 9)], [out(B, 4, P2TR), out(A, 3), out(C, 1)])])
        self.assertEqual(reverse["newly_exposed_sats"], 7)
        self.assertEqual(reverse["to_p2tr_sats"] + reverse["to_reuse_sats"], 7)

    def test_coinbase_and_unknown_outputs(self):
        for coinbase_prev in (None, {"value": 0, "script": "", "n": 4294967295}):
            record = extract([tx([coinbase_prev], [out(A, 50*SAT, P2TR)])])
            self.assertEqual((record["converted_sats"], record["newly_exposed_sats"]), (0, 0))
        with self.assertRaisesRegex(ValueError, "Incomplete raw block prev_out"):
            extract([tx([None], []), tx([None], [out(C, 50*SAT, P2TR)])])
        record = extract([tx([out(A, SAT, P2TR)], [out(B, SAT-1, "6a")])])
        self.assertEqual(record["converted_sats"], 0)

    def test_mixed_fees_burns_and_incomplete_blocks(self):
        for outputs in ([out(A, 90), out(C, 100)], [out(A, 90), out(C, 100), out(None, 10, "6a")]):
            self.assertEqual(extract([tx([out(A, 100), out(B, 100)], outputs)], {A: 3})["converted_sats"], 0)
        for raw in ({"tx": [tx([None], [])]}, {"hash": block()["hash"], "tx": []}):
            with self.assertRaises(ValueError):
                extract_block_migration(raw, block(), {})
        record = extract([tx([out(A, 20*SAT)], [out(B, 12*SAT), out(C, 7*SAT)])], {A: 3})
        self.assertEqual(record["notable"][0]["amount_btc"], 19)
        self.assertEqual(record["notable"][0]["dest_output_btc"], 12)

    def test_seen_spent_chronological_reuse(self):
        seen = set()
        first = extract([tx([out(None, 5*SAT, P2PK)], [out(A, 5*SAT-1)])], seen=seen)
        second = extract([tx([out(A, 5*SAT-1)], [out(A, SAT), out(B, 4*SAT-2)])], seen=seen)
        third = extract([tx([out(C, SAT+1)], [out(A, SAT)])], seen=seen)
        self.assertEqual(first["converted_sats"], 5*SAT-1)
        self.assertEqual(second["newly_exposed_sats"], SAT)
        self.assertEqual(third["newly_exposed_sats"], SAT)
        self.assertIn(A, seen)

    def test_bounded_history_rollback(self):
        seen = BoundedSpent(2)
        extract([tx([out(A, 1)], [out(B, 1)])], seen=seen, meta=block(1))
        extract([tx([out(B, 1)], [out(C, 1)])], seen=seen, meta=block(2))
        extract([tx([out(C, 1)], [out(D, 1)])], seen=seen, meta=block(3))
        self.assertNotIn(A, seen)
        seen.rollback(3)
        self.assertIn(B, seen)
        self.assertNotIn(C, seen)

    def test_unexposed_public_watches_not_added(self):
        import csv
        import gzip
        with gzip.open(BUNDLE_DATA / "p11_risq_addresses_ge1btc_2026-12-04.csv.gz", "rt") as stream:
            indexed = {row["address"] for row in csv.DictReader(stream)}
        exposed = load_exposed_address_map(BUNDLE_DATA)
        watches = load_full_public_btc_watches(BUNDLE_DATA)
        unexposed = [watch for watch in watches.values() if not watch.pubkey_exposed_at_rest and watch.address not in indexed]
        self.assertGreater(len(unexposed), 8000)
        self.assertTrue(all(watch.address not in exposed for watch in unexposed))

    def test_keeps_top_25_notable_transactions(self):
        records = [tx([out(A, 12*SAT)], [out(B, 11*SAT)], f"{i:064x}") for i in range(26)]
        self.assertEqual(len(extract(records, {A: 3})["notable"]), 25)

    def test_public_lookup_cold_peak_and_cache(self):
        load_exposed_address_map.cache_clear()
        tracemalloc.start()
        try:
            exposed = load_exposed_address_map(BUNDLE_DATA)
            _, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        self.assertLess(peak, 25_000_000)
        self.assertGreaterEqual(len(exposed), 151742)
        self.assertTrue(all(type(code) is int and 1 <= code <= 7 for code in exposed.values()))
        self.assertNotIn("4B", exposed)
        self.assertIs(exposed, load_exposed_address_map(BUNDLE_DATA))
        print(f"  Migration map: {len(exposed):,} addresses, peak {peak / 1_000_000:.3f} MB")


class StateTests(unittest.TestCase):
    def test_reorg_and_idempotency(self):
        old = extract([tx([out(None, 15*SAT, P2PK)], [out(B, 14*SAT)])], meta=block(100))
        next_block = extract([], meta=block(101, ts=TIME+3600))
        state = apply_block_migrations(build_empty_migration_state(), [old, next_block])
        before = copy.deepcopy(state)
        apply_block_migrations(state, [old, next_block])
        self.assertEqual(state, before)
        replacement = extract([tx([out(A, SAT+1)], [out(B, SAT, P2TR)], "b"*64)],
                              meta=block(100, "d"*64, TIME+3600))
        apply_block_migrations(state, [replacement])
        self.assertEqual(state["blocks_scanned"], 1)
        self.assertEqual(state["hourly"][0]["net_sats"], -SAT)
        self.assertEqual(state["top_migrations"], [])
        self.assertEqual(state["last_hash"], "d"*64)
        validate_migration_state(state)

    def test_hourly_rollups_and_retention(self):
        state = build_empty_migration_state()
        records = [extract([], meta=block(i, ts=TIME + (i-1)*3600)) for i in range(721)]
        apply_block_migrations(state, records)
        self.assertEqual(len(state["hourly"]), 720)
        self.assertEqual(state["first_retained_utc"], state["hourly"][0]["hour_utc"])
        self.assertEqual(len(state["recent_blocks"]), 24)
        self.assertEqual(state["blocks_scanned"], 721)
        self.assertEqual(state["summary"]["all_tracked"]["blocks"], 720)
        validate_migration_state(state)

    def test_noncontiguous_append_rejected_without_mutation(self):
        state = build_empty_migration_state()
        before = copy.deepcopy(state)
        with self.assertRaisesRegex(ValueError, "Non-contiguous"):
            apply_block_migrations(state, [extract([], meta=block(100)), extract([], meta=block(102))])
        self.assertEqual(state, before)

    def test_validation_rejects_invalid_records(self):
        state = apply_block_migrations(build_empty_migration_state(), [extract([], meta=block())])
        for field, value in [("hash", "bad"), ("converted_sats", -1), ("net_sats", 1)]:
            invalid = copy.deepcopy(state)
            invalid["recent_blocks"][0][field] = value
            with self.assertRaises(ValueError):
                validate_migration_state(invalid)
        for marker in ("inner" + "HTML", chr(0x2014), "4" + "B"):
            invalid = dict(state, extra=marker)
            with self.assertRaises(ValueError):
                validate_migration_state(invalid)
        with self.assertRaises(ValueError):
            validate_migration_state(state, max_bytes=1)

    def test_api(self):
        with tempfile.TemporaryDirectory() as directory:
            with patch.dict("os.environ", {"CANARY_RECENT_PULSE_LIVE_APPROVED": "0"}):
                with TestClient(create_app(public_settings(Path(directory)))) as client:
                    response = client.get("/api/migration")
                    self.assertEqual(response.status_code, 200)
                    self.assertEqual(response.headers["Access-Control-Allow-Origin"], "*")
                    self.assertEqual(response.headers["Cache-Control"], "public, max-age=15")
                    validate_migration_state(response.json())
                    health = client.get("/api/health").json()
                    self.assertEqual(health["migration_last_height"], response.json()["last_height"])
                    self.assertEqual(health["migration_last_hash"], response.json()["last_hash"])
                    self.assertIn("migration_lag_blocks", health)


class IntegrationTests(unittest.IsolatedAsyncioTestCase):
    async def test_scanner_one_raw_fetch_and_gap(self):
        raw = {"hash": block(100)["hash"], "tx": [tx([out(None, 2*SAT, P2PK)], [out(B, SAT)])]}
        records = []
        with patch("backend.wakeup_scanner.fetch_rawblock", new_callable=AsyncMock,
                   side_effect=[raw, ValueError("unavailable"), raw]) as fetch:
            tip, _ = await scan_new_blocks(None, [block(100), block(101), block(102)], {},
                                           after_height=99, migration_blocks=records,
                                           exposed_map={}, seen_spent=set())
        self.assertEqual(fetch.await_count, 3)
        self.assertEqual(tip, 100)
        self.assertEqual([record["height"] for record in records], [100])

    async def test_shared_refresh_migration_cursor_and_reorg(self):
        state = apply_block_migrations(build_empty_migration_state(), [extract([], meta=block(100))])
        previous = build_fallback_heartbeat()
        previous["last_scanned_btc_height"] = 101
        client = MagicMock()
        blocks = [dict(block(h, "e"*64 if h == 100 else None), time_utc="2026-12-04T00:00:00Z",
                       activations=0, wakeups=0, tx_count=1, size_mb=1, median_fee_sat_vb=1,
                       block_url=f"https://mempool.space/block/{block(h)['hash']}") for h in range(100, 103)]
        client.blocks = AsyncMock(return_value=blocks)
        client.btc_usd = AsyncMock(return_value=None)
        with patch("backend.wakeup_scanner.fetch_rawblock", new_callable=AsyncMock,
                   side_effect=lambda _s, digest: {"hash": digest, "tx": [tx([None], [])]}) as fetch:
            await refresh_blocks(client, previous, {}, migration=state, exposed_map={}, seen_spent=BoundedSpent())
        self.assertEqual(fetch.await_count, 3)
        self.assertEqual(state["last_height"], 102)
        self.assertEqual(state["blocks_scanned"], 3)
        self.assertEqual(state["recent_blocks"][0]["hash"], "e"*64)
        validate_migration_state(state)

    async def test_deep_reorg_catches_up_in_bounded_windows(self):
        state = apply_block_migrations(build_empty_migration_state(),
            [extract([], meta=block(h)) for h in range(100, 130)])
        previous = build_fallback_heartbeat()
        previous["last_scanned_btc_height"] = 129
        def canonical_window(end):
            return [dict(block(h, f"{h + 1000:064x}" if h >= 106 else None),
                         time_utc="2026-12-04T00:00:00Z", activations=0, wakeups=0,
                         tx_count=1, size_mb=1, median_fee_sat_vb=1,
                         block_url=f"https://mempool.space/block/{block(h)['hash']}")
                    for h in range(end-17, end+1)]
        client = MagicMock()
        client.blocks = AsyncMock(side_effect=lambda end_height=None: canonical_window(end_height or 129))
        client.btc_usd = AsyncMock(return_value=None)
        with patch("backend.wakeup_scanner.fetch_rawblock", new_callable=AsyncMock,
                   side_effect=lambda _s, digest: {"hash": digest, "tx": [tx([None], [])]}) as fetch:
            previous = await refresh_blocks(client, previous, {}, migration=state, exposed_map={}, seen_spent=BoundedSpent())
            self.assertEqual(fetch.await_count, 18)
            self.assertEqual(state["last_height"], 123)
            await refresh_blocks(client, previous, {}, migration=state, exposed_map={}, seen_spent=BoundedSpent())
        self.assertEqual(fetch.await_count, 24)
        self.assertEqual(state["blocks_scanned"], 30)
        self.assertEqual(state["last_height"], 129)
        self.assertEqual(state["recent_blocks"][0]["hash"], f"{1106:064x}")
        validate_migration_state(state)

    async def test_remote_seed_and_local_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "heartbeat.json"
            local = apply_block_migrations(build_empty_migration_state(), [extract([], meta=block(100))])
            local["generated_utc"] = "2026-12-04T01:00:00Z"
            path.with_name("migration-tracker.json").write_bytes(encode_migration(local))
            heartbeat = LiveHeartbeat(path, live_approved=False)
            self.assertEqual(await heartbeat.migration_report(), local)
            remote = apply_block_migrations(copy.deepcopy(local), [extract([], meta=block(101))])
            remote["generated_utc"] = "2026-12-04T02:00:00Z"
            async def chunks(_size):
                yield encode_migration(remote)
            session = MagicMock()
            response = session.get.return_value.__aenter__.return_value
            response.status = 200
            response.content.iter_chunked = chunks
            await heartbeat._hydrate_migration(session)
            self.assertEqual(await heartbeat.migration_report(), remote)

    async def test_sweep_publishes_migration_state(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "heartbeat.json"
            migration_path = path.with_name("migration-tracker.json")
            migration_path.write_bytes(encode_migration(build_empty_migration_state()))
            heartbeat = build_fallback_heartbeat()
            async def refresh(_client, previous, _watches, **kwargs):
                apply_block_migrations(kwargs["migration"], [extract([], meta=block(100))])
                self.assertIsInstance(kwargs["seen_spent"], BoundedSpent)
                return previous
            with (patch("scripts.live_canary_sweep.aiohttp.ClientSession"),
                  patch("scripts.live_canary_sweep.load_exposed_address_map", return_value={}),
                  patch("scripts.live_canary_sweep.refresh_blocks", side_effect=refresh),
                  patch("scripts.live_canary_sweep.sweep_addresses", new_callable=AsyncMock,
                        return_value=(heartbeat, {}))):
                await run_sweep(BUNDLE_DATA, path)
            state = validate_migration_state(json.loads(migration_path.read_bytes()))
            self.assertEqual(state["last_height"], 100)

    async def test_canonical_metadata_rpc_fallback(self):
        client = MagicMock()
        client.request = AsyncMock(side_effect=ValueError("unavailable"))
        client._blocks_rpc = AsyncMock(side_effect=[
            [block(h) | {"timestamp": TIME + h - 20} for h in range(20, 38)],
            [block(h) | {"timestamp": TIME + h - 20} for h in range(2, 20)]])
        blocks = await canonical_blocks(client, TIME - 1)
        self.assertEqual([b["height"] for b in blocks], list(range(20, 38)))
        self.assertEqual(client.request.await_count, 4)
        self.assertEqual([c.kwargs for c in client._blocks_rpc.await_args_list],
                         [{"end_height": None}, {"end_height": 19}])

    async def test_metadata_fallback_and_verified_selection(self):
        client = MagicMock()
        client.request = AsyncMock(side_effect=[ValueError("unavailable"),
            [dict(id=block(h)["hash"], height=h, timestamp=TIME+h) for h in (3, 2)],
            [dict(id=block(h)["hash"], height=h, timestamp=TIME+h) for h in (1, 0)]])
        blocks = await canonical_blocks(client, TIME)
        self.assertEqual([b["height"] for b in blocks], [1, 2, 3])
        client.request = AsyncMock(side_effect=[
            dict(chain_stats={"spent_txo_count": 1}, mempool_stats={"spent_txo_count": 0}),
            dict(chain_stats={"spent_txo_count": 0}, mempool_stats={"spent_txo_count": 0})])
        candidates = [{"dest_address": A}, {"dest_address": B}]
        verified = await verify_candidates(client, candidates, 1)
        self.assertEqual(verified, [{"dest_address": B, "dest_verified_fresh": True}])
        self.assertIs(candidates[0]["dest_verified_fresh"], False)

    async def test_resume_mismatched_tip_rebuilds_from_start(self):
        state = apply_block_migrations(build_empty_migration_state(),
            [extract([], meta=block(1, "e"*64))])
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "migration.json"
            path.write_bytes(encode_migration(state))
            def raw(_session, digest):
                return {"hash": digest, "tx": [tx([None], [])]}
            with (patch("scripts.backfill_migration.aiohttp.ClientSession"),
                  patch("scripts.backfill_migration.load_exposed_address_map", return_value={}),
                  patch("scripts.backfill_migration.canonical_blocks", new_callable=AsyncMock,
                        return_value=[block(1), block(2)]),
                  patch("scripts.backfill_migration.fetch_rawblock", new_callable=AsyncMock, side_effect=raw) as fetch,
                  patch("scripts.backfill_migration.verify_candidates", new_callable=AsyncMock, return_value=[])):
                result = await backfill("2026-12-03T00:00:00Z", output=path, resume=True)
            self.assertEqual(fetch.await_count, 2)
            self.assertEqual(result["recent_blocks"][0]["hash"], block(1)["hash"])

    async def test_backfill_chronological_and_atomic_output(self):
        raw1 = {"hash": block(1)["hash"], "tx": [tx([out(None, 12*SAT, P2PK)], [out(A, 11*SAT)])]}
        raw2 = {"hash": block(2)["hash"], "tx": [tx([out(A, 11*SAT)], [out(A, SAT), out(B, 10*SAT)])]}
        async def fetch(_session, digest):
            if digest == block(1)["hash"]:
                await asyncio.sleep(0.001)
                return raw1
            return raw2
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "migration.json"
            with (patch("scripts.backfill_migration.aiohttp.ClientSession"),
                  patch("scripts.backfill_migration.load_exposed_address_map", return_value={}),
                  patch("scripts.backfill_migration.canonical_blocks", new_callable=AsyncMock,
                        return_value=[block(1), block(2)]),
                  patch("scripts.backfill_migration.fetch_rawblock", side_effect=fetch),
                  patch("scripts.backfill_migration.verify_candidates", new_callable=AsyncMock, return_value=[])):
                state = await backfill("2026-12-03T00:00:00Z", output=path)
            self.assertEqual(state["hourly"][0]["newly_exposed_sats"], SAT)
            self.assertEqual(path.read_bytes(), encode_migration(state))
            validate_migration_state(json.loads(path.read_bytes()))


if __name__ == "__main__":
    unittest.main()
