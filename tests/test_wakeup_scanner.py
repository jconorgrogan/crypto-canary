"""Offline full-registry scanner, classifier and publication tests."""

import asyncio
import copy
import gzip
import json
import re
import subprocess
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

from fastapi.testclient import TestClient

from backend.app import create_app
from backend.config import BUNDLE_DATA
from backend.live_heartbeat import (
    LiveHeartbeat, build_atom_feed, build_fallback_heartbeat, load_public_watches, read_heartbeat,
    fit_heartbeat_budget,
)
from backend.verdict_engine import _classify
from backend.wakeup_scanner import (
    PublicWatch, PUBLIC_BTC_SCAN_FILES, classify_output_script, classify_wakeup, extract_block_wakeups,
    fetch_origin_nonce_lsb, fetch_rawblock, fetch_tx_witness_info, load_full_public_btc_watches,
    scan_new_blocks, parse_taproot_witness, confirm_btc_tx_spend,
)
from public_fixtures import public_settings
from scripts.live_canary_sweep import PublicChainClient, encode, merge_wakeups, refresh_blocks
from test_live_heartbeat import response_context

PATOSHI = "16pLdM4yWFkW4XSGJv5RT9HzL7J8bUapjM"
VAULT = "bc1ppjgtr9vnszzl9qcusukye4lehqu32vg7rxulccxgwrzjvlllzyws7wgs97"
BURN = "1BitcoinEaterAddressDontSendf59kuE"
DEST = "bc1q" + "a" * 58
NOW = datetime(2026, 12, 5, 0, 0, tzinfo=UTC)
TIP = 978792


def block(height):
    return dict(height=height, hash=f"{height:064x}", timestamp=int(NOW.timestamp()),
                block_url=f"https://mempool.space/block/{height:064x}", time_utc=NOW.isoformat(),
                tx_count=100, size_mb=1.2, median_fee_sat_vb=1.0, activations=0, wakeups=0)


def transaction(address, txid="f" * 64):
    return dict(hash=txid, inputs=[{"prev_out": {"addr": address, "value": v}}
                                 for v in (5_000_000_000, 546, 547, 548)] + [{}],
                out=[{"addr": DEST, "value": 4_999_999_000}])


class ScannerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.watches = load_full_public_btc_watches(BUNDLE_DATA)

    def hit(self, address, height=TIP):
        return extract_block_wakeups({"tx": [transaction(address)]}, block(height), self.watches)[0]

    def test_registry_cache_and_allowlist(self):
        self.assertGreater(len(self.watches), 40_000)
        self.assertEqual(len(self.watches), 43109)
        self.assertIs(self.watches, load_full_public_btc_watches(BUNDLE_DATA / "."))
        for address, tier in ((PATOSHI, "3B"), (VAULT, "6A"), (BURN, "0B")):
            self.assertEqual(self.watches[address]["tier"], tier)
        serialized = json.dumps({address: dict(watch) for address, watch in self.watches.items()}, ensure_ascii=False)
        self.assertFalse(re.search(r"\b4B\b|tier4_stealth_ladder", serialized, re.I))
        self.assertNotIn(chr(0x2014), serialized)
        # A separate temporary allowlisted fixture proves private rows are rejected,
        # even if they were accidentally placed in a public file.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            registry = root / "registry"
            registry.mkdir()
            for name in PUBLIC_BTC_SCAN_FILES:
                if name.endswith(".gz"):
                    with gzip.open(registry / name, "wt") as stream:
                        stream.write("")
                else:
                    (registry / name).write_text('{"records":[]}')
            rogue = dict(tier=4, subtier="4A", is_private=True, address_or_locator=BURN)
            invalid = dict(tier=4, subtier="4B", address_or_locator=PATOSHI)
            (registry / "tier4_dormant_whales.json").write_text(json.dumps({"records": [rogue, invalid]}))
            self.assertEqual(load_full_public_btc_watches(root), {})

    def test_curated_december_7_import(self):
        cases = {
            "1HT7xU2Ngenf7D4yocz2SAcnNLW7rK8d4E": ("0B", False, True),
            "1s2iywx94HudryMHsU2g1K9x8DB1cahGc": ("0B", False, False),
            "bc1p2zffkaxp5py4fdutfdsrt6t6tcrc5ks09rkfd428hlhf4n5q8tqqwv7ahk": ("0B", True, True),
            "3PHahUrQuAA7DPdVCxjCRhyqZPPxvjVa35": ("0A", False, True),
            "1LZpj4zkgcGzGb9EuLLbwby1BPT3c1uRTy": ("1B", False, False),
            "bc1qfdjlc5p92pxzvacgc5nhn3vgtt54e98472ymxgtejaa0ttdx8lkqgy3xdq": ("0B", False, False),
            "17fQRjEudTVgexE8aDfhGyzDFEqSnnJJCA": ("0B", False, False),
        }
        for address, expected in cases.items():
            with self.subTest(address=address):
                watch = self.watches[address]
                self.assertEqual((watch.tier, watch.pubkey_exposed_at_rest, watch.proof_burn), expected)
                if watch.tier == "0B" and not watch.proof_burn:
                    self.assertNotEqual(classify_wakeup(self.hit(address), burn_corroborated=True)["verdict"], "BREAK")
        addresses = [address for address, _ in load_full_public_btc_watches(
            BUNDLE_DATA, address_scripts_only=True)]
        self.assertEqual(len(addresses), len(set(addresses)))
        self.assertEqual(set(addresses), set(self.watches))
        imported = [watch for watch in self.watches.values() if watch.canary_id.startswith("curated_")]
        self.assertEqual(len(imported), 56)
        self.assertEqual(sum(watch.pubkey_exposed_at_rest for watch in imported), 1)

    def test_public_watch_mapping_and_fresh_process_memory(self):
        watch = self.watches[PATOSHI]
        self.assertIsInstance(watch, PublicWatch)
        self.assertFalse(hasattr(watch, "__dict__"))
        self.assertEqual(dict(watch), dict(watch.items()))
        self.assertEqual(list(watch.keys()), list(watch))
        self.assertEqual(list(watch.values()), [watch[key] for key in watch])
        self.assertEqual(watch.get("tier"), "3B")
        self.assertEqual(watch.get("unknown", 42), 42)
        with self.assertRaises(KeyError):
            watch["unknown"]
        with self.assertRaises(AttributeError):
            watch.label = "modified"
        for field in ("tier", "major_tier", "label"):
            self.assertIs(watch[field], sys.intern(watch[field]))
        self.assertTrue(all(row["tier"] != "4B" for row in self.watches.values()))
        script = """
import tracemalloc
from backend.config import BUNDLE_DATA
from backend.wakeup_scanner import load_full_public_btc_watches
tracemalloc.start()
watches = load_full_public_btc_watches(BUNDLE_DATA)
assert len(watches) == 43109
_, peak = tracemalloc.get_traced_memory()
print(peak)
"""
        peak = int(subprocess.check_output([sys.executable, "-c", script], cwd=BUNDLE_DATA.parent))
        self.assertLess(peak, 35_000_000)
        dockerfile = (BUNDLE_DATA.parent / "Dockerfile").read_text(encoding="utf-8")
        dockerignore = (BUNDLE_DATA.parent / ".dockerignore").read_text(encoding="utf-8")
        self.assertIn("COPY scripts/live_canary_sweep.py scripts/live_canary_sweep.py", dockerfile)
        self.assertIn("!scripts/live_canary_sweep.py", dockerignore)

    def test_script_types(self):
        for address, expected in [(DEST, "P2WSH"), ("bc1q" + "q" * 38, "P2WPKH"),
                                  (VAULT, "P2TR"), ("3abc", "P2SH"), (PATOSHI, "P2PKH"),
                                  (None, "OTHER"), ("bc1q", "OTHER")]:
            self.assertEqual(classify_output_script(address), expected)

    def test_aggregate_inputs(self):
        hit = self.hit(PATOSHI)
        self.assertEqual(hit["amount_btc"], (5_000_000_000 + 546 + 547 + 548) / 100_000_000)
        self.assertEqual(hit["input_count"], 4)
        self.assertEqual(hit["dest_script_type"], "P2WSH")
        self.assertEqual(hit["dest_address"], DEST)
        self.assertEqual(hit["distinct_watched_addresses"], 1)
        tx = transaction(PATOSHI)
        tx["inputs"].append({"prev_out": {"addr": BURN, "value": 1}})
        hits = extract_block_wakeups({"tx": [tx]}, block(TIP), self.watches)
        self.assertEqual(len(hits), 2)
        self.assertTrue(all(hit["distinct_watched_addresses"] == 2 for hit in hits))

    def test_classifications_and_nonce_penalty(self):
        out = classify_wakeup(self.hit(PATOSHI), nonce_lsb=53)
        self.assertEqual((out["verdict"], out["concern"]), ("OWNER", "low"))
        self.assertLess(out["rule_score"], 0.01)
        self.assertIn("Non-Patoshi Nonce Byte", out["tags"])
        for term in ("53", "Patoshi", "P2WSH", "30,178", "outside"):
            self.assertIn(term, out["description"])
        for nonce in (0, 9, 19, 29, None):
            result = classify_wakeup(self.hit(PATOSHI), nonce_lsb=nonce)
            self.assertNotIn("Non-Patoshi Nonce Byte", result["tags"])
            self.assertGreater(result["rule_score"], out["rule_score"])
            self.assertIn("unverified" if nonce is None else f"nonce byte {nonce} inside", result["description"])
        self.assertEqual(_classify({"tier": "3B"}), _classify(
            {"tier": "3B", "fingerprints": {"non_patoshi_nonce_byte": False}}))
        script = classify_wakeup(self.hit(VAULT), witness_info={"witness_len": 4, "has_control_block": True})
        self.assertEqual((script["verdict"], script["concern"]), ("CUSTODY", "low"))
        self.assertIn("script path", script["description"])
        self.assertIn("4 witness items", script["description"])
        self.assertIn("control block present", script["description"])
        key = classify_wakeup(self.hit(VAULT), witness_info={"witness_len": 1, "sig_byte_len": 64, "corroborated_key_path": True})
        self.assertEqual((key["verdict"], key["concern"]), ("BREAK", "critical"))
        self.assertIn("1 witness item", key["description"])
        self.assertIn("urgent review", key["description"])
        self.assertEqual(classify_wakeup(self.hit(VAULT))["verdict"], "CUSTODY")
        miner = next(address for address, watch in self.watches.items() if watch["tier"] == "5A")
        out = classify_wakeup(self.hit(miner))
        self.assertEqual((out["verdict"], out["concern"]), ("OWNER", "low"))
        self.assertIn("single SegWit (P2WSH)", out["description"])
        self.assertIn("routine owner migration", out["description"])
        self.assertNotIn("single", classify_wakeup(dict(self.hit(miner), output_count=2))["description"])
        out = classify_wakeup(self.hit(BURN), burn_corroborated=True)
        self.assertEqual((out["verdict"], out["concern"]), ("BREAK", "critical"))

    def test_routine_cohorts_and_preserved_genuine_review(self):
        def hit(tier, **overrides):
            address = next(a for a, w in self.watches.items() if w["tier"] == tier)
            return dict(self.hit(address), **overrides)
        for script, outputs in (("P2TR", 1), ("P2PKH", 3), ("P2SH", 4)):
            wake = classify_wakeup(hit("5A", dest_script_type=script, output_count=outputs))
            self.assertEqual((wake["verdict"], wake["concern"]), ("OWNER", "low"))
        patoshi = hit("3A", dest_script_type="P2TR", output_count=3)
        self.assertEqual(classify_wakeup(patoshi, nonce_lsb=53)["concern"], "low")
        self.assertEqual(classify_wakeup(patoshi)["classification"], "Origin block nonce check pending")
        for nonce in (0, 9, 19, 29):
            self.assertEqual(classify_wakeup(patoshi, nonce_lsb=nonce)["concern"], "review")
        for tier in ("3A", "3B"):
            for script in ("P2TR", "P2WSH"):
                result = classify_wakeup(hit(tier, dest_script_type=script, output_count=1), nonce_lsb=5)
                self.assertEqual(result["verdict"], "WATCH")
        self.assertEqual(classify_wakeup(hit("6B", label="Bitcoin Puzzle #71"))["verdict"], "CREATOR")
        self.assertEqual(classify_wakeup(hit("6B", label="Bitcoin Puzzle #150"))["concern"], "review")
        self.assertEqual(classify_wakeup(hit("1A", dest_script_type="P2TR", output_count=3))["concern"], "review")
        self.assertIn(classify_wakeup(hit("2A"))["concern"], {"review", "high", "critical"})

    def test_proof_burns_candidates_and_uncorroborated(self):
        canonical = dict(self.hit(BURN), tier="0A", proof_burn=True)
        self.assertEqual(classify_wakeup(canonical)["concern"], "low")
        self.assertEqual(classify_wakeup(canonical, burn_corroborated=True)["concern"], "critical")
        for prefix in ("1Counterparty", "1Chancecoin", "1111111111111111111114oLvT2", BURN):
            address = next(a for a in self.watches if a.startswith(prefix))
            self.assertTrue(self.watches[address].proof_burn)
            self.assertEqual(classify_wakeup(self.hit(address))["concern"], "low")
            self.assertEqual(classify_wakeup(self.hit(address), burn_corroborated=True)["concern"], "critical")
        for prefix in ("3BurnBabyBurn", "1JoinTheFLooN"):
            address = next(a for a in self.watches if a.startswith(prefix))
            self.assertFalse(self.watches[address].proof_burn)
            self.assertEqual(classify_wakeup(self.hit(address), burn_corroborated=True)["concern"], "low")

    def test_taproot_parser_handles_annex_future_leaf_versions_and_malformed(self):
        for leaf in ("c0", "c1", "c2", "c3", "fe"):
            result = parse_taproot_witness(["ab", leaf + "11" * 32, "50ff"])
            self.assertTrue(result["has_control_block"])
        self.assertFalse(parse_taproot_witness(["ab", "c001"])["has_control_block"])
        self.assertIsNone(parse_taproot_witness(["not hex"]))
        for size in (63, 64, 65, 66):
            result = parse_taproot_witness(["ab" * size, "50ff"])
            self.assertEqual(result["sig_byte_len"], size)
            self.assertEqual(result["witness_len"], 1)
            self.assertEqual(classify_wakeup(self.hit(VAULT), witness_info=result)["concern"], "low")

    def test_validation_dest_exception_and_feed(self):
        watchlist = load_public_watches(BUNDLE_DATA)
        wake = classify_wakeup(self.hit(BURN), burn_corroborated=True)
        state = dict(build_fallback_heartbeat(), generated_utc=NOW.isoformat(),
                     recent_wakeups=[wake], wakeups_24h=1, flagged_wakeups_24h=1)
        self.assertNotIn(DEST, self.watches)
        self.assertEqual(read_heartbeat(encode(state), watchlist), state)
        feed = build_atom_feed(state)
        self.assertLess(feed.index(b"Critical alert"), feed.index(b"Canary sweep"))
        self.assertIn(b"1 flagged wakeups and 1 total wakeups", feed)
        for field, value in [("address", DEST), ("dest_address", "not an address"),
                             ("tx_url", "https://example.invalid"), ("concern", "other"),
                             ("description", "4B"), ("description", chr(0x2014)),
                             ("description", DEST), ("rule_score", 2), ("nonce_lsb", 256),
                             ("tier", "4B"), ("input_count", 0)]:
            bad = copy.deepcopy(state)
            bad["recent_wakeups"][0][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                read_heartbeat(encode(bad), watchlist)
        legacy = build_fallback_heartbeat()
        for key in ("block_scan_watches", "last_scanned_btc_height", "wakeups_24h",
                    "flagged_wakeups_24h", "recent_wakeups"):
            legacy.pop(key)
        for row in legacy["blocks"]:
            row.pop("wakeups")
        self.assertEqual(read_heartbeat(encode(legacy), watchlist), build_fallback_heartbeat())

    def test_merge_limit_and_expiry(self):
        wake = classify_wakeup(self.hit(BURN), burn_corroborated=True)
        entries = [dict(wake, concern="low", id=str(i), block_height=TIP + i + 1) for i in range(250)]
        stale = dict(wake, id="old", block_time_utc=(NOW - timedelta(hours=25)).isoformat())
        merged = merge_wakeups(entries + [stale, wake], [entries[-1]], NOW)
        self.assertEqual(len(merged), 200)
        self.assertEqual([item["id"] for item in merged], [str(i) for i in range(249, 50, -1)] + [wake["id"]])
        miner = next(a for a, w in self.watches.items() if w["tier"] == "5A")
        matched = classify_wakeup(self.hit(miner))
        benign = [dict(matched, id=str(i), block_height=TIP+i+1) for i in range(100)]
        self.assertIn(matched, merge_wakeups([matched], benign, NOW))

    def test_large_valid_heartbeat_keeps_matched_wakeup(self):
        watchlist = load_public_watches(BUNDLE_DATA)
        miner = next(a for a, w in self.watches.items() if w["tier"] == "5A")
        matched = classify_wakeup(self.hit(miner))
        entries = [matched]
        for i in range(100):
            txid = f"{i:064x}"
            hit = dict(self.hit(miner), txid=txid)
            entries.append(classify_wakeup(hit))
        merged = merge_wakeups([matched], entries[1:], NOW)
        state = dict(build_fallback_heartbeat(), generated_utc=NOW.isoformat(),
                     recent_wakeups=merged, wakeups_24h=101, flagged_wakeups_24h=0)
        self.assertEqual(read_heartbeat(encode(state), watchlist), state)
        self.assertIn(matched, merged)

    def test_heartbeat_budget_prioritizes_critical_and_review(self):
        critical = classify_wakeup(self.hit(BURN), burn_corroborated=True)
        review = classify_wakeup(self.hit(PATOSHI), nonce_lsb=5)
        entries = [dict(classify_wakeup(dict(self.hit(PATOSHI), txid=f"{i:064x}"), nonce_lsb=53),
                        block_time_utc=(NOW - timedelta(seconds=i)).isoformat(),
                        description="Routine movement. " * 100) for i in range(250)]
        merged = merge_wakeups([critical, review], entries, NOW)
        self.assertEqual(len(merged), 200)
        self.assertIn(critical, merged)
        self.assertIn(review, merged)
        state = dict(build_fallback_heartbeat(), generated_utc=NOW.isoformat(), recent_wakeups=merged)
        fitted = fit_heartbeat_budget(state)
        self.assertLess(len(encode(fitted)), 300_000)
        self.assertIn(critical, fitted["recent_wakeups"])
        self.assertIn(review, fitted["recent_wakeups"])
        self.assertEqual(fitted["flagged_wakeups_24h"], 1)
        self.assertEqual(fitted["wakeups_24h"], len(fitted["recent_wakeups"]))
        self.assertEqual(len(state["recent_wakeups"]), 200)
        self.assertEqual(read_heartbeat(encode(fitted), load_public_watches(BUNDLE_DATA)), fitted)
        watch = next(watch for watch in load_public_watches(BUNDLE_DATA) if watch["tier"] == "ETH-2")
        address = watch["address"]
        controllers = []
        for i in range(200):
            observed = (NOW - timedelta(seconds=i)).isoformat()
            controllers.append(dict(watch, id=f"ETH:{address}:{observed}", observed_at_utc=observed,
                                    address_url=f"https://etherscan.io/address/{address}",
                                    block_height=100, block_url="https://etherscan.io/block/100",
                                    delta_eth=1, nonce=i, note="Controller activity. " * 100))
        state = dict(build_fallback_heartbeat(), generated_utc=NOW.isoformat(),
                     recent_wakeups=[critical], activated_moves=controllers)
        fitted = fit_heartbeat_budget(state)
        self.assertLess(len(encode(fitted)), 300_000)
        self.assertEqual(fitted["recent_wakeups"], [critical])
        self.assertLess(len(fitted["activated_moves"]), len(controllers))
        self.assertEqual(fitted["new_activations_24h"], len(fitted["activated_moves"]))
        self.assertEqual(fitted["activated_moves"][0], controllers[0])
        self.assertEqual(read_heartbeat(encode(fitted), load_public_watches(BUNDLE_DATA)), fitted)

    def test_public_endpoints(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict(
            "os.environ", CANARY_RECENT_PULSE_LIVE_APPROVED="0"
        ), patch("backend.app.HEARTBEAT_PATH", Path(directory) / "missing.json"):
            with TestClient(create_app(public_settings(Path(directory)))) as client:
                for url in ("/api/live-heartbeat", "/api/recent-pulse", "/api/wakeups"):
                    response = client.get(url)
                    self.assertEqual(response.status_code, 200)
                    self.assertEqual(response.headers["Access-Control-Allow-Origin"], "*")
                    self.assertEqual(response.headers["Cache-Control"], "no-store")
                    self.assertNotIn(chr(0x2014), response.text)
                    self.assertFalse(re.search(r"\b4B\b|tier4_stealth_ladder", response.text, re.I))
                health = client.get("/api/health")
                self.assertEqual(health.status_code, 200)
                self.assertEqual(health.headers["Access-Control-Allow-Origin"], "*")
                self.assertEqual(health.headers["Cache-Control"], "no-store")
                body = health.json()
                self.assertTrue(body["ok"])
                self.assertFalse(body["scanner_running"])
                self.assertIsNone(body["last_error"])
                self.assertEqual(body["consecutive_errors"], 0)
                self.assertTrue({"btc_tip_height", "last_scanned_btc_height", "scan_lag_blocks",
                                 "heartbeat_age_seconds", "wakeups_24h", "flagged_wakeups_24h",
                                 "registry_tip_height"} <= body.keys())
                self.assertEqual(client.get("/api/wakeups").json()["block_scan_watches"], 43109)


class AsyncScannerTests(unittest.IsolatedAsyncioTestCase):
    async def test_rawblock_retry_and_gzip(self):
        session = MagicMock()
        session.request.side_effect = [response_context({}, 429), response_context({}, 503),
                                       response_context({"hash": "a" * 64, "tx": []})]
        with patch("backend.wakeup_scanner.asyncio.sleep", new_callable=AsyncMock):
            self.assertEqual(await fetch_rawblock(session, "a" * 64), {"hash": "a" * 64, "tx": []})
        self.assertEqual(session.request.call_count, 3)
        self.assertEqual(session.request.call_args.kwargs["headers"], {"Accept-Encoding": "gzip"})
        self.assertEqual(session.request.call_args.kwargs["timeout"].total, 25)

    async def test_decompressed_body_cap_before_json_decode(self):
        session = MagicMock()
        session.request.return_value = response_context({"data": "oversized"})
        session.post.return_value = response_context({"data": "oversized"})
        with patch("backend.wakeup_scanner.MAX_RESPONSE_BYTES", 8):
            with self.assertRaisesRegex(ValueError, "Oversized RPC block response"):
                await fetch_rawblock(session, "a" * 64)

    async def test_rawblock_rpc_fallback_and_conversion(self):
        digest = "a" * 64
        # The genesis public key has this known Base58Check alias.
        pubkey = ("04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61de"
                  "b649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f")
        p2pk = {"hex": "41" + pubkey + "ac"}
        segwit = {"hex": "0014" + "ab" * 20, "address": "bc1q" + "a" * 38}
        tx = {"txid": "b" * 64, "vin": [{"coinbase": "00"}],
              "vout": [{"value": 50, "scriptPubKey": p2pk}]}
        spend = {"txid": "c" * 64, "vin": [
            {"prevout": {"value": 1.00000001, "scriptPubKey": p2pk}},
            {"prevout": {"value": 0.00000003, "scriptPubKey": segwit}}],
            "vout": [{"value": 1.00000002, "scriptPubKey": segwit},
                     {"value": 0.00000001, "scriptPubKey": p2pk}]}
        rpc = {"result": {"hash": digest, "tx": [tx, spend]}, "error": None}
        for failed in ([response_context({}, 429) for _ in range(3)],
                       [TimeoutError() for _ in range(3)],
                       [response_context({"hash": "d" * 64})]):
            with self.subTest(failed=len(failed)):
                session = MagicMock()
                session.request.side_effect = failed
                session.post.return_value = response_context(rpc)
                with patch("backend.wakeup_scanner.asyncio.sleep", new_callable=AsyncMock):
                    raw = await fetch_rawblock(session, digest)
                genesis = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
                self.assertEqual(raw["tx"][0]["inputs"], [{"prev_out": None}])
                self.assertEqual(raw["tx"][0]["out"], [
                    {"addr": genesis, "script": p2pk["hex"], "value": 5_000_000_000}])
                self.assertEqual(raw["tx"][1]["inputs"], [
                    {"prev_out": {"addr": genesis, "script": p2pk["hex"], "value": 100_000_001}},
                    {"prev_out": {"addr": segwit["address"], "script": segwit["hex"], "value": 3}}])
                self.assertEqual(raw["tx"][1]["out"], [
                    {"addr": segwit["address"], "script": segwit["hex"], "value": 100_000_002},
                    {"addr": genesis, "script": p2pk["hex"], "value": 1}])
                args, kwargs = session.post.call_args
                self.assertEqual(args, ("https://bitcoin-rpc.publicnode.com",))
                self.assertEqual(kwargs["json"]["params"], [digest, 3])
                self.assertFalse(kwargs["allow_redirects"])
                self.assertEqual(kwargs["headers"], {"Accept-Encoding": "gzip"})

    async def test_rawblock_rpc_rejects_wrong_hash(self):
        session = MagicMock()
        session.request.return_value = response_context({"hash": "b" * 64, "tx": []})
        session.post.return_value = response_context({"result": {"hash": "c" * 64, "tx": []}})
        with self.assertRaisesRegex(ValueError, "Mismatched RPC block hash"):
            await fetch_rawblock(session, "a" * 64)
        session.reset_mock()
        with self.assertRaises(ValueError):
            await fetch_rawblock(session, "invalid")
        session.request.assert_not_called()
        session.post.assert_not_called()

    async def test_witness_fallback_and_annex(self):
        session = MagicMock()
        data = {"txid": "a" * 64, "status": {"confirmed": True},
                "vin": [{"prevout": {"scriptpubkey_address": VAULT},
                         "witness": ["aa", "bb", "cc", "c0" + "01" * 32, "50ff"]}]}
        session.request.side_effect = [response_context({}, 404), response_context(data)]
        result = await fetch_tx_witness_info(session, "a" * 64, VAULT)
        self.assertEqual(result, {"witness_len": 4, "has_control_block": True, "sig_byte_len": None})
        self.assertIn("blockstream.info", session.request.call_args.args[1])

    async def test_key_path_quorum_and_burn_spend_corroboration(self):
        txid = "a" * 64
        def tx(address, length):
            return {"txid": txid, "status": {"confirmed": True},
                    "vin": [{"prevout": {"scriptpubkey_address": address}, "witness": ["ab" * length]}]}
        for second, expected in ((response_context({}, 404), False), (response_context(tx(VAULT, 63)), False),
                                 (response_context(tx(BURN, 64)), False), (response_context(tx(VAULT, 64)), True)):
            session = MagicMock()
            session.request.side_effect = [response_context(tx(VAULT, 64)), second]
            result = await fetch_tx_witness_info(session, txid, VAULT)
            self.assertEqual(result["corroborated_key_path"], expected)
            self.assertEqual(session.request.call_count, 2)
        session = MagicMock()
        session.request.side_effect = [response_context(tx(VAULT, 64)), response_context(tx(BURN, 64))]
        self.assertTrue(await confirm_btc_tx_spend(session, txid, BURN))
        self.assertEqual(session.request.call_count, 2)
        session.request.side_effect = [response_context(tx(VAULT, 64)), response_context({}, 404)]
        self.assertFalse(await confirm_btc_tx_spend(session, txid, BURN))

    async def test_btc_corroboration_rejects_wrong_block_hash(self):
        txid = "a" * 64
        expected = "b" * 64
        def tx(address, digest):
            return response_context(dict(txid=txid, status=dict(confirmed=True, block_hash=digest),
                                         vin=[dict(prevout=dict(scriptpubkey_address=address),
                                                   witness=["ab" * 64])]))
        session = MagicMock()
        session.request.side_effect = [tx(VAULT, expected), tx(VAULT, "c" * 64)]
        result = await fetch_tx_witness_info(session, txid, VAULT, expected_block_hash=expected)
        self.assertFalse(result["corroborated_key_path"])
        session.request.side_effect = [tx(BURN, "c" * 64), tx(BURN, "d" * 64)]
        self.assertFalse(await confirm_btc_tx_spend(session, txid, BURN, expected_block_hash=expected))
        session.request.side_effect = [tx(BURN, "c" * 64), tx(BURN, expected)]
        self.assertTrue(await confirm_btc_tx_spend(session, txid, BURN, expected_block_hash=expected))

    async def test_unverified_witness_nonce_and_burn_advance_cursor(self):
        watches = load_full_public_btc_watches(BUNDLE_DATA)
        for address in (VAULT, PATOSHI, BURN):
            with (patch("backend.wakeup_scanner.fetch_rawblock", new_callable=AsyncMock,
                        return_value={"tx": [transaction(address)]}),
                  patch("backend.wakeup_scanner.fetch_tx_witness_info", new_callable=AsyncMock, return_value=None),
                  patch("backend.wakeup_scanner.fetch_origin_nonce_lsb", new_callable=AsyncMock, return_value=None),
                  patch("backend.wakeup_scanner.confirm_btc_tx_spend", new_callable=AsyncMock, return_value=False)):
                tip, hits = await scan_new_blocks(None, [block(TIP+1)], watches, after_height=TIP)
                self.assertEqual(tip, TIP+1)
                self.assertEqual(hits[0]["concern"], "low")
        with (patch("backend.wakeup_scanner.fetch_rawblock", new_callable=AsyncMock,
                    return_value={"tx": [transaction(BURN)]}),
              patch("backend.wakeup_scanner.confirm_btc_tx_spend", new_callable=AsyncMock, return_value=True)):
            tip, hits = await scan_new_blocks(None, [block(TIP+1)], watches, after_height=TIP)
            self.assertEqual(tip, TIP+1)
            self.assertEqual(hits[0]["concern"], "critical")

    async def test_nonce_cache_and_fallback(self):
        session = MagicMock()
        digest = response_context({})
        async def chunks(_size):
            yield b"a" * 64
        digest.__aenter__.return_value.content.iter_chunked = chunks
        session.request.side_effect = [response_context({}, 404), digest, response_context({"nonce": 309})]
        cache = {}
        self.assertEqual(await fetch_origin_nonce_lsb(session, 30178, cache), 53)
        self.assertEqual(await fetch_origin_nonce_lsb(session, 30178, cache), 53)
        self.assertEqual(session.request.call_count, 3)

    async def test_scan_bounds_gap_and_on_demand_enrichment(self):
        watches = load_full_public_btc_watches(BUNDLE_DATA)
        blocks = [block(height) for height in range(TIP - 20, TIP + 1)]
        async def raw(_session, digest):
            height = int(digest, 16)
            if height == TIP - 1:
                raise TimeoutError()
            address = PATOSHI if height == TIP else VAULT if height == TIP - 2 else BURN
            return {"tx": [transaction(address, digest)]}
        with (patch("backend.wakeup_scanner.fetch_rawblock", side_effect=raw) as fetch,
              patch("backend.wakeup_scanner.fetch_tx_witness_info", new_callable=AsyncMock,
                    return_value={"witness_len": 1, "sig_byte_len": 64, "corroborated_key_path": True}) as witness,
              patch("backend.wakeup_scanner.fetch_origin_nonce_lsb", new_callable=AsyncMock,
                    return_value=53) as nonce):
            tip, hits = await scan_new_blocks(None, blocks, watches, max_blocks=3)
            self.assertEqual(tip, TIP - 2)
            self.assertEqual(len(hits), 2)
            self.assertEqual(fetch.await_count, 3)
            witness.assert_awaited_once()
            nonce.assert_awaited_once()
            fetch.reset_mock()
            tip, hits = await scan_new_blocks(None, blocks, watches, after_height=TIP)
            self.assertEqual((tip, hits), (TIP, []))
            fetch.assert_not_awaited()

    async def test_sequential_scan_retries_exact_gap_and_releases_rawblock(self):
        import weakref
        class Raw(dict):
            pass
        refs = []
        failed = False
        async def raw(_session, digest):
            nonlocal failed
            self.assertTrue(all(ref() is None for ref in refs))
            height = int(digest, 16)
            if height == TIP + 1 and not failed:
                failed = True
                raise TimeoutError()
            result = Raw(tx=[])
            refs.append(weakref.ref(result))
            await asyncio.sleep(0)
            return result
        blocks = [block(h) for h in range(TIP + 1, TIP + 3)]
        with patch("backend.wakeup_scanner.fetch_rawblock", side_effect=raw) as fetch:
            tip, _ = await scan_new_blocks(None, blocks, {}, after_height=TIP)
            self.assertEqual(tip, TIP)
            self.assertEqual(fetch.await_count, 2)
            fetch.reset_mock()
            tip, _ = await scan_new_blocks(None, blocks, {}, after_height=tip)
            self.assertEqual(tip, TIP + 2)
            self.assertEqual(fetch.await_args_list[0].args[1], blocks[0]["hash"])
        self.assertTrue(all(ref() is None for ref in refs))

    async def test_old_gap_catches_up_without_skipping(self):
        client = MagicMock(spec=PublicChainClient)
        client.session = MagicMock()
        current = [block(h) for h in range(TIP+20, TIP+38)]
        historical = [block(h) for h in range(TIP+1, TIP+19)]
        client.blocks = AsyncMock(side_effect=[current, historical])
        client.btc_usd = AsyncMock(return_value=None)
        previous = dict(build_fallback_heartbeat(), last_scanned_btc_height=TIP)
        with patch("backend.wakeup_scanner.fetch_rawblock", new_callable=AsyncMock,
                   return_value={"tx": []}) as fetch:
            state = await refresh_blocks(client, previous, {}, now=NOW)
        self.assertEqual(state["last_scanned_btc_height"], TIP+18)
        self.assertEqual(state["btc_tip_height"], TIP+37)
        self.assertEqual(fetch.await_args_list[0].args[1], historical[0]["hash"])
        client.blocks.assert_awaited_with(end_height=TIP+18)

    async def test_tip_provider_failover(self):
        session = MagicMock()
        plain = response_context({})
        plain.__aenter__.return_value.text = AsyncMock(return_value=str(TIP))
        session.request.side_effect = [response_context({}, 503), plain]
        client = PublicChainClient(session)
        self.assertEqual(await client.tip_height(), TIP)
        self.assertEqual([call.args[1] for call in session.request.call_args_list],
                         ["https://mempool.space/api/blocks/tip/height",
                          "https://blockstream.info/api/blocks/tip/height"])
        session.request.side_effect = [response_context({}, 404), response_context({}, 404),
                                       response_context({"height": TIP+1})]
        self.assertEqual(await client.tip_height(), TIP+1)
        self.assertEqual(session.request.call_args.args[1], "https://blockchain.info/latestblock")

    async def test_ethereum_rpc_failover(self):
        from scripts.live_canary_sweep import ETH_RPC_OPERATORS
        session = MagicMock()
        rows = [{"id": i, "result": hex(i+11)} for i in range(2)]
        block_response = {"result": {"number": "0xa", "hash": "0x" + "a" * 64}}
        session.request.side_effect = [response_context({}, 404), response_context(block_response), response_context(rows)]
        client = PublicChainClient(session)
        tip, stats = await client.ethereum(["0x" + "a"*40])
        self.assertEqual(tip, 10)
        self.assertEqual(stats["0x" + "a"*40], {"nonce": 11, "balance_wei": 12})
        self.assertEqual(client.eth_operator, "publicnode")
        self.assertEqual([call.args[1] for call in session.request.call_args_list],
                         [*ETH_RPC_OPERATORS[0][1], ETH_RPC_OPERATORS[0][1][1]])
        session.request.side_effect = [response_context({}, 404)] * 4
        with self.assertRaises(ValueError):
            await PublicChainClient(session).ethereum([])

    async def test_refresh_batches_counts_and_cursor(self):
        client = MagicMock(spec=PublicChainClient)
        client.session = MagicMock()
        client.blocks = AsyncMock(return_value=[block(h) for h in range(TIP-17, TIP+1)])
        client.btc_usd = AsyncMock(return_value=42000)
        client.price_source = "coinbase"
        watches = load_full_public_btc_watches(BUNDLE_DATA)
        updates = AsyncMock()
        async def raw(_session, digest):
            return {"tx": [transaction(BURN, digest)]}
        with (patch("backend.wakeup_scanner.fetch_rawblock", side_effect=raw) as fetch,
              patch("backend.wakeup_scanner.confirm_btc_tx_spend", new_callable=AsyncMock, return_value=True)):
            state = await refresh_blocks(client, build_fallback_heartbeat(), watches, now=NOW, on_update=updates)
            self.assertEqual(fetch.await_count, 18)
            self.assertEqual(updates.await_count, 6)
            self.assertEqual(state["last_scanned_btc_height"], TIP)
            self.assertEqual(state["flagged_wakeups_24h"], 18)
            self.assertEqual(len(state["blocks"]), 15)
            self.assertTrue(all(b["activations"] == b["wakeups"] == 1 for b in state["blocks"]))
            self.assertEqual(read_heartbeat(encode(state), load_public_watches(BUNDLE_DATA)), state)
            fetch.reset_mock()
            again = await refresh_blocks(client, state, watches, now=NOW + timedelta(minutes=1))
            fetch.assert_not_awaited()
            self.assertEqual(again["recent_wakeups"], state["recent_wakeups"])
            self.assertEqual(again["blocks"], state["blocks"])

    async def test_refresh_reorg_discards_orphaned_btc_activation(self):
        client = MagicMock(spec=PublicChainClient)
        client.session = MagicMock()
        blocks = [block(h) for h in range(TIP-14, TIP+1)]
        replacement = dict(blocks[-1], hash="a" * 64,
                           block_url="https://mempool.space/block/" + "a" * 64)
        client.blocks = AsyncMock(return_value=blocks[:-1] + [replacement])
        client.btc_usd = AsyncMock(return_value=42000)
        client.price_source = "coinbase"
        move = dict(chain="BTC", tier="0B", address=BURN, txid="f" * 64, block_height=TIP,
                    block_url=blocks[-1]["block_url"], block_time_utc=NOW.isoformat(),
                    observed_at_utc=NOW.isoformat())
        surviving = dict(move, block_height=TIP-1, block_url=blocks[-2]["block_url"])
        state = dict(build_fallback_heartbeat(), blocks=blocks, last_scanned_btc_height=TIP,
                     activated_moves=[move, surviving], new_activations_24h=2)
        with patch("backend.wakeup_scanner.fetch_rawblock", new_callable=AsyncMock, return_value={"tx": []}):
            result = await refresh_blocks(client, state, {}, now=NOW)
        self.assertEqual(result["activated_moves"], [surviving])
        self.assertEqual(result["new_activations_24h"], 1)
        self.assertEqual(result["last_scanned_btc_height"], TIP)

    async def test_daemon_background_publishes_and_stops(self):
        with tempfile.TemporaryDirectory() as directory:
            heartbeat = LiveHeartbeat(Path(directory) / "absent.json", live_approved=True)
            state = dict(build_fallback_heartbeat(), generated_utc=NOW.isoformat().replace("+00:00", "Z"),
                         source="live_scan", blocks=[block(h) for h in range(TIP-14, TIP+1)])
            event = asyncio.Event()
            sweep_event = asyncio.Event()
            callback = MagicMock()
            async def refresh(_client, previous, _watches, **kwargs):
                await kwargs["on_update"](state, [])
                event.set()
                return state
            async def sweep(*args, **kwargs):
                sweep_event.set()
                raise ValueError("Synthetic unavailable address provider")
            with (patch("backend.live_heartbeat.aiohttp.ClientSession"),
                  patch.object(LiveHeartbeat, "_hydrate", new_callable=AsyncMock),
                  patch.object(PublicChainClient, "tip_height", new_callable=AsyncMock, return_value=TIP),
                  patch("scripts.live_canary_sweep.refresh_blocks", side_effect=refresh),
                  patch("scripts.live_canary_sweep.sweep_addresses", side_effect=sweep) as address_sweep):
                await heartbeat.start(callback)
                await asyncio.wait_for(event.wait(), 1)
                await asyncio.wait_for(sweep_event.wait(), 1)
                self.assertEqual(await heartbeat.report(), state)
                callback.assert_called()
                address_sweep.assert_awaited_once()
                await heartbeat.stop()
                self.assertIsNone(heartbeat._task)

    async def test_daemon_hydrates_survives_errors_and_polls_immediately(self):
        with tempfile.TemporaryDirectory() as directory:
            heartbeat = LiveHeartbeat(Path(directory) / "missing.json", live_approved=True)
            remote = dict(build_fallback_heartbeat(), generated_utc=NOW.isoformat(),
                          source="live_scan", btc_tip_height=TIP, last_scanned_btc_height=TIP,
                          blocks=[block(h) for h in range(TIP-14, TIP+1)])
            session = MagicMock()
            context = response_context({})
            async def chunks(_size):
                yield encode(remote)
            context.__aenter__.return_value.content.iter_chunked = chunks
            session.get.return_value = context
            ticks = asyncio.Queue()
            resume = asyncio.Queue()
            async def pause(delay):
                if delay <= 20:
                    ticks.put_nowait(delay)
                    await resume.get()
                else:
                    await asyncio.Event().wait()
            clock = [0]
            async def refresh(_client, previous, _watches, **kwargs):
                if refresh_mock.await_count == 1:
                    self.assertEqual(previous, remote)
                    raise RuntimeError("https://secret.invalid/private")
                height = TIP + (1 if refresh_mock.await_count >= 3 else 0)
                state = dict(remote, btc_tip_height=height, last_scanned_btc_height=height,
                             blocks=[block(h) for h in range(height-14, height+1)])
                await kwargs["on_update"](state, [])
                return state
            async def address(*args, **kwargs):
                await asyncio.Event().wait()
            with (patch("backend.live_heartbeat.aiohttp.ClientSession") as factory,
                  patch.object(PublicChainClient, "tip_height", new_callable=AsyncMock,
                               side_effect=[TIP, TIP, TIP, TIP+1, TIP+1]),
                  patch("scripts.live_canary_sweep.refresh_blocks", side_effect=refresh) as refresh_mock,
                  patch("scripts.live_canary_sweep.sweep_addresses", side_effect=address),
                  patch("backend.live_heartbeat.monotonic", side_effect=lambda: clock[0]),
                  patch("backend.live_heartbeat.asyncio.sleep", side_effect=pause)):
                factory.return_value.__aenter__.return_value = session
                await heartbeat.start()
                try:
                    await asyncio.wait_for(ticks.get(), 2)
                    health = heartbeat.health_status()
                    self.assertTrue(health["scanner_running"])
                    self.assertEqual(health["consecutive_errors"], 1)
                    self.assertEqual(health["last_error"], "RuntimeError")
                    self.assertEqual(await heartbeat.report(), remote)
                    self.assertEqual(session.get.call_args.kwargs["timeout"].total, 4)
                    resume.put_nowait(None)
                    await asyncio.wait_for(ticks.get(), 2)
                    self.assertEqual(heartbeat.health_status()["consecutive_errors"], 0)
                    self.assertIsNone(heartbeat.health_status()["last_error"])
                    resume.put_nowait(None)
                    await asyncio.wait_for(ticks.get(), 2)
                    self.assertEqual(refresh_mock.await_count, 2)
                    resume.put_nowait(None)
                    await asyncio.wait_for(ticks.get(), 2)
                    self.assertEqual(refresh_mock.await_count, 3)
                    self.assertEqual(heartbeat.health_status()["btc_tip_height"], TIP+1)
                    clock[0] = 180
                    resume.put_nowait(None)
                    await asyncio.wait_for(ticks.get(), 2)
                    self.assertEqual(refresh_mock.await_count, 4)
                finally:
                    await heartbeat.stop()

    async def test_unexpected_address_error_does_not_kill_daemon(self):
        with tempfile.TemporaryDirectory() as directory:
            heartbeat = LiveHeartbeat(Path(directory) / "missing.json", live_approved=True)
            state = dict(build_fallback_heartbeat(), generated_utc=NOW.isoformat(),
                         source="live_scan", btc_tip_height=TIP, last_scanned_btc_height=TIP,
                         blocks=[block(h) for h in range(TIP-14, TIP+1)])
            address_wait = asyncio.Event()
            address_resume = asyncio.Event()
            recovered = asyncio.Event()
            async def refresh(_client, _previous, _watches, **kwargs):
                await kwargs["on_update"](state, [])
                return state
            async def sweep(*args, **kwargs):
                if address_mock.await_count == 1:
                    raise RuntimeError("Synthetic unexpected error")
                recovered.set()
                await asyncio.Event().wait()
            # After the address retry is released, block polling remains parked.
            async def sleep(delay):
                if delay <= 20:
                    await asyncio.Event().wait()
                else:
                    address_wait.set()
                    await address_resume.wait()
            with (patch("backend.live_heartbeat.aiohttp.ClientSession"),
                  patch.object(LiveHeartbeat, "_hydrate", new_callable=AsyncMock),
                  patch.object(PublicChainClient, "tip_height", new_callable=AsyncMock, return_value=TIP),
                  patch("scripts.live_canary_sweep.refresh_blocks", side_effect=refresh),
                  patch("scripts.live_canary_sweep.sweep_addresses", side_effect=sweep) as address_mock,
                  patch("backend.live_heartbeat.asyncio.sleep", side_effect=sleep)):
                await heartbeat.start()
                try:
                    await asyncio.wait_for(address_wait.wait(), 2)
                    self.assertTrue(heartbeat.health_status()["scanner_running"])
                    self.assertEqual(heartbeat.health_status()["last_error"], "RuntimeError")
                    address_resume.set()
                    await asyncio.wait_for(recovered.wait(), 2)
                    self.assertEqual(address_mock.await_count, 2)
                    self.assertTrue(heartbeat.health_status()["scanner_running"])
                finally:
                    await heartbeat.stop()

    async def test_provider_fallback_and_full_block_window(self):
        from scripts.live_canary_sweep import BLOCKS_URL, BLOCKSTREAM, MEMPOOL, PRICES_URL
        session = MagicMock()
        def rows(start):
            return [dict(height=h, id=f"{h:064x}", timestamp=int(NOW.timestamp()),
                         tx_count=100, size=1234567) for h in range(start, start - 10, -1)]
        session.request.side_effect = [response_context({}, 404), response_context(rows(TIP)),
                                       response_context(rows(TIP-10)), response_context({}, 404),
                                       response_context({"USD": 43000}), response_context({"data": {"amount": "44000"}})]
        client = PublicChainClient(session)
        blocks = await client.blocks()
        self.assertEqual([b["height"] for b in blocks], list(range(TIP-17, TIP+1)))
        self.assertEqual([call.args[1] for call in session.request.call_args_list],
                         [BLOCKS_URL, BLOCKSTREAM + "/blocks", f"{BLOCKSTREAM}/blocks/{TIP-10}"])
        self.assertEqual(await client.btc_usd(), 43000)
        self.assertEqual(client.price_source, "mempool.space")
        self.assertEqual(await client.btc_usd(), 44000)
        self.assertEqual(client.price_source, "coinbase")
        self.assertEqual([call.args[1] for call in session.request.call_args_list][-3:],
                         [PRICES_URL, MEMPOOL + "/api/v1/prices", PRICES_URL])

    async def test_app_callback_publishes_sse_and_live_pulse(self):
        import httpx
        with tempfile.TemporaryDirectory() as directory, patch.dict(
            "os.environ", CANARY_RECENT_PULSE_LIVE_APPROVED="1"
        ), patch("backend.app.HEARTBEAT_PATH", Path(directory) / "missing.json"), patch.object(
            LiveHeartbeat, "start", new_callable=AsyncMock
        ) as start:
            app = create_app(public_settings(Path(directory)))
            async with app.router.lifespan_context(app):
                watch = load_full_public_btc_watches(BUNDLE_DATA)
                hit = extract_block_wakeups({"tx": [transaction(BURN)]}, block(TIP+1), watch)[0]
                wake = classify_wakeup(hit, burn_corroborated=True)
                blocks = [block(h) for h in range(TIP-13, TIP+2)]
                blocks[-1].update(activations=1, wakeups=1)
                state = dict(build_fallback_heartbeat(), source="live_scan", generated_utc=NOW.isoformat(),
                             btc_tip_height=TIP+1, last_scanned_btc_height=TIP+1, blocks=blocks,
                             wakeups_24h=1, flagged_wakeups_24h=1, recent_wakeups=[wake])
                app.state.live_heartbeat._live = state
                viewer = app.state.hub.connect()
                callback = start.await_args.kwargs["on_update"]
                with patch.object(app.state.push, "dispatch") as dispatch:
                    callback(state, [wake])
                    callback(state, [wake])
                    dispatch.assert_called_once()
                    saved = dispatch.call_args.args[0]
                    from backend.verdict_engine import verify_oracle_envelope
                    self.assertTrue(verify_oracle_envelope(saved, app.state.keys["oracle_public_b64"]))
                    self.assertFalse(saved["is_simulated"])
                    self.assertEqual(saved["id"], wake["id"])
                    self.assertEqual(app.state.db.proof_break_events(), 1)
                    self.assertEqual([event for event in app.state.db.recent_events(100) if event["id"] == wake["id"]], [saved])
                name, summary = viewer.queue.get_nowait()
                self.assertEqual(name, "heartbeat")
                self.assertEqual(summary["recent_wakeups"], [wake])
                self.assertEqual(summary["activated_moves"], state["activated_moves"])
                self.assertEqual(summary["new_activations_24h"], state["new_activations_24h"])
                self.assertEqual(viewer.queue.get_nowait(), ("wakeup", wake))
                async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as client:
                    health = await client.get("/api/health")
                    self.assertEqual(health.json()["tip_height"], TIP+1)
                    self.assertEqual(health.json()["registry_tip_height"], TIP)
                    self.assertEqual(health.json()["scan_lag_blocks"], 0)
                    self.assertEqual(health.json()["wakeups_24h"], 1)
                    pulse = (await client.get("/api/recent-pulse")).json()
                    self.assertEqual(pulse["hours"]["tip_height"], TIP+1)
                    self.assertEqual(pulse["hours"]["blocks"][-1]["wakeups"], 1)
                    self.assertEqual(pulse["hours"]["blocks"][-1]["canary_breaks"], 1)
                    for endpoint in ("/api/live-heartbeat", "/api/wakeups"):
                        response = await client.get(endpoint)
                        self.assertEqual(response.json()["recent_wakeups"], [wake])
                        self.assertEqual(response.headers["Access-Control-Allow-Origin"], "*")

    async def test_independent_daemon_poll_cadences(self):
        from backend.live_heartbeat import HEARTBEAT_PATH
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "heartbeat.json"
            previous = read_heartbeat(HEARTBEAT_PATH.read_bytes(), load_public_watches(BUNDLE_DATA))
            now = datetime.now(UTC)
            previous["generated_utc"] = (now - timedelta(minutes=6)).isoformat()
            # This synthetic current-generation heartbeat uses current registry coverage.
            previous["block_scan_watches"] = len(load_full_public_btc_watches(BUNDLE_DATA))
            previous["hourly"][-1]["checked_at_utc"] = previous["generated_utc"]
            # Advancing the fixture timestamp must also expire historical wakeups.
            recent = merge_wakeups(previous["recent_wakeups"], [], now - timedelta(minutes=6))
            previous.update(recent_wakeups=recent, wakeups_24h=len(recent),
                            flagged_wakeups_24h=sum(w["concern"] in {"high", "critical"} for w in recent))
            path.write_bytes(encode(previous))
            heartbeat = LiveHeartbeat(path, live_approved=True)
            started = asyncio.Event()
            waits = []
            async def pause(delay):
                waits.append(delay)
                if len(waits) == 2:
                    started.set()
                await asyncio.Event().wait()
            async def refresh(_client, before, _watches, **kwargs):
                state = dict(before, generated_utc=datetime.now(UTC).isoformat())
                await kwargs["on_update"](state, [])
                return state
            async def sweep(*args, **kwargs):
                state = dict(args[-1])
                state["eth_tip_block"] += 1
                return state, {}
            with (patch("backend.live_heartbeat.aiohttp.ClientSession"),
                  patch.object(LiveHeartbeat, "_hydrate", new_callable=AsyncMock),
                  patch.object(PublicChainClient, "tip_height", new_callable=AsyncMock, return_value=TIP),
                  patch("scripts.live_canary_sweep.refresh_blocks", side_effect=refresh),
                  patch("scripts.live_canary_sweep.sweep_addresses", side_effect=sweep) as poll,
                  patch("backend.live_heartbeat.asyncio.sleep", side_effect=pause)):
                await heartbeat.start()
                await asyncio.wait_for(started.wait(), 2)
                self.assertEqual(poll.await_count, 1)
                self.assertEqual((await heartbeat.report())["eth_tip_block"], previous["eth_tip_block"]+1)
                self.assertTrue(19 <= min(waits) <= 20)
                self.assertTrue(299 <= max(waits) <= 300)
                await heartbeat.stop()
