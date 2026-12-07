"""Offline coverage for the public heartbeat and its API."""

import asyncio
import json
import re
import tempfile
import unittest
import xml.etree.ElementTree as ET
from collections import Counter
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

from fastapi.testclient import TestClient

from backend.app import create_app
from backend.config import BUNDLE_DATA
from backend.live_heartbeat import LiveHeartbeat, build_fallback_heartbeat, read_heartbeat
from backend.wallet_checker import validate_address
from public_fixtures import public_settings
from scripts.live_canary_sweep import (
    BALANCE_URL, BLOCKSTREAM, BLOCKS_URL, ETH_RPC, MEMPOOL, PRICES_URL, PublicChainClient, build_atom_feed, encode, iso,
    activated, btc_move, detect_moves, load_public_watches, rolling_hourly,
    rolling_moves, run_sweep,
)


START = datetime(2026, 12, 4, 21, 17, tzinfo=UTC)
TIP = 978792
ETH_TIP = 26559599
HISTORICAL_TXID = "a" * 64
LIVE_TXID = "b" * 64
GENESIS = "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"


def digest(height):
    return f"{height:064x}"


def response_context(payload, status=200, headers=None):
    response = MagicMock(status=status, headers=headers or {})
    response.json = AsyncMock(return_value=payload)
    async def chunks(_size):
        yield json.dumps(payload).encode()
    response.content.iter_chunked = chunks
    context = MagicMock()
    context.__aenter__.return_value = response
    return context


class MockChains:
    def __init__(self, watches):
        self.watches = watches
        self.btc = {w["address"]: (0, 100_000_000) for w in watches if w["chain"] == "BTC"}
        self.eth = {w["address"]: (0, 10**18) for w in watches if w["chain"] == "ETH"}
        self.transactions = {}
        self.tip = TIP
        self.eth_tip = ETH_TIP
        self.eth_secondary = None
        self.eth_history = {}
        self.rpc_calls = []
        self.price = 43800.25

    def tx(self, address, txid, height, *, confirmed=True):
        self.transactions[address] = [dict(
            txid=txid, status=dict(confirmed=confirmed, block_height=height,
                                  block_hash=digest(height), block_time=int(START.timestamp())),
            vin=[dict(prevout=dict(scriptpubkey_address=address, value=50_000_000)),
                 dict(prevout=dict(scriptpubkey_address="unrelated", value=40_000_000))],
        )]

    def request(self, method, url, **kwargs):
        if kwargs["allow_redirects"]:
            raise AssertionError("Unexpected redirect")
        if url.startswith("https://blockchain.info/rawblock/"):
            return response_context({"hash": url.rsplit("/", 1)[1], "tx": []})
        if url == MEMPOOL + "/api/v1/prices":
            return response_context({})
        if url == PRICES_URL:
            return response_context({"data": {"amount": str(self.price)}})
        if url == BLOCKS_URL or url.startswith(BLOCKS_URL + "/"):
            start = self.tip if url == BLOCKS_URL else int(url.rsplit("/", 1)[1])
            return response_context([
                dict(height=height, id=digest(height), timestamp=int(START.timestamp()) - (self.tip - height) * 600,
                     tx_count=3000, size=1_600_000, extras=dict(medianFee=6.5))
                for height in range(start, start - 10, -1)
            ])
        if url in (ETH_RPC, "https://eth.drpc.org", "https://eth.meowrpc.com"):
            payload = kwargs["json"]
            self.rpc_calls.append(payload)
            if isinstance(payload, dict):
                if payload["method"] == "eth_getBalance":
                    address, tag = payload["params"]
                    return response_context({"result": hex(self.eth_history[int(tag, 16)][address][1])})
                assert payload["method"] == "eth_getBlockByNumber"
                tag = payload["params"][0]
                height = self.eth_tip if tag == "finalized" else int(tag, 16)
                return response_context({"result": {"number": hex(height), "hash": "0x" + digest(height)}})
            rows = []
            for call in payload:
                address, tag = call["params"]
                assert int(tag, 16) == self.eth_tip and address in self.eth
                values = self.eth if url == ETH_RPC or self.eth_secondary is None else self.eth_secondary
                nonce, balance = values[address]
                value = nonce if call["method"] == "eth_getTransactionCount" else balance
                rows.append(dict(jsonrpc="2.0", id=call["id"], result=hex(value)))
            if url == ETH_RPC:
                self.eth_history.setdefault(self.eth_tip, self.eth.copy())
            return response_context(list(reversed(rows)))
        if url == BALANCE_URL:
            addresses = kwargs["params"]["active"].split("|")
            assert len(addresses) <= 45
            return response_context({
                address: dict(final_balance=self.btc[address][1],
                              total_received=self.btc[address][1] + self.btc[address][0] * 50_000_000,
                              n_tx=3 + self.btc[address][0])
                for address in addresses
            })
        if url.startswith(BLOCKSTREAM + "/address/"):
            address = url.split("/")[5]
            if address not in self.btc:
                raise AssertionError("Address outside the public watch set")
            if url.endswith("/txs"):
                return response_context(self.transactions.get(address, []))
        raise AssertionError("Unexpected chain request")


class SweepTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.watches = load_public_watches(BUNDLE_DATA)
        self.bundle = Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.bundle / "registry").symlink_to(BUNDLE_DATA / "registry", target_is_directory=True)
        for name in ("Lost Eth.csv", "lost_eth_live_audit_2026-12-04.json"):
            (self.bundle / name).symlink_to(BUNDLE_DATA / name)
        self.heartbeat = self.bundle / "live-heartbeat.json"
        self.chains = MockChains(self.watches)
        session = MagicMock()
        session.request.side_effect = self.chains.request
        self.mock_session = self.enterContext(patch("scripts.live_canary_sweep.aiohttp.ClientSession"))
        self.mock_session.return_value.__aenter__.return_value = session
        self.session = session

    async def sweep(self, now, initialize=False):
        with patch("scripts.live_canary_sweep.asyncio.sleep", new_callable=AsyncMock):
            return await run_sweep(self.bundle, self.heartbeat, init_baseline=initialize, now=now)

    def test_public_watches(self):
        self.assertEqual(len(self.watches), 135)
        self.assertEqual(len({watch["address"] for watch in self.watches}), 135)
        self.assertEqual(Counter(watch["chain"] for watch in self.watches), {"BTC": 127, "ETH": 8})
        tiers = Counter(watch["tier"] for watch in self.watches)
        self.assertEqual((tiers["6A"], tiers["6B"], tiers["ETH-1"], tiers["ETH-2"]), (4, 77, 2, 6))
        self.assertNotIn("4B", tiers)
        for watch in self.watches:
            self.assertEqual(validate_address(watch["address"])[1], watch["chain"])
        read_bytes = Path.read_bytes
        with patch.object(Path, "read_bytes", autospec=True, side_effect=read_bytes) as reads:
            self.assertEqual(load_public_watches(self.bundle), self.watches)
            self.assertEqual(
                {call.args[0].name for call in reads.call_args_list},
                {"tier0_physics_burns.json", "tier1_confirmed_lost.json", "tier2_satoshi_canonical.json",
                 "tier6_math_canaries.json", "lost_eth_live_audit_2026-12-04.json"},
            )
        # A synthetic private address and tier are rejected by the publication gate.
        bad = build_fallback_heartbeat()
        bad["activated_moves"] = [dict(address="1BoatSLRHtKNngkdXEeobR76b53LETtpyT", tier="4B")]
        bad["new_activations_24h"] = 1
        with self.assertRaises(ValueError):
            read_heartbeat(encode(bad), self.watches)

    async def test_baseline_and_btc_eth_activations_reconcile_without_duplicates(self):
        vault = next(w for w in self.watches if w["tier"] == "6A")["address"]
        btc = next(w for w in self.watches if w["tier"] == "6B")["address"]
        eth = next(w for w in self.watches if w["tier"] == "ETH-1")["address"]
        self.chains.btc[vault] = (3, 100_000_000)
        self.chains.tx(vault, HISTORICAL_TXID, TIP - 5)
        initial = await self.sweep(START, initialize=True)
        baseline = json.loads((self.bundle / "live_watch_baseline.json").read_bytes())
        self.assertEqual(len(baseline["watches"]), 135)
        self.assertEqual(baseline["watches"][vault]["total_sent_sats"], 150_000_000)
        self.assertEqual(initial["new_activations_24h"], 0)
        self.assertEqual(len(initial["hourly"]), 1)
        self.assertEqual(len(initial["blocks"]), 15)
        self.assertEqual(initial["blocks"][-1]["block_url"], MEMPOOL + "/block/" + digest(TIP))
        historical = initial["recent_verified_moves"][0]
        self.assertEqual(historical["tx_url"], MEMPOOL + "/tx/" + HISTORICAL_TXID)
        self.assertEqual(historical["amount_btc"], 0.5)
        self.assertEqual(len(self.chains.rpc_calls[1]), 16)
        self.assertEqual(self.session.request.call_count, 27)
        self.assertEqual(initial["btc_usd_live"], 43800.25)
        self.assertEqual(initial["btc_usd_source"], "coinbase")
        self.chains.price = 45001

        self.chains.btc[btc] = (1, 50_000_000)
        self.chains.eth_tip += 1
        self.chains.eth[eth] = (1, 500_000_000_000_000_000)
        self.chains.tip += 2
        self.chains.tx(btc, LIVE_TXID, self.chains.tip)
        second = await self.sweep(START + timedelta(hours=1))
        self.assertEqual(second["new_activations_24h"], 2)
        self.assertEqual(second["btc_usd_live"], 45001.0)
        self.assertIsInstance(second["btc_usd_live"], float)
        self.assertEqual(second["hourly"][-1]["new_activations"], 2)
        self.assertEqual(second["blocks"][-1]["activations"], 0)
        self.assertEqual(second["blocks"][-1]["wakeups"], 0)
        btc_move, eth_move = (next(m for m in second["activated_moves"] if m["chain"] == chain)
                              for chain in ("BTC", "ETH"))
        self.assertEqual((btc_move["txid"], btc_move["tx_url"]), (LIVE_TXID, MEMPOOL + "/tx/" + LIVE_TXID))
        self.assertEqual(btc_move["block_url"], MEMPOOL + "/block/" + digest(self.chains.tip))
        self.assertEqual(btc_move["amount_btc"], 0.5)
        self.assertEqual(eth_move["address_url"], "https://etherscan.io/address/" + eth)
        self.assertEqual(eth_move["block_url"], f"https://etherscan.io/block/{self.chains.eth_tip}")
        self.assertEqual((eth_move["nonce"], eth_move["delta_eth"]), (1, 0.5))

        feed = (self.bundle / "feed.xml").read_bytes()
        self.assertEqual(feed, build_atom_feed(second))
        self.assertFalse(re.search(rb"\b4B\b", feed))
        self.assertNotIn(chr(0x2014).encode(), feed)
        ns = {"a": "http://www.w3.org/2005/Atom"}
        root = ET.fromstring(feed)
        entries = root.findall("a:entry", ns)
        self.assertEqual(len(entries), 4)
        self.assertTrue(all(item.findtext("a:title", namespaces=ns).startswith("[ACTIVATED]")
                            for item in entries[:2]))
        links = [item.find("a:link", ns).get("href") for item in entries]
        self.assertIn(btc_move["tx_url"], links[:2])
        self.assertIn(eth_move["address_url"], links[:2])
        self.assertEqual(entries[2].findtext("a:title", namespaces=ns),
                         f"Canary sweep: 2 new activations across 135 watches (BTC #{self.chains.tip})")
        self.assertIn("#live-activity-strip", links[2])
        self.assertEqual(links[3], historical["tx_url"])
        self.assertEqual(root.find("a:link[@rel='self']", ns).get("href"),
                         "https://jconorgrogan.github.io/crypto-canary/feed.xml")

        self.session.request.reset_mock()
        same_hour = await self.sweep(START + timedelta(hours=1, minutes=10))
        self.assertEqual(self.session.request.call_count, 8)
        self.assertEqual(sum(call.args[1] == BALANCE_URL for call in self.session.request.call_args_list), 3)
        self.assertEqual(len(same_hour["hourly"]), 2)
        self.assertEqual(same_hour["hourly"][-1]["new_activations"], 2)
        self.assertEqual(same_hour["activated_moves"], second["activated_moves"])
        self.assertEqual(same_hour["recent_verified_moves"], initial["recent_verified_moves"])
        self.assertEqual(len(self.chains.rpc_calls), 9)
        self.assertEqual(read_heartbeat(self.heartbeat.read_bytes(), self.watches), same_hour)

        expired = await self.sweep(START + timedelta(hours=26))
        self.assertEqual(expired["new_activations_24h"], 0)
        self.assertEqual(expired["activated_moves"], [])
        self.assertEqual(expired["blocks"][-1]["activations"], 0)
        self.assertEqual(len(expired["hourly"]), 1)

    async def test_partial_provider_failure_preserves_counters_and_publishes_blocks(self):
        initial = await self.sweep(START, initialize=True)
        btc = next(w for w in self.watches if w["chain"] == "BTC")["address"]
        eth = next(w for w in self.watches if w["chain"] == "ETH")["address"]
        self.chains.tip += 1
        self.chains.btc[btc] = (1, 50_000_000)
        self.chains.tx(btc, LIVE_TXID, self.chains.tip)
        burn = "1BitcoinEaterAddressDontSendf59kuE"
        rawblock = {"tx": [{"hash": LIVE_TXID, "inputs": [{"prev_out": {"addr": burn, "value": 1000}}],
                           "out": []}]}
        with (patch.object(PublicChainClient, "ethereum", new_callable=AsyncMock, side_effect=ValueError),
              patch("backend.wakeup_scanner.fetch_rawblock", new_callable=AsyncMock, return_value=rawblock),
              patch("backend.wakeup_scanner.confirm_btc_tx_spend", new_callable=AsyncMock, return_value=True)):
            degraded = await self.sweep(START + timedelta(hours=1))
        self.assertEqual(degraded["btc_tip_height"], TIP+1)
        self.assertEqual(degraded["last_scanned_btc_height"], TIP+1)
        self.assertEqual(degraded["wakeups_24h"], 1)
        self.assertEqual(degraded["recent_wakeups"][0]["address"], burn)
        self.assertEqual(degraded["watch_state"][eth], initial["watch_state"][eth])
        self.assertEqual(degraded["eth_tip_block"], initial["eth_tip_block"])
        self.assertEqual(degraded["hourly"][-1]["eth_checked"], 0)
        self.assertEqual(degraded["new_activations_24h"], 1)
        self.chains.tip += 1
        self.chains.eth_tip += 1
        self.chains.eth[eth] = (1, 500_000_000_000_000_000)
        with patch.object(PublicChainClient, "btc_addresses", new_callable=AsyncMock, side_effect=ValueError):
            degraded_btc = await self.sweep(START + timedelta(hours=2))
        self.assertEqual(degraded_btc["last_scanned_btc_height"], TIP+2)
        self.assertEqual(degraded_btc["watch_state"][btc], degraded["watch_state"][btc])
        self.assertEqual(degraded_btc["hourly"][-1]["btc_checked"], 0)
        self.assertEqual(degraded_btc["new_activations_24h"], 2)
        with (patch.object(PublicChainClient, "btc_addresses", new_callable=AsyncMock, side_effect=ValueError),
              patch.object(PublicChainClient, "ethereum", new_callable=AsyncMock, side_effect=ValueError)):
            with self.assertRaises(ValueError):
                await self.sweep(START + timedelta(hours=3))
        with patch.object(PublicChainClient, "ethereum", new_callable=AsyncMock, side_effect=ValueError):
            with self.assertRaises(ValueError):
                await self.sweep(START, initialize=True)

    async def test_unavailable_or_invalid_price_does_not_abort_sweep(self):
        self.chains.price = "invalid"
        result = await self.sweep(START, initialize=True)
        self.assertIsNone(result["btc_usd_live"])
        self.assertEqual(result["btc_usd_source"], "coinbase")
        session = MagicMock()
        session.request.side_effect = TimeoutError
        with patch("scripts.live_canary_sweep.asyncio.sleep", new_callable=AsyncMock):
            self.assertIsNone(await PublicChainClient(session).btc_usd())

    def test_feed_rejects_private_markers_and_escapes_text(self):
        payload = build_fallback_heartbeat()
        payload["generated_utc"] = iso(START)
        payload["activated_moves"] = [dict(
            chain="BTC", tier="6A", id="synthetic", label="Burn & <test>",
            note="Public observation", observed_at_utc=iso(START), amount_btc=1,
            address_url=MEMPOOL + "/address/example", txid=LIVE_TXID, block_height=TIP,
        )]
        phantom = dict(payload["activated_moves"][0], id="phantom", txid=None)
        payload["activated_moves"].append(phantom)
        feed = build_atom_feed(payload)
        self.assertNotIn(b"activation:phantom", feed)
        self.assertIn(b"Burn &amp; &lt;test&gt;", feed)
        self.assertEqual(ET.fromstring(feed).tag, "{http://www.w3.org/2005/Atom}feed")
        payload["activated_moves"][0]["tier"] = "4B"
        with self.assertRaises(ValueError):
            build_atom_feed(payload)

    async def test_mempool_spend_only_alerts_on_confirmation(self):
        btc = next(w for w in self.watches if w["chain"] == "BTC")["address"]
        await self.sweep(START, initialize=True)
        self.chains.btc[btc] = (1, 50_000_000)
        self.chains.tx(btc, LIVE_TXID, TIP + 1, confirmed=False)
        pending = await self.sweep(START + timedelta(hours=1))
        self.assertEqual(pending["activated_moves"], [])
        self.chains.tip += 1
        self.chains.tx(btc, LIVE_TXID, self.chains.tip)
        confirmed = await self.sweep(START + timedelta(hours=2))
        self.assertEqual(len(confirmed["activated_moves"]), 1)
        self.assertEqual(confirmed["activated_moves"][0]["txid"], LIVE_TXID)
        self.assertEqual(confirmed["activated_moves"][0]["block_height"], self.chains.tip)
        self.assertEqual(confirmed["hourly"][-1]["new_activations"], 1)

    async def test_balance_decrease_without_nonce_or_spend_count_increase(self):
        btc = next(w for w in self.watches if w["chain"] == "BTC")["address"]
        eth = next(w for w in self.watches if w["chain"] == "ETH")["address"]
        await self.sweep(START, initialize=True)
        self.chains.btc[btc] = (0, 75_000_000)
        self.chains.eth_tip += 1
        self.chains.eth[eth] = (0, 750_000_000_000_000_000)
        result = await self.sweep(START + timedelta(hours=1))
        self.assertEqual(result["activated_moves"], [])

    async def test_legacy_heartbeat_migrates_without_false_activations(self):
        initial = await self.sweep(START, initialize=True)
        for watch in self.watches:
            if watch["chain"] == "BTC":
                address = watch["address"]
                initial["watch_state"][address] = dict(
                    balance_sats=self.chains.btc[address][1], spent_txo_count=0,
                    confirmed_spent_txo_count=0, funded_txo_count=3,
                )
        initial["btc_usd_source"] = "mempool.space"
        self.heartbeat.write_bytes(encode(initial))
        self.assertEqual(read_heartbeat(self.heartbeat.read_bytes(), self.watches), initial)
        result = await self.sweep(START + timedelta(hours=1))
        self.assertEqual(result["new_activations_24h"], 0)
        self.assertEqual(result["btc_usd_source"], "coinbase")
        self.assertIn("total_sent_sats", next(iter(result["watch_state"].values())))

    async def test_btc_batches_cover_cohort_and_pause(self):
        addresses = list(self.chains.btc)
        with patch("scripts.live_canary_sweep.asyncio.sleep", new_callable=AsyncMock) as sleep:
            result = await PublicChainClient(self.session).btc_addresses(addresses)
        self.assertEqual(set(result), set(addresses))
        batches = [call.kwargs["params"]["active"].split("|") for call in self.session.request.call_args_list]
        self.assertEqual([len(batch) for batch in batches], [45, 45, 37])
        self.assertEqual([address for batch in batches for address in batch], addresses)
        self.assertEqual([call.args for call in sleep.await_args_list], [(0.5,), (0.5,)])
        self.session.request.side_effect = None
        self.session.request.return_value = response_context({})
        with self.assertRaises(ValueError):
            await PublicChainClient(self.session).btc_addresses(addresses)

    def test_btc_activation_comparable_counters_only(self):
        watch = {"chain": "BTC"}
        legacy = {"spent_txo_count": 2, "balance_sats": 100}
        self.assertFalse(activated(watch, legacy, {"total_sent_sats": 500, "balance_sats": 100}))
        self.assertTrue(activated(watch, legacy, {"total_sent_sats": 500, "balance_sats": 99}))
        self.assertTrue(activated(watch, legacy, {"spent_txo_count": 3, "balance_sats": 100}))
        self.assertTrue(activated(watch, {"total_sent_sats": 500, "balance_sats": 100},
                                  {"total_sent_sats": 501, "balance_sats": 100}))
        self.assertFalse(activated(watch, {"total_sent_sats": 500, "balance_sats": 100},
                                   {"total_sent_sats": 500, "balance_sats": 99}))
        self.assertTrue(activated(watch, dict(legacy, total_sent_sats=500),
                                  dict(legacy, total_sent_sats=500, spent_txo_count=3)))

    async def test_genesis_donation_rbf_or_shard_lag_is_not_a_spend(self):
        watch = next(w for w in self.watches if w["address"] == GENESIS)
        before = {GENESIS: dict(balance_sats=10775107019, total_received_sats=10775107019,
                                total_sent_sats=0, n_tx=67708)}
        current = {GENESIS: dict(balance_sats=10775085340, total_received_sats=10775085340,
                                 total_sent_sats=0, n_tx=67707)}
        client = MagicMock(spec=PublicChainClient)
        self.assertFalse(activated(watch, before[GENESIS], current[GENESIS]))
        self.assertEqual(await detect_moves(client, [watch], before, current, [], TIP, ETH_TIP, START), [])
        client.outgoing.assert_not_awaited()
        client.btc_address_spent.assert_not_awaited()

    async def test_unmatched_btc_spend_independent_provider_veto_and_confirmation(self):
        watch = next(w for w in self.watches if w["address"] == GENESIS)
        before = {GENESIS: dict(balance_sats=1000, total_sent_sats=0)}
        current = {GENESIS: dict(balance_sats=900, total_sent_sats=100)}
        client = MagicMock(spec=PublicChainClient)
        client.outgoing.return_value = []
        for spent in ((0, 0), (1, 0), (1, 100), None):
            with self.subTest(spent=spent):
                client.btc_address_spent.reset_mock()
                client.btc_address_spent.return_value = spent
                moves = await detect_moves(client, [watch], before, current, [], TIP, ETH_TIP, START)
                self.assertEqual(moves, [])
                client.btc_address_spent.assert_not_awaited()
        before[GENESIS]["total_sent_sats"] = 50
        client.btc_address_spent.return_value = (1, 50)
        self.assertEqual(await detect_moves(client, [watch], before, current, [], TIP, ETH_TIP, START), [])

    async def test_legacy_unmatched_balance_drop_requires_independent_confirmation(self):
        watch = next(w for w in self.watches if w["address"] == GENESIS)
        before = {GENESIS: dict(balance_sats=1000, spent_txo_count=0)}
        current = {GENESIS: dict(balance_sats=900, total_sent_sats=100)}
        client = MagicMock(spec=PublicChainClient)
        client.outgoing.return_value = []
        for spent in (None, (0, 0), (1, 100)):
            with self.subTest(spent=spent):
                client.btc_address_spent.return_value = spent
                moves = await detect_moves(client, [watch], before, current, [], TIP, ETH_TIP, START)
                self.assertEqual(moves, [])
        legacy_client = MagicMock(spec=["outgoing"])
        legacy_client.outgoing = AsyncMock(return_value=[])
        self.assertEqual(await detect_moves(legacy_client, [watch], before, current, [], TIP, ETH_TIP, START), [])

    async def test_genesis_zero_spend_clears_only_unmatched_btc_moves(self):
        watch = next(w for w in self.watches if w["address"] == GENESIS)
        stats = {GENESIS: dict(balance_sats=1000, total_sent_sats=0)}
        phantom = dict(watch, id="phantom", observed_at_utc=iso(START), block_height=None)
        matched = dict(phantom, id="matched", txid=LIVE_TXID, block_height=TIP)
        other = dict(phantom, id="other", address="other")
        eth = dict(other, id="eth", chain="ETH")
        client = MagicMock(spec=PublicChainClient)
        moves = await detect_moves(client, [watch], stats, stats, [phantom, matched, other, eth],
                                   TIP, ETH_TIP, START)
        self.assertEqual(moves, [matched, eth])
        client.outgoing.assert_not_awaited()

    async def test_shard_rebound_preserves_btc_sent_and_eth_nonce_high_water_marks(self):
        btc = next(w for w in self.watches if w["address"] == GENESIS)["address"]
        eth = next(w for w in self.watches if w["chain"] == "ETH")["address"]
        self.chains.btc[btc] = (3, 100_000_000)
        self.chains.eth[eth] = (3, 10**18)
        initial = await self.sweep(START, initialize=True)
        self.chains.btc[btc] = (2, 90_000_000)
        self.chains.eth[eth] = (2, 10**18)
        lagged = await self.sweep(START + timedelta(hours=1))
        self.assertEqual(lagged["new_activations_24h"], 0)
        self.assertEqual(lagged["watch_state"][btc], initial["watch_state"][btc])
        self.assertEqual(lagged["watch_state"][eth]["nonce"], 3)
        self.chains.btc[btc] = (3, 100_000_000)
        self.chains.eth[eth] = (3, 10**18)
        rebounded = await self.sweep(START + timedelta(hours=2))
        self.assertEqual(rebounded["new_activations_24h"], 0)
        self.chains.btc[btc] = (4, 50_000_000)
        self.chains.tx(btc, LIVE_TXID, TIP + 1, confirmed=False)
        spent = await self.sweep(START + timedelta(hours=3))
        self.assertEqual(spent["activated_moves"], [])
        self.assertEqual(spent["watch_state"][btc]["total_sent_sats"], 150_000_000)

    async def test_deposit_contract_regressing_finalized_height_is_stale(self):
        contract = "0x00000000219ab540356cbb839cbe05303d7705fa"
        initial = await self.sweep(START, initialize=True)
        self.chains.eth_tip -= 1
        self.chains.eth[contract] = (0, 1)
        lagged = await self.sweep(START + timedelta(hours=1))
        self.assertEqual(lagged["activated_moves"], [])
        self.assertEqual(lagged["eth_tip_block"], initial["eth_tip_block"])
        self.assertEqual(lagged["watch_state"][contract], initial["watch_state"][contract])
        self.assertEqual(lagged["hourly"][-1]["eth_checked"], 0)
        # A corroborated change on an advancing finalized block still alerts.
        self.chains.eth_tip += 2
        confirmed = await self.sweep(START + timedelta(hours=2))
        self.assertEqual([m["address"] for m in confirmed["activated_moves"]], [contract])

    async def test_eth_independent_operator_disagreement_and_unavailability_retry(self):
        address = next(w["address"] for w in self.watches if w["tier"] == "ETH-1")
        initial = await self.sweep(START, initialize=True)
        self.chains.eth_secondary = self.chains.eth.copy()
        self.chains.eth[address] = (1, 1)
        self.chains.eth_tip += 1
        disagreed = await self.sweep(START + timedelta(hours=1))
        self.assertEqual(disagreed["activated_moves"], [])
        self.assertEqual(disagreed["watch_state"][address], initial["watch_state"][address])
        self.chains.eth_tip += 1
        with patch.object(PublicChainClient, "confirm_eth_change", new_callable=AsyncMock, side_effect=TimeoutError):
            unavailable = await self.sweep(START + timedelta(hours=2))
        self.assertEqual(unavailable["activated_moves"], [])
        self.chains.eth_secondary = None
        agreed = await self.sweep(START + timedelta(hours=3))
        self.assertEqual([m["address"] for m in agreed["activated_moves"]], [address])

    async def test_finalized_tag_fails_over_without_using_safe(self):
        client = PublicChainClient(MagicMock())
        client.request = AsyncMock(side_effect=[
            {"error": {"code": -32602, "message": "unsupported block tag"}},
            {"result": {"number": "0x64", "hash": "0x" + "a" * 64}},
            [{"id": 0, "result": "0x1"}, {"id": 1, "result": "0x2"}],
        ])
        address = "0x" + "a" * 40
        tip, stats = await client.ethereum([address])
        self.assertEqual((tip, stats[address]), (100, {"nonce": 1, "balance_wei": 2}))
        calls = [call.kwargs["json"] for call in client.request.await_args_list]
        self.assertEqual(calls[0]["params"], ["finalized", False])
        self.assertEqual(calls[1]["params"], ["finalized", False])
        self.assertNotEqual(client.request.await_args_list[0].args[1], client.request.await_args_list[1].args[1])
        self.assertTrue(all(call["params"] == [address, "0x64"] for call in calls[2]))
        client.request.reset_mock(side_effect=True)
        client.request.side_effect = TimeoutError
        with self.assertRaises(ValueError):
            await client.ethereum([address])
        self.assertTrue(all(call.kwargs["json"]["params"] == ["finalized", False]
                            for call in client.request.await_args_list))

    async def test_ethereum_confirmation_operator_height_and_hash(self):
        client = PublicChainClient(MagicMock())
        watch = {"address": "0x" + "a" * 40, "chain": "ETH", "tier": "ETH-1"}
        before, current = {"nonce": 0, "balance_wei": 100}, {"nonce": 1, "balance_wei": 50}
        client.eth_block_hash = "0x" + "a" * 64
        client._ethereum_at_block = AsyncMock(return_value=(98, client.eth_block_hash, {}))
        self.assertFalse(await client.confirm_eth_change(watch, before, current, 100, "publicnode"))
        self.assertEqual([call.args[0] for call in client._ethereum_at_block.await_args_list],
                         ["https://eth.drpc.org", "https://eth.meowrpc.com"])
        client._ethereum_at_block.return_value = (101, "0x" + "b" * 64, {})
        canonical = {"result": {"number": "0x64", "hash": client.eth_block_hash}}
        wrong = {"result": {"number": "0x64", "hash": "0x" + "b" * 64}}
        exact = [{"id": 0, "result": "0x1"}, {"id": 1, "result": "0x32"}]
        client.request = AsyncMock(return_value=wrong)
        self.assertFalse(await client.confirm_eth_change(watch, before, current, 100, "publicnode"))
        client.request.side_effect = [canonical, exact]
        self.assertTrue(await client.confirm_eth_change(watch, before, current, 100, "publicnode"))
        self.assertTrue(all(call["params"] == [watch["address"], client.eth_block_hash]
                            for call in client.request.await_args.kwargs["json"]))
        mismatch = [{"id": 0, "result": "0x1"}, {"id": 1, "result": "0x64"}]
        client.request.side_effect = [canonical, mismatch] * 2
        self.assertFalse(await client.confirm_eth_change(watch, before, current, 100, "publicnode"))
        rejected = [{"id": 0, "error": {"code": -32602}}, {"id": 1, "error": {"code": -32602}}]
        client.request.side_effect = [canonical, rejected, exact]
        self.assertTrue(await client.confirm_eth_change(watch, before, current, 100, "publicnode"))
        self.assertTrue(all(call["params"] == [watch["address"], "0x64"]
                            for call in client.request.await_args.kwargs["json"]))

    async def test_beacon_baseline_must_be_independently_corroborated(self):
        contract = "0x00000000219ab540356cbb839cbe05303d7705fa"
        client = PublicChainClient(MagicMock())
        watch = dict(address=contract, tier="ETH-1")
        before, current = dict(nonce=0, balance_wei=110), dict(nonce=0, balance_wei=100)
        digest = "0x" + "a" * 64
        client._ethereum_at_block = AsyncMock(return_value=(101, digest, {}))
        canonical = {"result": {"number": "0x64", "hash": digest}}
        exact = [{"id": 0, "result": "0x0"}, {"id": 1, "result": "0x64"}]
        client.request = AsyncMock(side_effect=[canonical, exact, {"result": "0x64"}] * 2)
        self.assertFalse(await client.confirm_eth_change(watch, before, current, 100, "publicnode",
                                                        block_hash=digest, previous_eth_tip=99))
        client.request.side_effect = [canonical, exact, {"result": "0x6e"}]
        self.assertTrue(await client.confirm_eth_change(watch, before, current, 100, "publicnode",
                                                       block_hash=digest, previous_eth_tip=99))
        self.assertEqual(client.request.await_args.kwargs["json"]["params"], [contract, "0x63"])

    async def test_historical_btc_spend_cannot_be_reattached(self):
        watch = next(w for w in self.watches if w["address"] == GENESIS)
        before = {GENESIS: dict(balance_sats=1000, total_sent_sats=0)}
        current = {GENESIS: dict(balance_sats=900, total_sent_sats=100)}
        client = MagicMock(spec=PublicChainClient)
        client.outgoing.return_value = [dict(txid=HISTORICAL_TXID, block_height=1)]
        self.assertEqual(await detect_moves(client, [watch], before, current, [], TIP, ETH_TIP, START), [])
        client.outgoing.assert_awaited_once_with(watch, confirmed_only=True, after_height=TIP-6)

    async def test_eth_controller_visible_but_not_published_as_alert(self):
        address = next(w["address"] for w in self.watches if w["tier"] == "ETH-2")
        await self.sweep(START, initialize=True)
        self.chains.eth_tip += 1
        self.chains.eth[address] = (1, 1)
        state = await self.sweep(START + timedelta(hours=1))
        self.assertEqual(len(state["activated_moves"]), 1)
        self.assertIn("not evidence of a key break", state["activated_moves"][0]["note"])
        self.assertNotIn(b"[ACTIVATED]", build_atom_feed(state))
        self.assertEqual(state["hourly"][-1]["new_activations"], 0)

    def test_low_btc_wakeup_excluded_from_atom_and_expires_at_block_time(self):
        from backend.live_heartbeat import is_alert_eligible_move
        watch = next(w for w in self.watches if w["tier"] == "6B")
        tx = dict(txid=LIVE_TXID, status=dict(confirmed=True, block_height=TIP,
                  block_hash=digest(TIP), block_time=int(START.timestamp())),
                  vin=[dict(prevout=dict(scriptpubkey_address=watch["address"], value=100))])
        move = dict(btc_move(watch, tx), id="routine", observed_at_utc=iso(START + timedelta(hours=1)))
        wake = dict(txid=LIVE_TXID, address=watch["address"], concern="low")
        state = dict(build_fallback_heartbeat(), activated_moves=[move], recent_wakeups=[wake])
        self.assertFalse(is_alert_eligible_move(move, {(LIVE_TXID, watch["address"]): wake}))
        self.assertNotIn(b"[ACTIVATED]", build_atom_feed(state))
        self.assertEqual(rolling_moves([move], START + timedelta(hours=23)), [move])
        self.assertEqual(rolling_moves([move], START + timedelta(hours=24, seconds=1)), [])

    async def test_vault_activations_require_corroborated_key_path(self):
        watch = next(w for w in self.watches if w["tier"] == "6A")
        address = watch["address"]
        before = {address: dict(balance_sats=1000, total_sent_sats=0)}
        current = {address: dict(balance_sats=900, total_sent_sats=100)}
        client = MagicMock(spec=PublicChainClient)
        client.session = MagicMock()
        raw_script = dict(txid=LIVE_TXID, status=dict(confirmed=True, block_height=TIP+1,
                          block_hash=digest(TIP+1), block_time=int(START.timestamp())),
                          vin=[dict(prevout=dict(scriptpubkey_address=address, value=100),
                                    witness=["ab", "c3" + "01" * 32, "50ff"])])
        client.outgoing.return_value = [btc_move(watch, raw_script)]
        self.assertIn("Taproot script-path spend", client.outgoing.return_value[0]["note"])
        self.assertEqual(await detect_moves(client, [watch], before, current, [], TIP, ETH_TIP, START), [])
        tx = dict(txid=LIVE_TXID, block_height=TIP+1)
        client.outgoing.return_value = [tx]
        for info in (None, {"witness_len": 1, "sig_byte_len": 64}, {"witness_len": 2, "has_control_block": True}):
            with patch("scripts.live_canary_sweep.fetch_tx_witness_info", new_callable=AsyncMock, return_value=info):
                self.assertEqual(await detect_moves(client, [watch], before, current, [], TIP, ETH_TIP, START), [])
        with patch("scripts.live_canary_sweep.fetch_tx_witness_info", new_callable=AsyncMock,
                   return_value={"witness_len": 1, "sig_byte_len": 64, "corroborated_key_path": True}):
            self.assertEqual(len(await detect_moves(client, [watch], before, current, [], TIP, ETH_TIP, START)), 1)

    async def test_btc_address_spent_sums_chain_and_mempool_and_falls_back(self):
        row = dict(chain_stats=dict(spent_txo_count=2, spent_txo_sum=100),
                   mempool_stats=dict(spent_txo_count=1, spent_txo_sum=50))
        session = MagicMock()
        client = PublicChainClient(session)
        session.request.return_value = response_context(row)
        self.assertEqual(await client.btc_address_spent(GENESIS), (3, 150))
        self.assertEqual(session.request.call_args.args, ("GET", f"{MEMPOOL}/api/address/{GENESIS}"))
        session.request.side_effect = [response_context({}, 404), response_context(row)]
        self.assertEqual(await client.btc_address_spent(GENESIS), (3, 150))
        self.assertEqual(session.request.call_args.args, ("GET", f"{BLOCKSTREAM}/address/{GENESIS}"))
        session.request.side_effect = [response_context({}), response_context({})]
        self.assertIsNone(await client.btc_address_spent(GENESIS))

    async def test_bitcoin_tip_rpc_fallback(self):
        session = MagicMock()
        session.request.side_effect = [response_context({}, 429), TimeoutError(), response_context({}, 503)]
        session.post.return_value = response_context({"id": 0, "result": TIP})
        self.assertEqual(await PublicChainClient(session).tip_height(), TIP)
        self.assertEqual(session.request.call_count, 3)
        self.assertEqual(session.post.call_args.kwargs["json"]["method"], "getblockcount")
        self.assertFalse(session.post.call_args.kwargs["allow_redirects"])
        self.assertEqual(session.post.call_args.kwargs["headers"], {"Accept-Encoding": "gzip"})

    async def test_bitcoin_rpc_windows_publish_valid_metadata(self):
        from scripts.live_canary_sweep import SCAN_LIMIT
        from backend.recent_pulse import BLOCK_LIMIT
        for use_headers in (False, True):
            session = MagicMock()
            session.request.return_value = response_context({}, 429)
            methods = []
            def post(url, **kwargs):
                self.assertFalse(kwargs["allow_redirects"])
                self.assertEqual(kwargs["headers"], {"Accept-Encoding": "gzip"})
                calls = kwargs["json"]
                self.assertEqual(len(calls), SCAN_LIMIT)
                method = calls[0]["method"]
                methods.append(method)
                if method == "getblockstats" and use_headers:
                    return response_context([{"id": c["id"], "error": {"code": -1}} for c in calls])
                result = []
                for call in calls:
                    h = call["params"][0]
                    if method == "getblockstats":
                        value = dict(height=h, blockhash=digest(h), time=int(START.timestamp()),
                                     txs=100, total_size=1_200_000, feerate_percentiles=[1, 2, 3.456])
                    elif method == "getblockhash":
                        value = digest(h)
                    else:
                        h = int(h, 16)
                        value = dict(height=h, hash=digest(h), previousblockhash=digest(h-1),
                                     time=int(START.timestamp()), nTx=120)
                    result.append(dict(id=call["id"], result=value))
                return response_context(list(reversed(result)))
            session.post.side_effect = post
            with patch("scripts.live_canary_sweep.asyncio.sleep", new_callable=AsyncMock):
                blocks = await PublicChainClient(session).blocks(end_height=TIP)
            self.assertEqual([b["height"] for b in blocks], list(range(TIP-SCAN_LIMIT+1, TIP+1)))
            self.assertEqual(methods, ["getblockstats", "getblockhash", "getblockheader"] if use_headers else ["getblockstats"])
            self.assertEqual(blocks[-1]["median_fee_sat_vb"], None if use_headers else 3.46)
            self.assertEqual(blocks[-1]["tx_count"], 120 if use_headers else 100)
            self.assertEqual(blocks[-1]["size_mb"], 0.0 if use_headers else 1.2)
            state = dict(build_fallback_heartbeat(), source="live_scan", btc_tip_height=TIP,
                         last_scanned_btc_height=TIP, blocks=blocks[-BLOCK_LIMIT:])
            self.assertEqual(read_heartbeat(encode(state), self.watches), state)

    async def test_retry_after_429_and_503(self):
        session = MagicMock()
        session.request.side_effect = [
            response_context({}, 429, {"Retry-After": "3600"}),
            response_context({}, 503), response_context({"ok": True}),
        ]
        with patch("scripts.live_canary_sweep.asyncio.sleep", new_callable=AsyncMock) as sleep:
            result = await PublicChainClient(session).request("GET", BLOCKS_URL)
        self.assertEqual(result, {"ok": True})
        self.assertEqual([call.args for call in sleep.await_args_list], [(30,), (2,)])

    def test_rolling_hourly_cap_and_latest_check_per_bucket(self):
        def bucket(hour, minute=0):
            return {"hour_utc": iso(hour), "checked_at_utc": iso(hour + timedelta(minutes=minute))}
        now = START.replace(minute=20)
        hour = now.replace(minute=0)
        previous = [bucket(hour - timedelta(hours=offset)) for offset in range(30)]
        latest = bucket(hour, 20)
        rolled = rolling_hourly(previous, latest, now)
        self.assertEqual(len(rolled), 24)
        self.assertEqual(rolled[0]["hour_utc"], iso(hour - timedelta(hours=23)))
        self.assertEqual(rolled[-1], latest)
        self.assertEqual(rolling_moves([dict(observed_at_utc=iso(now - timedelta(hours=25)))], now), [])


class HeartbeatAPITests(unittest.TestCase):
    def test_endpoint_offline_fallback_and_no_store(self):
        with tempfile.TemporaryDirectory() as work, patch.dict("os.environ", CANARY_RECENT_PULSE_LIVE_APPROVED="0"):
            path = Path(work)
            with patch("backend.app.HEARTBEAT_PATH", path / "missing.json"):
                with TestClient(create_app(public_settings(path))) as client:
                    response = client.get("/api/live-heartbeat")
                    self.assertEqual(response.status_code, 200, response.text)
                    self.assertEqual(response.headers["Cache-Control"], "no-store")
                    payload = response.json()
                    self.assertEqual(payload, build_fallback_heartbeat())
                    self.assertEqual(payload["watches_total"], 135)
                    self.assertEqual(payload["hourly"], [])
                    self.assertFalse(re.search(r"\b4B\b", response.text))
                    feed = client.get("/feed.xml")
                    self.assertEqual(feed.status_code, 200)
                    self.assertIn("application/atom+xml", feed.headers["Content-Type"])
                    self.assertEqual(feed.headers["Cache-Control"], "no-store")
                    self.assertEqual(ET.fromstring(feed.content).tag, "{http://www.w3.org/2005/Atom}feed")
                    self.assertEqual(feed.content, build_atom_feed(payload))
                    self.assertFalse(re.search(r"\b4B\b", feed.text))


class RefreshTests(unittest.IsolatedAsyncioTestCase):
    async def test_legacy_coverage_uses_scan_height_after_intake_time(self):
        state = dict(build_fallback_heartbeat(), generated_utc="2026-12-08T12:00:00Z",
                     btc_tip_height=978988, block_scan_watches=43053)
        state["blocks"][-1]["height"] = 978988
        state["blocks"][-1]["block_url"] = "https://mempool.space/block/978988"
        watches = load_public_watches(BUNDLE_DATA)
        for cursor in (None, 978987):
            state["last_scanned_btc_height"] = cursor
            self.assertEqual(read_heartbeat(encode(state), watches)["block_scan_watches"], 43053)
        state["last_scanned_btc_height"] = 978988
        with self.assertRaisesRegex(ValueError, "Invalid wakeup counters"):
            read_heartbeat(encode(state), watches)
        state["block_scan_watches"] = 43109
        self.assertEqual(read_heartbeat(encode(state), watches)["last_scanned_btc_height"], 978988)

    async def test_address_recovery_preserves_block_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            heartbeat = LiveHeartbeat(Path(directory) / "missing.json", live_approved=False)
            heartbeat._record_error(ValueError(), "address")
            heartbeat._clear_error("address")
            self.assertEqual(heartbeat._consecutive_errors, 0)
            self.assertIsNone(heartbeat._last_error)
            heartbeat._record_error(RuntimeError(), "block")
            heartbeat._record_error(TimeoutError(), "address")
            heartbeat._clear_error("address")
            self.assertEqual(heartbeat._consecutive_errors, 1)
            self.assertEqual(heartbeat._last_error, "RuntimeError")
            heartbeat._record_error(ValueError(), "address")
            heartbeat._clear_error("block")
            self.assertEqual(heartbeat._last_error, "ValueError")

    async def test_balance_batch_timeout_bounds_retries(self):
        client = PublicChainClient(MagicMock())
        canceled = asyncio.Event()
        async def hanging(*args, **kwargs):
            try:
                await asyncio.Event().wait()
            finally:
                canceled.set()
        real_wait_for = asyncio.wait_for
        async def bounded(awaitable, *, timeout):
            self.assertEqual(timeout, 12)
            return await real_wait_for(awaitable, timeout=.01)
        with (patch.object(client, "request", side_effect=hanging),
              patch("scripts.live_canary_sweep.asyncio.wait_for", side_effect=bounded)):
            with self.assertRaises(TimeoutError):
                await client.btc_addresses([GENESIS])
        self.assertTrue(canceled.is_set())


    async def test_full_catchup_window_retries_quickly_but_partial_progress_reports_error(self):
        from scripts.live_canary_sweep import SCAN_LIMIT
        from backend.live_heartbeat import BLOCK_POLL_SECONDS
        with tempfile.TemporaryDirectory() as directory:
            heartbeat = LiveHeartbeat(Path(directory) / "missing.json", live_approved=True)
            current = dict(build_fallback_heartbeat(), source="live_scan", generated_utc=iso(START),
                           btc_tip_height=TIP, last_scanned_btc_height=TIP - 3 * SCAN_LIMIT)
            heartbeat._record_error(RuntimeError("Previous failure"))
            ticks, resume = asyncio.Queue(), asyncio.Queue()

            async def pause(delay):
                ticks.put_nowait(delay)
                await resume.get()

            async def refresh(_client, previous, _watches, **kwargs):
                nonlocal current
                advance = SCAN_LIMIT if refresh_mock.await_count == 1 else 1
                current = dict(previous, last_scanned_btc_height=previous["last_scanned_btc_height"] + advance)
                return current

            async def report():
                return current

            with (patch("backend.live_heartbeat.aiohttp.ClientSession"),
                  patch.object(heartbeat, "_hydrate", new_callable=AsyncMock),
                  patch.object(heartbeat, "report", side_effect=report),
                  patch.object(PublicChainClient, "tip_height", new_callable=AsyncMock, return_value=TIP),
                  patch("scripts.live_canary_sweep.refresh_blocks", side_effect=refresh) as refresh_mock,
                  patch("backend.live_heartbeat.monotonic", return_value=0),
                  patch("backend.live_heartbeat.asyncio.sleep", side_effect=pause)):
                task = asyncio.create_task(heartbeat._run_loops(None))
                try:
                    self.assertEqual(await asyncio.wait_for(ticks.get(), 2), 1)
                    self.assertEqual(heartbeat._consecutive_errors, 0)
                    self.assertIsNone(heartbeat._last_error)
                    resume.put_nowait(None)
                    self.assertEqual(await asyncio.wait_for(ticks.get(), 2), BLOCK_POLL_SECONDS)
                    self.assertEqual(heartbeat._consecutive_errors, 1)
                    self.assertEqual(heartbeat._last_error, "RuntimeError")
                finally:
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)

    async def test_approved_refresh_is_cached_and_offline_falls_back(self):
        with tempfile.TemporaryDirectory() as work:
            local = Path(work) / "heartbeat.json"
            local.write_bytes(encode(build_fallback_heartbeat()))
            cached = LiveHeartbeat(local, live_approved=True)
            remote = dict(build_fallback_heartbeat(), generated_utc=iso(START + timedelta(hours=2)))
            cached._live = remote
            with patch.object(cached, "_run", new_callable=AsyncMock) as run:
                await cached.start()
                await asyncio.sleep(0)
                run.assert_awaited_once()
                self.assertEqual(await cached.report(), remote)
                self.assertEqual(await cached.report(), remote)
                await cached.stop()
            offline = LiveHeartbeat(local, live_approved=False)
            with patch.object(offline, "_run", new_callable=AsyncMock) as run:
                await offline.start()
                self.assertEqual(await offline.report(), build_fallback_heartbeat())
                run.assert_not_called()
