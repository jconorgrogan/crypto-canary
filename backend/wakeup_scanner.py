"""Scan public Bitcoin registry addresses and classify confirmed spends."""

import asyncio
import gzip
import hashlib
import json
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from functools import lru_cache
from pathlib import Path

import aiohttp

from backend.verdict_engine import _classify
from backend.wallet_checker import validate_address

PUBLIC_BTC_SCAN_FILES = {
    "tier0_physics_burns.json": {"0A", "0B"},
    "tier0_academic_burns.jsonl.gz": {"0C"},
    "tier1_confirmed_lost.json": {"1A", "1B", "1C"},
    "tier2_satoshi_canonical.json": {"2A"},
    "tier3_patoshi_unmoved.jsonl.gz": {"3A", "3B"},
    "tier4_dormant_whales.json": {"4A", "4C", "4D"},
    "tier4_dormant_singlesig.json": {"4A", "4C", "4D"},  # Historical public bundle name.
    "tier4_physical_coins.jsonl.gz": {"4P"},
    "tier5_non_patoshi_p2pk.jsonl.gz": {"5A"},
    "tier6_math_canaries.json": {"6A", "6B"},
}
PUBLIC_TIERS = set().union(*PUBLIC_BTC_SCAN_FILES.values())
MEMPOOL = "https://mempool.space"
PROVIDERS = (MEMPOOL + "/api", "https://blockstream.info/api")
MAX_RESPONSE_BYTES = 45_000_000
FETCH_ERRORS = (aiohttp.ClientError, OSError, RuntimeError, ValueError, TypeError, LookupError, OverflowError, AttributeError)
FLAGGED = {"high", "critical"}
FORBIDDEN = re.compile(r"\b4B\b|tier4_stealth_ladder|PRIVATE KEY", re.I)
HASH = re.compile(r"[0-9a-f]{64}")
SEVERITIES = {"BREAK": "CODE_BLACK", "HIGH": "HIGH", "WATCH": "WATCH",
              "OWNER": "INFO", "CUSTODY": "INFO", "CREATOR": "WATCH"}
WAKEUP_FIELDS = set("""
id chain txid tx_url address address_url tier label origin_height block_height block_hash block_url
block_time_utc amount_btc input_count dest_script_type dest_address output_count nonce_lsb verdict
severity concern classification rule_score tags description
""".split())


@dataclass(slots=True, frozen=True)
class PublicWatch(Mapping):
    address: str
    tier: str
    major_tier: str
    label: str
    canary_id: str
    origin_height: int | None
    pubkey_exposed_at_rest: bool
    both_lopp_and_bensig: bool | None
    proof_burn: bool = False

    def __post_init__(self):
        for key in ("tier", "major_tier", "label"):
            object.__setattr__(self, key, sys.intern(getattr(self, key)))

    def __getitem__(self, key):
        if key not in self.__slots__:
            raise KeyError(key)
        return getattr(self, key)

    def __iter__(self):
        return iter(self.__slots__)

    def __len__(self):
        return len(self.__slots__)


def _records(path):
    # Stream compressed cohorts rather than retaining tens of thousands of
    # nested registry records alongside the compact watch map.
    if path.name.endswith(".gz"):
        with gzip.open(path, "rt", encoding="utf-8") as stream:
            for line in stream:
                yield json.loads(line)
    else:
        yield from json.loads(path.read_bytes())["records"]


def load_full_public_btc_watches(bundle_dir, *, address_scripts_only=False, exposed_only=False):
    bundle_dir = Path(bundle_dir).resolve()
    if address_scripts_only:
        return ((watch.address, script) for watch, script in _iter_watches(bundle_dir)
                if not exposed_only or watch.pubkey_exposed_at_rest)
    return _load_watches(bundle_dir)


@lru_cache(maxsize=8)
def _load_watches(bundle_dir):
    watches = {}
    for watch, _ in _iter_watches(bundle_dir):
        watches.setdefault(watch.address, watch)
    return watches


def _iter_watches(bundle_dir):
    registry = bundle_dir / "registry"
    for name, tiers in PUBLIC_BTC_SCAN_FILES.items():
        path = registry / name
        # The whale file has two known public names; prefer the canonical one.
        # Neither directory listing nor a separate private archive is needed.
        if name == "tier4_dormant_whales.json" and not path.exists():
            continue
        if name == "tier4_dormant_singlesig.json" and (registry / "tier4_dormant_whales.json").exists():
            continue
        for record in _records(path):
            tier = str(record.get("subtier", "")).strip().upper()
            if (record.get("is_private") or tier not in tiers
                    or str(record.get("tier", "")).strip().upper() != tier[0]):
                continue
            details = record.get("details") or {}
            try:
                address, network, script = validate_address(details.get("address") or record.get("address_or_locator"))
            except ValueError:
                continue
            if network != "BTC":
                continue
            label = str(record.get("label", "")).replace(chr(0x2014), "-")
            canary_id = str(record.get("canary_id", "")).replace(chr(0x2014), "-")
            if FORBIDDEN.search(label) or FORBIDDEN.search(canary_id):
                continue
            height = details.get("origin_height", record.get("origin_height"))
            overlap = details.get("both_lopp_and_bensig")
            notes = str(record.get("notes", "")).lower()
            proof_burn = tier == "0A" or (tier == "0B" and "candidate" not in label.lower()
                and "keep as candidate" not in notes and "no claim of independent" not in notes
                and "message-encoded" not in label.lower() and not address.startswith("3BurnBabyBurn"))
            yield PublicWatch(
                address=address, tier=tier, major_tier=tier[0], label=label, canary_id=canary_id,
                origin_height=height if type(height) is int and height >= 0 else None,
                pubkey_exposed_at_rest=bool(record.get("pubkey_exposed_at_rest")),
                both_lopp_and_bensig=overlap if type(overlap) is bool else None,
                proof_burn=proof_burn,
            ), record.get("script_type") or script


def classify_output_script(address):
    address = (address or "").lower()
    if address.startswith("bc1q"):
        return {62: "P2WSH", 42: "P2WPKH"}.get(len(address), "OTHER")
    if address.startswith("bc1p"):
        return "P2TR"
    return {"3": "P2SH", "1": "P2PKH"}.get(address[:1], "OTHER")


def extract_block_wakeups(rawblock, block_meta, watch_map):
    hits = []
    for tx in rawblock["tx"]:
        inputs = {}
        for vin in tx.get("inputs", []):
            prev = vin.get("prev_out") or {}
            address = prev.get("addr")
            if address in watch_map:
                value = prev["value"]
                if type(value) is not int or value < 0:
                    raise ValueError("Invalid watched input amount")
                amount, n = inputs.get(address, (0, 0))
                inputs[address] = (amount + value, n + 1)
        if not inputs:
            continue
        if not isinstance(tx.get("hash"), str) or not HASH.fullmatch(tx["hash"]):
            raise ValueError("Invalid public transaction hash")
        outputs = tx.get("out", [])
        # Use the largest address-bearing output, not an arbitrary dust output.
        dest = None
        largest = -1
        for output in outputs:
            try:
                candidate, chain, _ = validate_address(output.get("addr"))
            except ValueError:
                continue
            if chain == "BTC" and output["value"] > largest:
                dest, largest = candidate, output["value"]
        for address, (sats, n) in inputs.items():
            hits.append(dict(
                watch_map[address], txid=tx["hash"], block_height=block_meta["height"],
                block_hash=block_meta["hash"], block_time_utc=datetime.fromtimestamp(
                    block_meta["timestamp"], UTC).isoformat().replace("+00:00", "Z"),
                amount_btc=sats / 100_000_000, input_count=n, dest_address=dest,
                dest_script_type=classify_output_script(dest), output_count=len(outputs),
                distinct_watched_addresses=len(inputs),
            ))
    return hits


async def _get(session, url, *, plain=False, gzip_response=False):
    for attempt in range(3):
        try:
            async with session.request(
                "GET", url, allow_redirects=False, timeout=aiohttp.ClientTimeout(total=25),
                headers={"Accept-Encoding": "gzip"} if gzip_response else {},
            ) as response:
                if response.status == 200:
                    body = bytearray()
                    async for chunk in response.content.iter_chunked(65536):
                        if len(body) + len(chunk) > MAX_RESPONSE_BYTES:
                            raise ValueError("Oversized public chain response")
                        body.extend(chunk)
                    return body.decode("utf-8") if plain else json.loads(body)
                if response.status != 429 and not 500 <= response.status <= 599:
                    raise ValueError("Unexpected public chain response")
        except (aiohttp.ClientError, OSError):
            if attempt == 2:
                raise
        if attempt < 2:
            await asyncio.sleep(2 ** attempt)
    raise RuntimeError("Public chain request unavailable")


BTC_RPC_URL = "https://bitcoin-rpc.publicnode.com"
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58check(payload: bytes) -> str:
    checksum = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    data = payload + checksum
    num = int.from_bytes(data, "big")
    out = []
    while num:
        num, rem = divmod(num, 58)
        out.append(_B58[rem])
    lead = len(data) - len(data.lstrip(b"\x00"))
    return "1" * lead + "".join(reversed(out))


def _p2pk_address(script_hex: str):
    if ((len(script_hex) == 70 and script_hex.startswith("21") and script_hex.endswith("ac"))
            or (len(script_hex) == 134 and script_hex.startswith("41") and script_hex.endswith("ac"))):
        pub = bytes.fromhex(script_hex[2:-2])
        h160 = hashlib.new("ripemd160", hashlib.sha256(pub).digest()).digest()
        return _b58check(b"\x00" + h160)
    return None


def _btc_to_sats(value) -> int:
    return int((Decimal(str(value)) * Decimal(100_000_000)).to_integral_exact())


async def fetch_rawblock_rpc(session, block_hash):
    if not HASH.fullmatch(block_hash):
        raise ValueError("Invalid block hash")
    payload = {"jsonrpc": "2.0", "id": 1, "method": "getblock", "params": [block_hash, 3]}
    async with session.post(
        BTC_RPC_URL, json=payload, allow_redirects=False,
        timeout=aiohttp.ClientTimeout(total=30),
        headers={"Accept-Encoding": "gzip"},
    ) as response:
        if response.status != 200:
            raise RuntimeError(f"Bitcoin RPC status {response.status}")
        body = bytearray()
        async for chunk in response.content.iter_chunked(65536):
            if len(body) + len(chunk) > MAX_RESPONSE_BYTES:
                raise ValueError("Oversized RPC block response")
            body.extend(chunk)
    decoded = json.loads(body)
    if decoded.get("error") or not isinstance(decoded.get("result"), dict):
        raise RuntimeError("Invalid Bitcoin RPC block response")
    blk = decoded["result"]
    if blk.get("hash") != block_hash:
        raise ValueError("Mismatched RPC block hash")
    txs = []
    for tx in blk["tx"]:
        inputs = []
        for vin in tx["vin"]:
            if "coinbase" in vin:
                inputs.append({"prev_out": None})
            else:
                po = vin["prevout"]
                spk = po["scriptPubKey"]
                sh = spk.get("hex", "")
                addr = spk.get("address") or _p2pk_address(sh)
                inputs.append({"prev_out": {"addr": addr, "script": sh, "value": _btc_to_sats(po["value"])}})
        outs = []
        for vout in tx["vout"]:
            spk = vout["scriptPubKey"]
            sh = spk.get("hex", "")
            addr = spk.get("address") or _p2pk_address(sh)
            outs.append({"addr": addr, "script": sh, "value": _btc_to_sats(vout["value"])})
        txs.append({"hash": tx["txid"], "inputs": inputs, "out": outs})
    return {"hash": blk["hash"], "tx": txs}


async def fetch_rawblock(session, block_hash):
    if not HASH.fullmatch(block_hash):
        raise ValueError("Invalid block hash")
    try:
        raw = await _get(session, "https://blockchain.info/rawblock/" + block_hash, gzip_response=True)
        if raw.get("hash") != block_hash:
            raise ValueError("Mismatched raw block hash")
        return raw
    except FETCH_ERRORS:
        return await fetch_rawblock_rpc(session, block_hash)


def parse_taproot_witness(witness):
    if not isinstance(witness, list) or not witness:
        return None
    if any(not isinstance(item, str) or not re.fullmatch(r"(?:[0-9a-fA-F]{2})*", item)
           for item in witness):
        return None
    items = [bytes.fromhex(item) for item in witness]
    if len(items) > 1 and items[-1].startswith(b"\x50"):
        items.pop()
    n = len(items)
    last = items[-1]
    # The low bit encodes output-key parity, not the leaf version.
    control = n > 1 and 33 <= len(last) <= 33 + 32 * 128 and (len(last) - 33) % 32 == 0
    return dict(witness_len=n, has_control_block=control,
                sig_byte_len=len(last) if n == 1 else None)


def corroborated_key_path(info):
    return bool(info and info.get("corroborated_key_path") is True
                and info.get("witness_len") == 1 and info.get("sig_byte_len") in {64, 65})


def _matched_inputs(tx, watched_address):
    return [vin for vin in tx["vin"]
            if (vin.get("prevout") or {}).get("scriptpubkey_address") == watched_address]


def _matches_block(tx, expected_block_hash):
    reported = tx.get("status", {}).get("block_hash")
    return expected_block_hash is None or reported is None or reported == expected_block_hash


async def fetch_tx_witness_info(session, txid, watched_address, expected_block_hash=None):
    reports = []
    for provider in PROVIDERS:
        try:
            tx = await _get(session, f"{provider}/tx/{txid}")
            if tx.get("txid") != txid or not tx.get("status", {}).get("confirmed"):
                continue
            if not _matches_block(tx, expected_block_hash):
                continue
            stacks = [parse_taproot_witness(vin.get("witness")) for vin in _matched_inputs(tx, watched_address)]
            if not stacks or any(stack is None for stack in stacks):
                continue
            candidate = next((stack for stack in stacks if stack["witness_len"] == 1
                              and stack["sig_byte_len"] in {64, 65}), None)
            if candidate:
                reports.append(candidate)
            elif all(stack["has_control_block"] for stack in stacks):
                reports.append(min(stacks, key=lambda stack: stack["witness_len"]))
        except FETCH_ERRORS:
            continue
    keys = [report for report in reports if report["witness_len"] == 1]
    if keys:
        return dict(keys[0], corroborated_key_path=len(keys) == len(PROVIDERS))
    return reports[0] if reports else None


async def confirm_btc_tx_spend(session, txid, watched_address, expected_block_hash=None):
    for provider in PROVIDERS:
        try:
            tx = await _get(session, f"{provider}/tx/{txid}")
            if (tx.get("txid") == txid and tx.get("status", {}).get("confirmed")
                    and _matches_block(tx, expected_block_hash)
                    and _matched_inputs(tx, watched_address)):
                return True
        except FETCH_ERRORS:
            continue
    return False


async def fetch_origin_nonce_lsb(session, origin_height, cache):
    if origin_height is None:
        return None
    if origin_height in cache:
        return cache[origin_height]
    for provider in PROVIDERS:
        try:
            digest = (await _get(session, f"{provider}/block-height/{origin_height}", plain=True)).strip()
            if not HASH.fullmatch(digest):
                continue
            block = await _get(session, f"{provider}/block/{digest}")
            nonce = block["nonce"]
            if type(nonce) is int and 0 <= nonce <= 0xffffffff:
                cache[origin_height] = nonce & 0xff
                return cache[origin_height]
        except FETCH_ERRORS:
            continue
    return None


def classify_wakeup(raw_hit, *, witness_info=None, nonce_lsb=None, burn_corroborated=False):
    hit = raw_hit
    tier = hit["tier"]
    if tier not in PUBLIC_TIERS or FORBIDDEN.search(hit["label"]):
        raise ValueError("Nonpublic wakeup watch")
    height = hit.get("origin_height")
    destination = hit["dest_script_type"]
    segwit = destination in {"P2WSH", "P2WPKH"}
    consolidation = segwit and hit["output_count"] <= 2
    fingerprints = dict(pubkey_exposed_at_rest=hit.get("pubkey_exposed_at_rest", False),
                        p2wsh_consolidation=consolidation)
    output = f"SegWit ({destination})" if segwit else destination
    if destination == "OTHER":
        route = "used an unclassified destination"
    elif hit["output_count"] == 1:
        route = f"went to a single {output} address"
    else:
        route = f"had {output} as its largest addressed output"

    single = hit.get("distinct_watched_addresses") == 1
    if tier in {"0A", "0B"}:
        fingerprints.update(burn_candidate=tier == "0B" and not hit.get("proof_burn", False),
                            burn_uncorroborated=not burn_corroborated)
    if tier == "6A":
        n = (witness_info or {}).get("witness_len", 0)
        key_verified = corroborated_key_path(witness_info)
        fingerprints.update(witness_len=n, taproot_script_path=n > 1,
                            taproot_key_path=bool(key_verified), witness_unverified=not (n > 1 or key_verified))
        if n > 1:
            control = "control block present" if witness_info.get("has_control_block") else "control block unidentified"
            description = f"The vault used its expected Taproot script path ({n} witness items, {control})."
        elif key_verified:
            description = "A corroborated key-path signature on a script-only Taproot vault (1 witness item) requires urgent review."
        else:
            description = "The vault moved funds; Taproot witness verification is still pending across providers."
    elif tier in {"3A", "3B"}:
        strict = nonce_lsb is not None and (0 <= nonce_lsb <= 9 or 19 <= nonce_lsb <= 29)
        fingerprints.update(pubkey_exposed_at_rest=True, non_patoshi_nonce_byte=nonce_lsb is not None and not strict,
                            nonce_unverified=nonce_lsb is None, in_band_patoshi=strict, single_owner=single and not strict)
        origin = f" #{height:,}" if height is not None else ""
        if strict:
            description = (f"Patoshi-listed block{origin} (nonce byte {nonce_lsb} inside Lerner's bands) "
                           f"spent to {output}.")
        elif nonce_lsb is not None:
            description = (f"Block{origin} appears on Patoshi lists, but nonce byte {nonce_lsb} falls outside "
                           f"Lerner's bands in this spend to {output}.")
        else:
            description = f"This spend from Patoshi-listed block{origin} {route}, but its origin nonce is unverified."
    elif tier == "5A":
        fingerprints.update(pubkey_exposed_at_rest=True, patoshi_overlap="0", single_owner=single)
        if consolidation:
            description = f"Outside the Patoshi lists, this spend {route}, consistent with routine owner migration."
        else:
            description = f"This spend {route} and comes from an early reward outside published Patoshi lists."
    else:
        fingerprints["single_owner"] = single
        if tier == "6B":
            match = re.search(r"(?:puzzle\s*#?\s*|#)(\d+)\b", hit["label"], re.I)
            if match:
                fingerprints.update(puzzle_number=int(match[1]), puzzle_classical_range=int(match[1]) < 150)
    verdict, score, _, tags = _classify(dict(tier=tier, label=hit["label"], fingerprints=fingerprints))
    if tier == "1A" and verdict == "HIGH" and single:
        verdict = "WATCH"
    if tier == "2A" and verdict == "OWNER":
        # Satoshi-linked movements warrant attribution review even with owner-like routing.
        verdict = "WATCH"
    concern, label = {
        "BREAK": ("critical", "Critical alert · Key break signal"),
        "HIGH": ("high", "High alert · Needs urgent review"),
        "CUSTODY": ("low", "Low concern · Custody move"),
        "OWNER": ("low", "Low concern · Likely owner"),
        "CREATOR": ("low", "Low concern · Puzzle creator move"),
        "WATCH": ("review", "Review · Dormant wakeup"),
    }[verdict]
    if tier in {"0A", "0B"} and verdict != "BREAK":
        description = "Speculative burn candidate or unverified burn spend; awaiting confirmation."
    elif tier == "0A":
        description = "Spending this registered burn contradicts its invalid spending script and warrants urgent protocol review."
    elif tier == "0B":
        description = "This registered cryptographic burn moved, warranting checks for a hash or elliptic-curve break or a protocol bug."
    elif tier not in {"3A", "3B", "5A", "6A"}:
        cohort = {"0C": "suspected burn", "1A": "reported lost-key address", "1B": "reported lost-key address",
                  "1C": "theft, defunct-service or unresolved-access watch", "2A": "Satoshi-linked address",
                  "4A": "dormant whale", "4C": "seizure or sanctions watch", "4D": "dormant address",
                  "4P": "physical bitcoin", "6B": "puzzle reward"}[tier]
        reason = {"OWNER": "a pattern consistent with owner activity",
                  "HIGH": "a move requiring urgent ownership checks",
                  "WATCH": "a move whose spender remains unidentified",
                  "CREATOR": "activity within the classically searchable puzzle range"}[verdict]
        description = f"The {cohort} spend {route}, {reason}."
    if verdict == "BREAK" and tier in {"0A", "0B"}:
        label = "Critical alert · Burn spend"
    elif verdict == "BREAK" and tier == "6A":
        label = "Critical alert · Vault key-path signature"
    elif verdict == "CUSTODY" and tier == "6A":
        label = ("Low concern · Vault script spend" if n > 1 else
                 "Low concern · Vault witness verification pending")
    elif verdict == "OWNER" and tier == "5A":
        label = "Low concern · Early miner migration" if consolidation else "Low concern · Early miner move"
    elif verdict == "OWNER" and tier in {"3A", "3B"} and nonce_lsb is None:
        label = "Origin block nonce check pending"
    elif verdict == "CREATOR" and tier == "6B":
        label = "Low concern · Sub-150 bit puzzle activity"
    address, txid, digest = hit["address"], hit["txid"], hit["block_hash"]
    result = {key: hit[key] for key in ("address", "txid", "tier", "label", "block_height", "block_hash",
              "block_time_utc", "amount_btc", "input_count", "dest_script_type", "dest_address", "output_count")}
    result["label"] = result["label"].replace(chr(0x2014), "-")
    return dict(result, id=f"BTC:{txid}:{address}", chain="BTC", origin_height=height,
                tx_url=f"{MEMPOOL}/tx/{txid}", address_url=f"{MEMPOOL}/address/{address}",
                block_url=f"{MEMPOOL}/block/{digest}", nonce_lsb=nonce_lsb, verdict=verdict,
                severity=SEVERITIES[verdict], concern=concern, classification=label, rule_score=score,
                tags=tags, description=description)


async def scan_new_blocks(session, blocks, watch_map, *, after_height=None, max_blocks=18, nonce_cache=None,
                          migration_blocks=None, exposed_map=None, seen_spent=None,
                          migration_after_height=None, wakeup_after_height=None):
    cache = {} if nonce_cache is None else nonce_cache
    selected = sorted((b for b in blocks if after_height is None or b["height"] > after_height),
                      key=lambda b: b["height"])
    selected = (selected[-max_blocks:] if after_height is None else selected[:max_blocks]) if max_blocks > 0 else []
    tip, hits = (selected[0]["height"] - 1 if after_height is None and selected else after_height), []
    gap = False

    for block in selected:
        if tip is not None and block["height"] != tip + 1:
            gap = True
        raw = None
        try:
            raw = await fetch_rawblock(session, block["hash"])
            if raw.get("hash", block["hash"]) != block["hash"]:
                raise ValueError("Mismatched block hash")
            raw_hits = (extract_block_wakeups(raw, block, watch_map)
                        if wakeup_after_height is None or block["height"] > wakeup_after_height else [])
            if (migration_blocks is not None and exposed_map is not None and not gap
                    and (migration_after_height is None or block["height"] > migration_after_height)):
                from backend.migration_tracker import BoundedSpent, extract_block_migration
                try:
                    migration_blocks.append(extract_block_migration(raw, block, exposed_map, seen_spent))
                except FETCH_ERRORS:
                    if isinstance(seen_spent, BoundedSpent):
                        seen_spent.rollback(block["height"])
                    raise
        except FETCH_ERRORS:
            gap = True
            continue
        finally:
            # Release the large parsed JSON before enrichment or the next GET.
            del raw
        for hit in raw_hits:
            witness = nonce = None
            burn_corroborated = False
            try:
                if hit["tier"] == "6A":
                    witness = await fetch_tx_witness_info(session, hit["txid"], hit["address"],
                                                          expected_block_hash=hit["block_hash"])
                elif hit["tier"] in {"3A", "3B"}:
                    nonce = await fetch_origin_nonce_lsb(session, hit.get("origin_height"), cache)
                elif hit["tier"] == "0A" or (hit["tier"] == "0B" and hit.get("proof_burn")):
                    burn_corroborated = await confirm_btc_tx_spend(session, hit["txid"], hit["address"],
                                                                   expected_block_hash=hit["block_hash"])
            except FETCH_ERRORS:
                # A scanned hit remains neutral when enrichment is unavailable.
                pass
            hits.append(classify_wakeup(hit, witness_info=witness, nonce_lsb=nonce,
                                        burn_corroborated=burn_corroborated))
        if not gap:
            tip = block["height"]
    return tip, hits
