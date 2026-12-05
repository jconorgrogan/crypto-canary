"""Scan public Bitcoin registry addresses and classify confirmed spends."""

import asyncio
import gzip
import json
import re
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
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


def load_full_public_btc_watches(bundle_dir):
    return _load_watches(Path(bundle_dir).resolve())


@lru_cache(maxsize=8)
def _load_watches(bundle_dir):
    watches = {}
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
                address, network, _ = validate_address(details.get("address") or record.get("address_or_locator"))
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
            watches.setdefault(address, PublicWatch(
                address=address, tier=tier, major_tier=tier[0], label=label, canary_id=canary_id,
                origin_height=height if type(height) is int and height >= 0 else None,
                pubkey_exposed_at_rest=bool(record.get("pubkey_exposed_at_rest")),
                both_lopp_and_bensig=overlap if type(overlap) is bool else None,
            ))
    return watches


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
                    return await response.text() if plain else await response.json()
                if response.status != 429 and not 500 <= response.status <= 599:
                    raise ValueError("Unexpected public chain response")
        except (aiohttp.ClientError, OSError):
            if attempt == 2:
                raise
        if attempt < 2:
            await asyncio.sleep(2 ** attempt)
    raise RuntimeError("Public chain request unavailable")


async def fetch_rawblock(session, block_hash):
    if not HASH.fullmatch(block_hash):
        raise ValueError("Invalid block hash")
    return await _get(session, "https://blockchain.info/rawblock/" + block_hash, gzip_response=True)


async def fetch_tx_witness_info(session, txid, watched_address):
    for provider in PROVIDERS:
        try:
            tx = await _get(session, f"{provider}/tx/{txid}")
            stacks = []
            for vin in tx["vin"]:
                if (vin.get("prevout") or {}).get("scriptpubkey_address") != watched_address:
                    continue
                witness = list(vin.get("witness") or [])
                if len(witness) > 1 and witness[-1].lower().startswith("50"):
                    witness.pop()
                if witness:
                    stacks.append(dict(witness_len=len(witness), has_control_block=(
                        len(witness) > 1 and witness[-1].lower().startswith(("c0", "c1")))))
            if stacks:
                # Any key-path input takes precedence over routine script spends.
                return min(stacks, key=lambda stack: stack["witness_len"])
        except FETCH_ERRORS:
            continue
    return None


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


def classify_wakeup(raw_hit, *, witness_info=None, nonce_lsb=None):
    hit = raw_hit
    tier = hit["tier"]
    if tier not in PUBLIC_TIERS or FORBIDDEN.search(hit["label"]):
        raise ValueError("Nonpublic wakeup watch")
    height = hit.get("origin_height")
    destination = hit["dest_script_type"]
    consolidation = destination in {"P2WSH", "P2WPKH"} and hit["output_count"] <= 2
    evidence = (f"Spent {hit['amount_btc']:.8f} BTC from {hit['input_count']} watched input(s); "
                f"largest addressed output is {destination} ({hit['output_count']} total outputs).")
    fingerprints = dict(pubkey_exposed_at_rest=hit.get("pubkey_exposed_at_rest", False),
                        p2wsh_consolidation=consolidation)
    groups = {"0A": "Registered physics burn", "0B": "Registered proof-of-burn address",
              "0C": "Academic burn-pattern candidate", "1A": "Reported lost Bitcoin",
              "1B": "Reported lost Bitcoin", "1C": "Reported lost Bitcoin",
              "2A": "Canonical Satoshi-linked registry", "4A": "Dormant whale registry",
              "4C": "Dormant whale registry", "4D": "Dormant whale registry",
              "4P": "Physical Bitcoin coin registry", "6B": "Bitcoin puzzle registry"}
    group = groups.get(tier, "Public registry address")
    if tier == "6A":
        group = "BIP-341 NUMS Taproot vault"
        if witness_info:
            n = witness_info["witness_len"]
            fingerprints.update(witness_len=n, taproot_script_path=n > 1, taproot_key_path=n == 1)
            if n > 1:
                control = "present" if witness_info.get("has_control_block") else "not identified"
                evidence += f" Observed script-path witness ({n} witness items, control block {control})."
            elif n == 1:
                evidence += " Observed key-path spend (one witness item)."
        else:
            evidence += " Witness information unavailable; spending path not verified."
    elif tier in {"3A", "3B"}:
        group = "Listed in published Patoshi datasets"
        strict = nonce_lsb is not None and (0 <= nonce_lsb <= 9 or 19 <= nonce_lsb <= 29)
        fingerprints.update(pubkey_exposed_at_rest=True, non_patoshi_nonce_byte=nonce_lsb is not None and not strict)
        if nonce_lsb is not None:
            origin = f" #{height:,}" if height is not None else ""
            evidence += (f" Origin block{origin} header nonce last byte is {nonce_lsb} "
                         f"({'inside' if strict else 'outside'} Lerner's 0-9 and 19-29 Patoshi bands).")
        else:
            evidence += " Origin nonce unavailable; Patoshi attribution remains uncertain."
    elif tier == "5A":
        group = "Early 2009-2010 P2PK output outside the Patoshi cluster"
        fingerprints.update(pubkey_exposed_at_rest=True, patoshi_overlap="0")
    else:
        fingerprints["single_owner"] = hit.get("distinct_watched_addresses") == 1
    verdict, score, _, tags = _classify(dict(tier=tier, label=hit["label"], fingerprints=fingerprints))
    concern, label, conclusion = {
        "BREAK": ("critical", "Critical alert · Key break signal", "Critical concern: requires independent cryptographic review; a spend alone is not proof of compromise."),
        "HIGH": ("high", "High alert · Needs urgent review", "High concern: the rule score warrants urgent forensic review."),
        "CUSTODY": ("low", "Low concern · Custody move", "Low concern: consistent with expected custody activity."),
        "OWNER": ("low", "Low concern · Likely owner", "Low concern: consistent with owner migration; not evidence of key compromise."),
        "CREATOR": ("low", "Low concern · Puzzle creator move", "Low concern: consistent with a puzzle creator move."),
        "WATCH": ("review", "Review · Dormant wakeup", "Review: the spending party and cause remain uncertain."),
    }[verdict]
    if verdict == "BREAK" and tier in {"0A", "0B"}:
        label = "Critical alert · Burn spend"
    elif verdict == "BREAK" and tier == "6A":
        label = "Critical alert · Vault key-path signature"
    elif verdict == "CUSTODY" and tier == "6A":
        label = "Low concern · Vault script spend"
    elif verdict == "OWNER" and tier == "5A" and consolidation:
        label = "Low concern · Early miner migration"
    if verdict == "OWNER" and tier in {"3A", "3B"} and nonce_lsb is not None and not strict:
        conclusion = "Low concern: consistent with routine owner migration; the nonce is outside the strict Patoshi bands and does not establish Satoshi attribution or key compromise."
    origin = f", block #{height:,}" if height is not None else ""
    address, txid, digest = hit["address"], hit["txid"], hit["block_hash"]
    result = {key: hit[key] for key in ("address", "txid", "tier", "label", "block_height", "block_hash",
              "block_time_utc", "amount_btc", "input_count", "dest_script_type", "dest_address", "output_count")}
    result["label"] = result["label"].replace(chr(0x2014), "-")
    return dict(result, id=f"BTC:{txid}:{address}", chain="BTC", origin_height=height,
                tx_url=f"{MEMPOOL}/tx/{txid}", address_url=f"{MEMPOOL}/address/{address}",
                block_url=f"{MEMPOOL}/block/{digest}", nonce_lsb=nonce_lsb, verdict=verdict,
                severity=SEVERITIES[verdict], concern=concern, classification=label, rule_score=score,
                tags=tags, description=f"{group} (Tier {tier}{origin}). {evidence} {conclusion}")


async def scan_new_blocks(session, blocks, watch_map, *, after_height=None, max_blocks=18, nonce_cache=None):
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
            raw_hits = extract_block_wakeups(raw, block, watch_map)
        except FETCH_ERRORS:
            gap = True
            continue
        finally:
            # Release the large parsed JSON before enrichment or the next GET.
            del raw
        for hit in raw_hits:
            witness = nonce = None
            if hit["tier"] == "6A":
                witness = await fetch_tx_witness_info(session, hit["txid"], hit["address"])
            elif hit["tier"] in {"3A", "3B"}:
                nonce = await fetch_origin_nonce_lsb(session, hit.get("origin_height"), cache)
            hits.append(classify_wakeup(hit, witness_info=witness, nonce_lsb=nonce))
        if not gap:
            tip = block["height"]
    return tip, hits
