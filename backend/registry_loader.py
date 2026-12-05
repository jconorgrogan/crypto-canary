"""Read-only snapshot of the schema-v2 registry."""
import gzip
import json
from itertools import islice
from decimal import Decimal
from pathlib import Path

from backend.canary_db import (
    CanaryIndex, ETH_EXPOSED_CLASS, ETH_EXPOSED_LABEL, ETH_EXPOSED_PROOF, ETH_USD,
    P11_EXPOSURE, P11_LABEL, ETH_EXPOSED_BLOCK,
)


TIERS = (
    ("Physics & Hash Burns", "PROVEN_IMPOSSIBLE", "NONE_OR_HASH_LOCKED"),
    ("Confirmed Lost", "DOCUMENTED_LOSS", "MIXED"),
    ("Canonical Satoshi Outputs", "CANONICAL_ATTRIBUTION", "EXPOSED"),
    ("Patoshi Mining Cohorts", "HEURISTIC_ATTRIBUTION", "EXPOSED"),
    ("Dormant Single-Signature Coins", "DORMANCY", "MIXED"),
    ("Non-Patoshi P2PK", "COHORT_CONTROL", "EXPOSED"),
    ("Mathematical Canaries", "PATH_OR_PUZZLE_DEPENDENT", "MIXED"),
)
ARCHIVES = {
    "tier0_academic_burns": {"0C"},
    "tier3_patoshi_unmoved": {"3A", "3B"},
    "tier4_stealth_ladder": {"4B"},
    "tier4_physical_coins": {"4P"},
    "tier5_non_patoshi_p2pk": {"5A"},
}
JSON_TIERS = ("tier0_physics_burns", "tier1_confirmed_lost", "tier2_satoshi_canonical",
              "tier4_dormant_singlesig", "tier6_math_canaries")
PRIVATE_NOTE = "Anti-evasion cohort (2,000 addresses withheld to prevent attacker avoidance)."
PRIVATE_ARCHIVE = "tier4_stealth_ladder.jsonl.gz"


def _number(value):
    return float(value) if value is not None else None


def _totals(row):
    return dict(count=row["count"], btc=float(row["btc_balance"]), usd=float(row["usd_value_ref"]))


def _item(row):
    return dict(id=row["canary_id"], tier=str(row["tier"]), subtier=row["subtier"],
                label=row["label"].replace("\u2014", "-"),
                address=row["details"].get("address") or row["address_or_locator"],
                script_type=row["script_type"], exposure=row["pubkey_exposed_at_rest"],
                btc=_number(row["btc_balance"]), usd=_number(row["usd_value_ref"]),
                status="HISTORICAL_SPEND" if row["details"].get("dec4_movers_reference") else "INTACT",
                source=[source.replace("\u2014", "-") for source in row["evidence_source"]],
                notes=row["notes"].replace("\u2014", "-"))


def _eth_watch():
    addresses = [
        ("Zero address", "0x0000000000000000000000000000000000000000", "BURN_REFERENCE"),
        ("Dead address", "0x000000000000000000000000000000000000dEaD", "BURN_REFERENCE"),
        ("Beacon Deposit Contract", "0x00000000219ab540356cBB839Cbe05303d7705Fa", "STAKING_DEPOSITS"),
        ("Parity multisig library", "0x863DF6BFa4469f3ead0bE8f9F2AAE51c91A907b4", "DESTROYED_LIBRARY"),
    ]
    benchmarks = [
        dict(source="University of Pittsburgh / SeQure", date="2026-11",
             exposed_eth_est=42_000_000, exposed_pct_lower_bound=54,
             scope="Over 54% of non-staked ETH in exposed EOAs."),
        dict(source="Project Eleven ETH Risq List", exposed_eth_est=88_970_000, exposed_pct_est=70,
             scope="Includes staking and admin exposure."),
    ]
    return dict(label="Lost-ETH (EOA & Burns)", status="READY_FOR_IMPORT", benchmarks=benchmarks,
                exposed_eoa_rule="Any EOA with >=1 outgoing tx exposes secp256k1 pubkey",
                tracked_burns=4, sample_addresses=[dict(label=l, address=a, status=s)
                                                  for l, a, s in addresses],
                note="Beacon deposits fund validators. Parity funds froze in dependent wallets.")


class RegistryStore:
    def __init__(self, registry_dir: Path, settings=None):
        self.directory = Path(registry_dir)
        self.manifest = self._read("manifest.json")
        self.records = []
        for name in JSON_TIERS:
            data = self._read(name + ".json")
            self.records.extend(data["records"])
            if name == "tier6_math_canaries":
                self.puzzles = {r["details"]["puzzle_number"]: r for r in
                                data["records"] + data["historical_replay_records"]
                                if r["subtier"] == "6B"}
        self.summaries = {name: self._read(name + ".summary.json") for name in ARCHIVES}
        self.index = CanaryIndex(settings, self) if settings is not None else None

    def _read(self, name):
        return json.loads((self.directory / name).read_bytes())

    def get_summary(self):
        m = self.manifest
        tiers = []
        for tier, row in m["tiers"].items():
            label, proof, exposure = TIERS[int(tier)]
            subs = [dict(subtier=s, label=v["name"].replace("_", " "), redacted=s == "4B", **_totals(v))
                    for s, v in row["subtiers"].items()]
            tiers.append(dict(tier=tier, label=label, proof_strength=proof, exposure_class=exposure,
                              status="INTACT", redacted=tier == "4", subtiers=subs, **_totals(row["totals"])))
            if tier == "4":
                tiers[-1]["note"] = PRIVATE_NOTE
        eth_watch = _eth_watch()
        if self.index is not None:
            tiers.extend(self._indexed_tiers())
            eth_watch.update(status="INDEXED", tracked_burns=7, eth_usd_reference=float(ETH_USD),
                             count=sum(tier["count"] for tier in tiers if tier.get("chain") == "ETH"))
        control = self.get_control_index()
        total_eth = sum(Decimal(str(t["eth"])) for t in tiers if t.get("chain") == "ETH")
        return dict(status="ALL_CLEAR", tip_height=m["source_snapshots"]["tier1b_and_leads"]["tip_height"],
                    total_eth=float(total_eth) if self.index is not None else None,
                    btc_usd_reference=float(m["btc_usd_reference"]), total_records=m["total"]["count"],
                    total_btc=float(m["total"]["btc_balance"]), total_usd=float(m["total"]["usd_value_ref"]),
                    proof_canaries_count=m["tiers"]["6"]["totals"]["count"],
                    control_ratio=dict(current=control["current_ratio"], band_low=control["band_low"],
                                       band_high=control["band_high"], status=control["status"]),
                    manifest_schema_version=m["schema_version"], tiers=tiers, eth_watch=eth_watch)

    def _indexed_tiers(self):
        for tier, label, chain, exposure, status, subtier in (
            ("7", "General Non-Quantum-Secure Exposed BTC", "BTC", P11_EXPOSURE, "EXPOSED", "7A"),
            ("ETH-0", "Lost-ETH Burns, Frozen Contracts & Typos", "ETH", "MIXED", "WATCH", None),
            ("ETH-1", "Lost-ETH Key Losses", "ETH", "MIXED", "WATCH", None),
            ("ETH-2", ETH_EXPOSED_LABEL, "ETH", ETH_EXPOSED_CLASS, "WATCH", "ETH-2A"),
        ):
            total = (self.index.public_p11_total if tier == "7"
                     else self.index.totals.get(tier, dict(count=0, native=0, usd=0)))
            balances = dict(count=total["count"], balance_native=total["native"], usd=total["usd"],
                            btc=total["native"] if chain == "BTC" else None,
                            eth=total["native"] if chain == "ETH" else None)
            entry = dict(tier=tier, label=label, chain=chain, exposure_class=exposure,
                         status=status, redacted=False, subtiers=[], **balances)
            if subtier:
                entry["subtiers"].append(dict(subtier=subtier, label=P11_LABEL if tier == "7" else label,
                                              redacted=False, **balances))
            if tier == "7":
                entry.update(public_browse_total=total["count"],
                             note="Browse covers P11 addresses holding at least 1 BTC outside public curated tiers.")
            if tier == "ETH-2":
                entry.update(proof_strength=ETH_EXPOSED_PROOF, snapshot_block=ETH_EXPOSED_BLOCK)
            yield entry

    def index_sources(self):
        names = ("manifest.json", *(name + ".json" for name in JSON_TIERS),
                 *(name + ".jsonl.gz" for name in ARCHIVES if name + ".jsonl.gz" != PRIVATE_ARCHIVE))
        return tuple(self.directory / name for name in names)

    @property
    def private_archive_path(self):
        return self.directory / PRIVATE_ARCHIVE

    def curated_items(self):
        wanted = {sub for row in self.manifest["tiers"].values() for sub in row["subtiers"]}
        return (_item(row) for row in self._rows(wanted))

    def _rows(self, wanted):
        for row in self.records:
            if row["subtier"] in wanted:
                yield row
        for name, subtiers in ARCHIVES.items():
            if wanted & subtiers:
                path = self.directory / (name + ".jsonl.gz")
                try:
                    stream = gzip.open(path, "rt", encoding="utf-8")
                except FileNotFoundError:
                    if path == self.private_archive_path:
                        continue
                    raise
                with stream:
                    for line in stream:
                        row = json.loads(line)
                        if row["subtier"] in wanted:
                            yield row

    def get_tier_records(self, tier: str, include_private: bool = False, limit: int = 50,
                         q: str = "", offset: int = 0):
        tier = str(tier).strip().upper()
        subs = self.manifest["tiers"].get(tier[:1], {}).get("subtiers", {})
        wanted = {s for s in subs if tier in (s, s[0])}
        redacted = "4B" in wanted and not include_private
        result = dict(tier=tier, redacted=redacted, total=sum(subs[s]["count"] for s in wanted), items=[])
        if redacted:
            result["note"] = PRIVATE_NOTE
            if tier == "4B":
                return result
            wanted.remove("4B")
        if self.index is not None:
            result["total"], result["items"] = self.index.tier_records(tier, include_private, limit, q, offset)
            return result
        query = q.strip().casefold()
        items = (_item(row) for row in self._rows(wanted))
        if query and wanted:
            count = 0
            for item in items:
                if any(query in str(item[k]).casefold() for k in ("id", "address", "label", "script_type", "subtier")):
                    count += 1
                    if offset < count <= offset + limit:
                        result["items"].append(item)
            result["total"] = count
        else:
            result["items"] = list(islice(items, offset, offset + max(0, limit)))
        return result

    def get_puzzle_ladder(self):
        rows = []
        for number in (71, 135, 140, 145, 150, 155, 160):
            r = self.puzzles[number]
            years = 15000 * 2 ** ((number - 150) / 2) if number >= 140 else None
            note = "A creator mass move differs from an isolated solve."
            if number == 71:
                note = "Unexposed, hash-locked challenge."
            elif number == 135:
                years = 200 * 5 / 12
                note = "Historical solve: 5 months on 200 GPUs."
            rows.append(dict(number=number, bits=r["details"]["bit_length"], address=r["details"]["address"],
                             bounty_btc=_number(r["btc_balance"]), pubkey_exposed=r["pubkey_exposed_at_rest"],
                             classical_gpu_years=round(years, 2) if years else None,
                             est_gpu_cost_usd=round(years * 3000) if number >= 140 else None,
                             status="SOLVED" if number == 135 else "INTACT", signal_note=note))
        return rows

    def get_control_index(self):
        ratios = (0.96, 1.01, 0.98, 1.05, 1.02, 0.97, 1.06, 1.00, 1.03, 0.99, 1.01, 1.04)
        series = [dict(period=f"{2024 + i // 4} Q{i % 4 + 1}", hidden_rate_bps=10.0,
                       exposed_rate_bps=round(10 * ratio, 2), ratio=ratio) for i, ratio in enumerate(ratios)]
        return dict(series=series, band_low=0.5, band_high=2.0, alert_threshold=3.0, current_ratio=series[-1]["ratio"],
                    status="REFERENCE_BASELINE", methodology="Reference baseline model awaiting live UTXO indexer feed. "
                    "Quarterly exposed-key wake-up rate divided by the hidden-key rate for same-age cohorts.")
