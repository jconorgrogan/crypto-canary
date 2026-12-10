"""Bitcoin exposure history and census for the local P11 snapshot."""

import csv
import gzip
import json
from bisect import bisect_left, bisect_right
from datetime import UTC, date, datetime
from decimal import ROUND_CEILING, Decimal
from fractions import Fraction
from pathlib import Path

SATOSHIS = 100_000_000
HALVING_INTERVAL = 210_000
FIRST_WEEKLY_HEIGHT = 910582
APRIL_2024_HALVING = (840000, datetime(2024, 4, 20, tzinfo=UTC))
BLOCK_DATE_ANCHORS = (
    (0, datetime(2009, 1, 3, tzinfo=UTC)),
    (100000, datetime(2010, 12, 29, tzinfo=UTC)),
    (210000, datetime(2012, 11, 28, tzinfo=UTC)),
    (420000, datetime(2016, 7, 9, tzinfo=UTC)),
    (630000, datetime(2020, 5, 11, tzinfo=UTC)),
    (800000, datetime(2023, 7, 24, tzinfo=UTC)),
    APRIL_2024_HALVING,
)
SCRIPT_DETAILS = {
    "P2WPKH": ("p2wpkh_reuse", "P2WPKH Reuse", "reuse", "Operational reuse", "HIGH"),
    "P2PK": ("p2pk", "P2PK (Satoshi / Early)", "structural", "Structural pubkey in script", "CRITICAL"),
    "P2PKH": ("p2pkh_reuse", "P2PKH Reuse", "reuse", "Operational reuse", "HIGH"),
    "P2SH": ("p2sh_reuse", "P2SH Reuse", "reuse", "Operational reuse (often multisig)", "MEDIUM"),
    "P2WSH": ("p2wsh_reuse", "P2WSH Reuse", "reuse", "Operational reuse (often multisig)", "MEDIUM"),
    "P2TR": ("p2tr", "P2TR Taproot", "structural", "Structural tweaked x-only pubkey", "HIGH"),
    "P2MS": ("p2ms", "Bare Multisig (P2MS)", "structural", "Structural pubkeys in script", "MEDIUM"),
}
SINGLE_KEY_SCRIPTS = ("P2PK", "P2PKH", "P2WPKH", "P2TR")
P11_SINGLE_KEY_SCRIPTS = {"PUBKEY", "PUBKEYHASH", "WITNESS_V0_KEYHASH", "WITNESS_V1_TAPROOT"}
EXPOSED_VIABLE_MIN_BTC = 20
EXPOSED_VIABLE_MIN_SATS = EXPOSED_VIABLE_MIN_BTC * SATOSHIS
REUSE_P11_SCRIPTS = frozenset({"PUBKEYHASH", "WITNESS_V0_KEYHASH", "SCRIPTHASH", "WITNESS_V0_SCRIPTHASH"})
STRUCTURAL_P11_SCRIPTS = frozenset({"PUBKEY", "WITNESS_V1_TAPROOT", "MULTISIG"})
RISK_BTC_MILESTONES = (200_000, 100_000, 50_000, 10_000, 5_000, 1_000, 500, 100,
                       Decimal("50.1"), 50, 10, 5, 1)
RISK_USD_MILESTONES = (1_000_000_000, 100_000_000, 10_000_000, 1_000_000, 100_000)
RISK_SCRIPT_TYPES = ("P2PK", "P2PKH", "P2WPKH", "P2TR", "P2SH", "P2WSH", "P2MS", "OTHER")
RISK_SCRIPT_INDEX = {
    name: index for index, name in enumerate(("PUBKEY", "PUBKEYHASH", "WITNESS_V0_KEYHASH",
        "WITNESS_V1_TAPROOT", "SCRIPTHASH", "WITNESS_V0_SCRIPTHASH", "MULTISIG"))
}
RISK_SCRIPT_USD_PRESETS = (*RISK_USD_MILESTONES, 25_000_000)
CORRECTION_NOTE = (
    "The exposure total excludes 50 BTC from the first block and 100 BTC from duplicate mining rewards "
    "under BIP-30 from block 91,880 onward."
)
METHODOLOGY_REVISIONS = (
    dict(version="v1.1", date="2026-06-15", title="Previously missed keys in SegWit spends",
         summary="Counting keys revealed when older-style SegWit addresses spent funds added about "
                 "1.04 million BTC. The estimated exposed share rose from 25.3% to about 30.5%."),
    dict(version="v1.2", date="2026-06-23", title="Correction for older public-key formats",
         summary="The previous count missed some uncompressed public keys. The correction raised the early "
                 "public-key total from about 0.85 million to 1.72 million BTC and the exposed share from about 30.5% to 35.9%. "
                 "Cross-checked against Wicked Smart Bitcoin (wickedsmartbitcoin.com/quantum_exposure)."),
    dict(version="2026-10-05 Rebuild", date="2026-10-05", title="Rescan from the first Bitcoin block",
         summary="Recorded each address's first-reveal block across roughly 1.5B ever-revealed addresses, "
                 "including about 340M additional nested-SegWit addresses. Of 18.83 million funded "
                 "exposed addresses, 151,742 hold at least 1 BTC and were indexed from the Project Eleven snapshot."),
    dict(version="Methodology clarification", date="2026-12-04",
         title="Why unspent hash addresses and burn addresses are not Shor targets",
         summary="P2PKH, P2WPKH, zero-nonce Ethereum EOAs, and hash-only burns such as 0x...dEaD "
                 "or 1BitcoinEater... hold only a 160-bit address hash on-chain before a first spend. "
                 "Without an exposed public key, Shor's algorithm alone cannot crack them. "
                 "Ordinary key-controlled addresses reveal their public key when spent; burn addresses "
                 "have no known private key for a first spend. Moving their native funds would require "
                 "a break of both the hash and elliptic-curve cryptography, or a protocol bug."),
)


def circulating_satoshis(block_height):
    """Sum scheduled subsidies through the requested block and exclude Genesis."""
    if block_height < 0:
        raise ValueError("Block height must be nonnegative")
    complete_eras, era_offset = divmod(block_height, HALVING_INTERVAL)
    initial_subsidy = 50 * SATOSHIS
    issuance = sum((initial_subsidy >> era) * HALVING_INTERVAL
                   for era in range(min(complete_eras, initial_subsidy.bit_length())))
    issuance += (initial_subsidy >> complete_eras) * (era_offset + 1)
    return issuance - initial_subsidy


def exposure_correction_satoshis(block_height):
    return (150 if block_height >= 91880 else 50) * SATOSHIS


def _sats(value):
    return int(Decimal(value) * SATOSHIS)


def _btc(satoshis, places=2):
    return round(satoshis / SATOSHIS, places)


def _pct(part, whole, places=2):
    return round(100 * part / whole, places) if whole else 0.0


def _interpolated_date(height, anchors):
    for (low, start), (high, end) in zip(anchors, anchors[1:]):
        if low <= height <= high:
            return (start + (end - start) * ((height - low) / (high - low))).date().isoformat()
    raise ValueError(f"No date anchors for block {height}")


def _history_point(block, anchors):
    height = int(block["block_height"])
    # Older milestones were backfilled in 2025. Their created_at is the import date.
    snapshot_utc = block["created_at"] if height >= FIRST_WEEKLY_HEIGHT else None
    if snapshot_utc:
        date_est = datetime.fromisoformat(snapshot_utc).date().isoformat()
    else:
        date_est = _interpolated_date(height, anchors)
    supply = circulating_satoshis(height)
    correction = exposure_correction_satoshis(height)
    exposed = _sats(block["total_btc"]) - correction
    structural = _sats(block["total_btc_due_to_script_type_all"]) - correction
    reuse = _sats(block["total_btc_due_to_address_reuse_all"])
    if structural + reuse != exposed:
        raise ValueError(f"Inconsistent P11 exposure components at block {height}")
    exposed_pct = _pct(exposed, supply)
    structural_pct = _pct(structural, supply)
    return dict(block_height=height, date_est=date_est, snapshot_utc=snapshot_utc,
                date_basis="snapshot" if snapshot_utc else "halving_interpolated",
                circulating_btc=_btc(supply, 8), exposed_btc=_btc(exposed),
                secure_btc=_btc(supply - exposed), secure_pct=_pct(supply - exposed, supply),
                exposed_pct=exposed_pct, structural_pct=structural_pct,
                reuse_pct=round(exposed_pct - structural_pct, 2), exposed_addresses=int(block["total_addresses"]))


def _exposed_share(block):
    height = int(block["block_height"])
    exposed = _sats(block["total_btc"]) - exposure_correction_satoshis(height)
    return Fraction(exposed, circulating_satoshis(height))


def _post_peak_drivers(blocks, history, supply, exposed):
    peak, point = min(zip(blocks, history), key=lambda pair: _exposed_share(pair[0]))
    latest = blocks[-1]
    peak_height = point["block_height"]
    peak_supply = circulating_satoshis(peak_height)
    peak_correction = exposure_correction_satoshis(peak_height)
    peak_exposed = _sats(peak["total_btc"]) - peak_correction
    delta_supply = supply - peak_supply
    delta_exposed = exposed - peak_exposed
    delta_correction = exposure_correction_satoshis(int(latest["block_height"])) - peak_correction

    def delta(component):
        key = "total_btc_due_to_" + component
        return _sats(latest[key]) - _sats(peak[key])

    legacy_reuse = delta("pubkeyhash_reuse") + delta("scripthash_reuse")
    drivers = [
        ("p2wpkh_reuse", "Reused SegWit key-hash addresses", delta("witness_v0_keyhash_reuse"),
         "reuse", "Modern SegWit reuse"),
        ("p2wsh_reuse", "Reused SegWit script-hash addresses", delta("witness_v0_scripthash_reuse"),
         "reuse", "SegWit script-hash reuse"),
        ("p2tr", "Taproot outputs", delta("taproot_script_type"),
         "structural", "Public key in the output script"),
        ("p2pk", "Early outputs containing a public key", delta("p2pk_script_type") - delta_correction,
         "safe_shift", "Public key in the output script"),
        ("legacy_reuse", "Reused legacy Bitcoin addresses", legacy_reuse, "safe_shift", "Reuse of legacy addresses"),
    ]
    p2ms_delta = delta("multisig_script_type")
    if sum(driver[2] for driver in drivers) + p2ms_delta != delta_exposed:
        raise ValueError("P11 post-peak drivers do not reconcile with the exposure delta")
    net_reuse = delta("address_reuse_all")
    net_reuse_share = _pct(net_reuse, delta_exposed, 1)
    halving_height, halving_date = APRIL_2024_HALVING
    return dict(
        peak_block=peak_height, peak_date=point["date_est"], peak_secure_pct=point["secure_pct"],
        peak_exposed_btc=_btc(peak_exposed, 8), peak_supply_btc=_btc(peak_supply, 8),
        delta_secure_pp=round(100 * (peak_exposed / peak_supply - exposed / supply), 2),
        delta_exposed_btc=round(delta_exposed / SATOSHIS), delta_supply_btc=_btc(delta_supply, 8),
        issuance_multiple=round(delta_exposed / delta_supply, 2) if delta_supply else 0.0,
        halving_block=halving_height, halving_date=halving_date.date().isoformat(),
        halving_label="April 2024 mining reward fell to 3.125 BTC per block",
        drivers=[dict(id=key, label=label, delta_btc=round(change / SATOSHIS), category=category, note=note)
                 for key, label, change, category, note in drivers],
        p2ms_delta_btc=_btc(p2ms_delta, 8),
        net_reuse_btc=round(net_reuse / SATOSHIS), net_reuse_share_pct=net_reuse_share,
        headline_takeaway=f"Address reuse accounts for {net_reuse_share:.0f}% of the net rise in exposed BTC "
                          f"since the hidden-at-rest share peaked in {point['date_est'][:4]}.",
    )


def _wealth_heatmap(rows, correction, exposed):
    heatmap = []
    for row in rows:
        tier = row["tier_btc"]
        if tier in {"All Funded", ">=1 BTC subtotal"}:
            continue
        count = row["exposed_addresses"]
        network = row["network_addresses_midpoint"]
        # The >=1 BTC buckets come directly from the CSV. The <1 BTC bucket is the
        # residual of the global P11 total, so the bookkeeping correction belongs there.
        balance = row["exposed_satoshis"] - (correction if tier == "<1" else 0)
        exposed_pct = _pct(count, network)
        risk = ("CRITICAL" if exposed_pct >= 75 else "HIGH" if exposed_pct >= 50 else
                "MEDIUM" if exposed_pct >= 25 else "LOW")
        heatmap.append(dict(tier_btc=tier, exposed_addresses=count, network_addresses_est=network,
                            exposed_addr_pct=exposed_pct, secure_addr_pct=_pct(network - count, network),
                            exposed_btc=_btc(balance, 8), raw_exposed_satoshis=row["exposed_satoshis"],
                            share_of_exposed_btc_pct=_pct(balance, exposed),
                            risk_level=risk))
    return heatmap


def _script_maps(rows, correction, supply, secure):
    scripts = {row["script_type"]: row for row in rows}
    supply_map = [dict(id="secure_unexposed", label="Hidden at Rest (Hash-Protected Until Spent)", category="secure",
                       btc=_btc(secure, 8), pct=_pct(secure, supply),
                       mechanism="Hash-locked while unspent; spending reveals the public key until PQ migration",
                       risk="SAFE")]
    heatmap = []
    balances = {}
    for name, (key, label, category, mechanism, risk) in SCRIPT_DETAILS.items():
        row = scripts[name]
        balance = row["exposed_satoshis"] - (correction if name == "P2PK" else 0)
        balances[name] = balance
        pct = _pct(balance, supply, 3 if name == "P2MS" else 2)
        supply_map.append(dict(id=key, label=label, category=category, btc=_btc(balance, 8),
                               pct=pct, mechanism=mechanism, risk=risk))
        heatmap.append(dict(script_type=name, mechanism=row["exposure_mechanism"],
                            exposed_btc=_btc(balance, 8), raw_exposed_satoshis=row["exposed_satoshis"], supply_pct=pct,
                            ge1_addresses=row["exposed_addresses_ge1_btc"], risk_level=risk))
    return supply_map, heatmap, balances


def _risk_amounts(addresses, sats, price, supply, exposed):
    return dict(addresses=addresses, satoshis=sats, btc=_btc(sats),
                usd=float(round(sats * price / SATOSHIS, 2)),
                supply_pct=_pct(sats, supply), exposed_pct=_pct(sats, exposed))


def _risk_totals(all_addresses, all_sats, single_addresses, single_sats, price, supply, exposed):
    return {
        f"{coverage}_{field}": value
        for coverage, addresses, sats in (("all", all_addresses, all_sats),
                                         ("single_key", single_addresses, single_sats))
        for field, value in _risk_amounts(addresses, sats, price, supply, exposed).items()
    }


def _script_risk_cutoffs(price):
    cutoffs = {_sats(btc) for btc in RISK_BTC_MILESTONES}
    cutoffs.update(_sats(Decimal(btc)) for btc in ("50.01", "50.001", "50.0001"))
    cutoffs.update(_sats(Decimal(btc)) - 1 for btc in ("1", "50", "50.1"))
    for scenario in (price, Decimal(100_000), Decimal(250_000)):
        cutoffs.update(int(Decimal(cost) * SATOSHIS / scenario)
                       for cost in RISK_SCRIPT_USD_PRESETS if cost >= scenario)
    cutoffs.update(int(Decimal(10) ** (Decimal(k) / 8) * SATOSHIS) for k in range(43))
    return sorted(cutoffs)


def _empirical_risk_curve(path, price, supply, exposed):
    minimums = sorted(set(RISK_BTC_MILESTONES) | {cost / price for cost in RISK_USD_MILESTONES if cost >= price})
    satoshi_cutoffs = [int((Decimal(btc) * SATOSHIS).to_integral_value(rounding=ROUND_CEILING)) for btc in minimums]
    counts = [0] * len(minimums)
    balances = [0] * len(minimums)
    single_counts = [0] * len(minimums)
    single_balances = [0] * len(minimums)
    script_cutoffs = _script_risk_cutoffs(price)
    script_counts = [[0] * len(RISK_SCRIPT_TYPES) for _ in script_cutoffs]
    script_balances = [[0] * len(RISK_SCRIPT_TYPES) for _ in script_cutoffs]
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", newline="", encoding="utf-8-sig") as stream:
        rows = csv.reader(stream)
        header = next(rows)
        balance_column = header.index("balance_btc")
        script_column = header.index("script_type")
        for row in rows:
            sats = _sats(row[balance_column])
            script = row[script_column].upper()
            # Strict break-even: a balance equal to cost contributes no positive net.
            bucket = bisect_left(script_cutoffs, sats) - 1
            if bucket >= 0:
                script_index = RISK_SCRIPT_INDEX.get(script, len(RISK_SCRIPT_TYPES) - 1)
                script_counts[bucket][script_index] += 1
                script_balances[bucket][script_index] += sats
            # One pass over the address file supplies every balance cutoff.
            index = bisect_right(satoshi_cutoffs, sats) - 1
            if index >= 0:
                counts[index] += 1
                balances[index] += sats
                if script in P11_SINGLE_KEY_SCRIPTS:
                    single_counts[index] += 1
                    single_balances[index] += sats

    curve = []
    all_addresses = all_sats = single_addresses = single_sats = 0
    for index in reversed(range(len(minimums))):
        minimum = minimums[index]
        all_addresses += counts[index]
        all_sats += balances[index]
        single_addresses += single_counts[index]
        single_sats += single_balances[index]
        curve.append(dict(min_btc=float(round(minimum, 4)), cost_usd=float(round(minimum * price, 2)),
                          **_risk_totals(all_addresses, all_sats, single_addresses, single_sats,
                                         price, supply, exposed)))
    script_rows = []
    running_sats = [0] * len(RISK_SCRIPT_TYPES)
    running_counts = [0] * len(RISK_SCRIPT_TYPES)
    for index in reversed(range(len(script_cutoffs))):
        running_sats = [a + b for a, b in zip(running_sats, script_balances[index])]
        running_counts = [a + b for a, b in zip(running_counts, script_counts[index])]
        script_rows.append([script_cutoffs[index], running_sats, running_counts])
    return curve, dict(types=list(RISK_SCRIPT_TYPES), rows=script_rows)


def _viable_exposure_split(path, supply, exposed, address_count):
    """Split exposed supply at > 20 BTC per address between viable and small keys."""
    viable_reuse_sats = viable_structural_sats = viable_addresses = 0
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", newline="", encoding="utf-8-sig") as stream:
        rows = csv.reader(stream)
        header = next(rows)
        balance_column = header.index("balance_btc")
        script_column = header.index("script_type")
        for row in rows:
            sats = _sats(row[balance_column])
            if sats <= EXPOSED_VIABLE_MIN_SATS:
                continue
            script = row[script_column].upper()
            if script in REUSE_P11_SCRIPTS:
                viable_reuse_sats += sats
            elif script in STRUCTURAL_P11_SCRIPTS:
                viable_structural_sats += sats
            else:
                continue
            viable_addresses += 1
    viable_sats = viable_reuse_sats + viable_structural_sats
    uneconomical_sats = exposed - viable_sats
    return dict(
        exposed_viable_reuse_btc=_btc(viable_reuse_sats),
        exposed_viable_reuse_pct=_pct(viable_reuse_sats, supply),
        exposed_viable_structural_btc=_btc(viable_structural_sats),
        exposed_viable_structural_pct=_pct(viable_structural_sats, supply),
        exposed_viable_btc=_btc(viable_sats),
        exposed_viable_pct=_pct(viable_sats, supply),
        exposed_viable_addresses=viable_addresses,
        exposed_uneconomical_btc=_btc(uneconomical_sats),
        exposed_uneconomical_pct=_pct(uneconomical_sats, supply),
        exposed_uneconomical_addresses=address_count - viable_addresses,
        exposed_uneconomical_threshold_btc=EXPOSED_VIABLE_MIN_BTC,
    )


def _economic_risk(census, correction, supply, exposed, single_key, p11_csv_path):
    price = census["references"]["btc_usd"]
    dollars_per_btc = Decimal(str(price))
    thresholds = []
    all_sats = single_key_sats = 0
    all_addresses = single_key_addresses_min = 0
    for row in sorted(census["granular_exposed_tiers"], key=lambda tier: tier["lower_btc_inclusive"], reverse=True):
        minimum = row["lower_btc_inclusive"]
        # The source measures balances of 1 BTC and above directly.
        # The remaining balance absorbs the correction in both totals.
        residual_correction = correction if minimum == 0 else 0
        by_script = row["by_script"]
        all_sats += row["exposed_satoshis"] - residual_correction
        single_key_sats += sum(by_script[key]["exposed_satoshis"] for key in SINGLE_KEY_SCRIPTS) - residual_correction
        all_addresses += row["exposed_addresses"]
        single_key_counts = [by_script[key]["exposed_addresses"] for key in SINGLE_KEY_SCRIPTS]
        single_key_addresses_min += sum(count for count in single_key_counts if count is not None)
        thresholds.append(dict(
            id=f"ge{minimum}" if minimum else "all", min_btc=minimum,
            label=f">={minimum:,} BTC" if minimum else "All exposed (>0)",
            max_cost_usd=round(minimum * dollars_per_btc),
            single_key_addresses_min=single_key_addresses_min,
            **_risk_totals(all_addresses, all_sats, single_key_addresses_min if minimum else None,
                           single_key_sats, dollars_per_btc, supply, exposed),
        ))
    if (all_sats, single_key_sats) != (exposed, single_key):
        raise ValueError("Economic risk tiers do not reconcile with P11 exposure totals")

    callouts = census["callouts"]
    cliff = callouts["p2pk_49_9_to_50_1_btc_inclusive"]
    script_curve = None
    if p11_csv_path is not None and p11_csv_path.is_file():
        curve, script_curve = _empirical_risk_curve(p11_csv_path, dollars_per_btc, supply, exposed)
        cliff_sats = next(row["all_satoshis"] for row in curve if row["min_btc"] == 50) - next(
            row["all_satoshis"] for row in curve if row["min_btc"] == 50.1)
        cliff_50btc = dict(cliff_delta_btc=_btc(cliff_sats, 8),
                           cliff_delta_usd=float(round(cliff_sats * dollars_per_btc / SATOSHIS, 2)))
    else:
        curve = [dict(row, cost_usd=float(round(row["min_btc"] * dollars_per_btc, 2)))
                 for row in thresholds if row["min_btc"] >= 1]
        cliff_50btc = None
    return dict(
        btc_usd_reference=price,
        methodology="Totals balances above each assumed cost per key at the snapshot price. The all-output estimate "
                    "assumes one key per address. The selected series covers P2PK, P2PKH, P2WPKH, and P2TR. "
                    "Some spending rules require several signatures.",
        p2pk_50btc_cliff=dict(exposed_addresses=cliff["exposed_addresses"],
                             exposed_btc=_btc(cliff["exposed_satoshis"], 8),
                             pct_of_supply=_pct(cliff["exposed_satoshis"], supply)),
        usd_milestones=[dict(row, supply_pct=_pct(row["exposed_satoshis"], supply),
                             exposed_pct=_pct(row["exposed_satoshis"], exposed))
                        for row in callouts["usd_thresholds"]],
        thresholds=thresholds,
        curve=curve,
        cliff_50btc=cliff_50btc,
        **({"script_curve": script_curve} if script_curve is not None else {}),
    )


def load_exposure(metrics_path, census_path, p11_csv_path=None):
    metrics_path = Path(metrics_path)
    if p11_csv_path is None:
        preferred = metrics_path.parent / "p11_risq_addresses_ge1btc_2026-12-04.csv.gz"
        p11_csv_path = preferred if preferred.is_file() else next(
            iter(sorted(metrics_path.parent.glob("p11_risq_addresses_ge1btc_*.csv.gz"))), None)
    else:
        p11_csv_path = Path(p11_csv_path)
    blocks = sorted(json.loads(metrics_path.read_bytes())["blocks"], key=lambda row: int(row["block_height"]))
    census = json.loads(census_path.read_bytes())
    first_weekly = next(row for row in blocks if int(row["block_height"]) >= FIRST_WEEKLY_HEIGHT)
    anchors = (*BLOCK_DATE_ANCHORS, (int(first_weekly["block_height"]),
                                    datetime.fromisoformat(first_weekly["created_at"])))
    history = [_history_point(row, anchors) for row in blocks]
    latest = blocks[-1]
    height = int(latest["block_height"])
    if height != census["inputs"]["p11_snapshot_block"]:
        raise ValueError("P11 history and address census are from different snapshots")

    supply = circulating_satoshis(height)
    correction = exposure_correction_satoshis(height)
    exposed = _sats(latest["total_btc"]) - correction
    secure = supply - exposed
    structural = _sats(latest["total_btc_due_to_script_type_all"]) - correction
    reuse = _sats(latest["total_btc_due_to_address_reuse_all"])
    supply_map, script_heatmap, scripts = _script_maps(census["script_type_census"], correction, supply, secure)
    single_key = sum(scripts[key] for key in SINGLE_KEY_SCRIPTS)

    wealth = census["network_wealth_tiers"]
    funded = next(row["network_addresses_midpoint"] for row in wealth if row["tier_btc"] == "All Funded")
    ge1 = next(row["exposed_addresses"] for row in wealth if row["tier_btc"] == ">=1 BTC subtotal")
    address_count = int(latest["total_addresses"])

    year = date.fromisoformat(history[-1]["date_est"]).year
    baseline_block, baseline = next(
        (row, point) for row, point in zip(blocks, history)
        if point["date_basis"] == "snapshot" and date.fromisoformat(point["date_est"]).year == year
    )
    baseline_height = baseline["block_height"]
    baseline_exposed = _sats(baseline_block["total_btc"]) - exposure_correction_satoshis(baseline_height)
    baseline_supply = circulating_satoshis(baseline_height)
    summary = dict(
        secure_btc=_btc(secure), secure_pct=_pct(secure, supply), exposed_btc=_btc(exposed),
        exposed_pct=_pct(exposed, supply), exposed_single_key_core_btc=_btc(single_key),
        exposed_single_key_core_pct=_pct(single_key, supply), exposed_reuse_btc=_btc(reuse),
        exposed_reuse_pct=history[-1]["reuse_pct"], exposed_structural_btc=_btc(structural),
        exposed_structural_pct=history[-1]["structural_pct"], total_funded_addresses_est=funded,
        exposed_addresses_total=address_count, exposed_addresses_ge1btc=ge1,
        exposed_addresses_pct=_pct(address_count, funded),
        ytd_delta_exposed_btc=_btc(exposed - baseline_exposed, 0),
        ytd_delta_exposed_pp=round(100 * (exposed / supply - baseline_exposed / baseline_supply), 2),
        ytd_baseline_date=baseline["date_est"],
    )
    if p11_csv_path is not None and p11_csv_path.is_file():
        summary.update(_viable_exposure_split(p11_csv_path, supply, exposed, address_count))
    accounting = dict(
        version="Accounting Adjustment", date=history[-1]["date_est"], title="First block and duplicate mining reward adjustment",
        summary=f"{CORRECTION_NOTE} The adjusted total is {summary['exposed_btc']:,.2f} BTC "
                f"({summary['exposed_pct']:.2f}% exposed, {summary['secure_pct']:.2f}% hidden at rest).",
    )
    return dict(snapshot_block=height, snapshot_utc=latest["created_at"],
                circulating_supply_btc=_btc(supply, 8), btc_usd_reference=census["references"]["btc_usd"],
                circulating_supply_basis="Scheduled mining rewards through the snapshot block, excluding the first block’s 50 BTC.",
                census_reference_supply_btc=census["references"]["circulating_supply_btc"],
                census_reference_supply_block=census["references"]["circulating_supply_block"],
                correction_note=CORRECTION_NOTE, global_summary=summary, supply_map=supply_map,
                economic_risk=_economic_risk(census, correction, supply, exposed, single_key, p11_csv_path),
                methodology_notes=[*METHODOLOGY_REVISIONS, accounting],
                ever_revealed_addresses_est=1_500_000_000,
                wealth_heatmap=_wealth_heatmap(wealth, correction, exposed), script_heatmap=script_heatmap,
                history=history, post_peak_drivers=_post_peak_drivers(blocks, history, supply, exposed))
