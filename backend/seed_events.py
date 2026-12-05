"""Historical observations used to populate an empty event database."""
from datetime import datetime, timezone

from .verdict_engine import score_event


def build_seed_events(keys: dict) -> list[dict]:
    # For month-only observations, the first of the month is a timeline sort key.
    cases = (
        ("nums-rotation", "2026-12-04", "6A", 19701, 978787, "Taproot vault used its expected spending script",
         dict(taproot_script_path=True)),
        ("p2pk-wave", "2026-12-04", "5A", 3900, 978774, "Blocks 978,770 to 978,774 matched a court record and consolidated funds at one destination",
         dict(ny_lawsuit_overlap="153119/2026", patoshi_overlap="0/15", p2wsh_consolidation=True)),
        ("2017-cohort", "2026-07", "4D", 5908, None, "2017 dormant cohort, hidden-key P2PKH wake-up",
         dict(pubkey_exposed_at_rest=False)),
        ("2010-test-send", "2026-05", "4D", 20, None, "2010 wallet test-send then sweep",
         dict(single_owner=True, test_send=True)),
        ("2010-cluster", "2026-01", "4D", 2000, None, "2010 cluster SegWit consolidation",
         dict(single_owner=True, segwit_consolidation=True)),
        ("909-whale", "2026-01-19", "4D", 909, None, "Whale movement after 13.2 years",
         dict(single_owner=True)),
    )
    events = []
    for slug, period, tier, amount, height, label, evidence in cases:
        date = period + "-01" if len(period) == 7 else period
        created = datetime.fromisoformat(date).replace(tzinfo=timezone.utc)
        ts = created.timestamp()
        events.append(score_event(dict(id="seed-" + slug, created_at=created.isoformat(),
                                       created_at_ts=ts,
                                       observed_period=period, is_simulated=False, chain="BTC", tier=tier,
                                       btc_amount=amount, block_height=height, address=None, txid=None,
                                       label=label, fingerprints=evidence), keys))
    assert all(event["verdict"] in {"OWNER", "CUSTODY"} for event in events)
    return events
