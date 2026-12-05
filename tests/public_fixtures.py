"""Use published inputs and synthetic private membership in registry tests."""

import gzip
import json

from backend.config import BUNDLE_DATA, Settings


PUBLIC_REGISTRY = BUNDLE_DATA / "registry"
PRIVATE_TEST_ID = "synthetic-private-test-record"


def public_settings(data_dir):
    return Settings(registry_dir=PUBLIC_REGISTRY, exposure_data_dir=BUNDLE_DATA, data_dir=data_dir)


def write_private_registry(directory, address):
    directory.mkdir()
    for source in PUBLIC_REGISTRY.iterdir():
        (directory / source.name).symlink_to(source)
    record = dict(canary_id=PRIVATE_TEST_ID, tier=4, subtier="4B", label="Synthetic private record",
                  address_or_locator=address, script_type="P2SH", pubkey_exposed_at_rest=True,
                  btc_balance="1", usd_value_ref="49342.39", details={}, evidence_source=[], notes="")
    with gzip.open(directory / "tier4_stealth_ladder.jsonl.gz", "wt", encoding="utf-8") as stream:
        stream.write(json.dumps(record) + "\n")
    return record
