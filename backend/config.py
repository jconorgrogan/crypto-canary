"""Runtime settings and persistent signing identities."""
import base64
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import tempfile

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519


@dataclass
class Settings:
    registry_dir: Path = field(default_factory=lambda: Path(os.getenv(
        "CANARY_REGISTRY_DIR", "/Users/computer/btc-quantum-canaries/registry")))
    data_dir: Path = field(default_factory=lambda: Path(os.getenv(
        "CANARY_DATA_DIR", Path(__file__).resolve().parents[1] / "data")))
    vapid_subject: str = "mailto:alerts@cryptocanary.local"
    exposure_data_dir: Path = field(default_factory=lambda: Path(os.getenv(
        "CANARY_EXPOSURE_DATA_DIR", "/Users/computer/btc-quantum-exec-analysis/data")))

    @property
    def db_path(self):
        return self.data_dir / "canary.db"

    @property
    def canary_index_path(self):
        return self.data_dir / "canary_index.db"

    @property
    def p11_addresses_path(self):
        return self.exposure_data_dir / "p11_risq_addresses_ge1btc_2026-12-04.csv"

    @property
    def p11_metrics_path(self):
        return self.exposure_data_dir / "p11_risq_metrics_2026-12-04.json"

    @property
    def btc_census_path(self):
        return self.exposure_data_dir / "bitcoin_address_census.json"

    @property
    def lost_eth_path(self):
        return self.exposure_data_dir / "lost-eth-repo" / "Lost Eth.csv"

    @property
    def lost_eth_audit_path(self):
        return self.exposure_data_dir / "enrichment" / "lost_eth_live_audit_2026-12-04.json"

    @property
    def keys_path(self):
        return self.data_dir / "keys.json"

def _pem(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode("ascii")


def load_or_create_keys(keys_path):
    path = Path(keys_path)
    try:
        return json.loads(path.read_bytes())
    except FileNotFoundError:
        path.parent.mkdir(parents=True, exist_ok=True)
    vapid = ec.generate_private_key(ec.SECP256R1())
    point = vapid.public_key().public_bytes(serialization.Encoding.X962,
                                             serialization.PublicFormat.UncompressedPoint)
    oracle = ed25519.Ed25519PrivateKey.generate()
    public = oracle.public_key().public_bytes_raw()
    keys = dict(vapid_private_pem=_pem(vapid),
                vapid_public_b64url=base64.urlsafe_b64encode(point).rstrip(b"=").decode(),
                oracle_private_pem=_pem(oracle), oracle_public_b64=base64.b64encode(public).decode(),
                oracle_key_id=hashlib.sha256(public).hexdigest()[:16])
    # Publish a complete, mode-0600 file. Concurrent workers keep the winner's identity.
    with tempfile.NamedTemporaryFile(dir=path.parent, mode="w") as tmp:
        json.dump(keys, tmp)
        tmp.flush()
        os.fsync(tmp.fileno())
        try:
            os.link(tmp.name, path)
        except FileExistsError:
            return json.loads(path.read_bytes())
    return keys
