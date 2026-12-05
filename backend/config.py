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


APP_ROOT = Path(__file__).resolve().parents[1]
BUNDLE_DATA = APP_ROOT / "bundle_data"
LOCAL_REGISTRY = APP_ROOT.parent / "btc-quantum-canaries" / "registry"
LOCAL_EXPOSURE = APP_ROOT.parent / "btc-quantum-exec-analysis" / "data"
P11_CSV = "p11_risq_addresses_ge1btc_2026-12-04.csv"


def _env_path(name):
    value = os.getenv(name)
    return Path(value) if value is not None else None


def _registry_dir():
    override = _env_path("CANARY_REGISTRY_DIR")
    if override is not None:
        return override
    return LOCAL_REGISTRY if LOCAL_REGISTRY.is_dir() else BUNDLE_DATA / "registry"


@dataclass
class Settings:
    registry_dir: Path = field(default_factory=_registry_dir)
    data_dir: Path = field(default_factory=lambda: Path(os.getenv(
        "CANARY_DATA_DIR", APP_ROOT / "data")))
    vapid_subject: str = "mailto:alerts@cryptocanary.local"
    exposure_data_dir: Path | None = field(default_factory=lambda: _env_path("CANARY_EXPOSURE_DATA_DIR"))

    def _snapshot(self, env_name, local_name, bundle_name=None):
        override = _env_path(env_name)
        if override is not None:
            return override
        bundle_name = bundle_name or local_name
        if self.exposure_data_dir is not None:
            local = self.exposure_data_dir / local_name
            bundled = self.exposure_data_dir / bundle_name
            return bundled if not local.is_file() and bundled.is_file() else local
        local = LOCAL_EXPOSURE / local_name
        return local if local.is_file() else BUNDLE_DATA / bundle_name

    @property
    def db_path(self):
        return self.data_dir / "canary.db"

    @property
    def canary_index_path(self):
        return self.data_dir / "canary_index.db"

    @property
    def p11_addresses_path(self):
        return self._snapshot("CANARY_P11_CSV", P11_CSV, P11_CSV + ".gz")

    @property
    def p11_metrics_path(self):
        return self._snapshot("CANARY_P11_METRICS", "p11_risq_metrics_2026-12-04.json")

    @property
    def btc_census_path(self):
        return self._snapshot("CANARY_CENSUS_JSON", "bitcoin_address_census.json")

    @property
    def lost_eth_path(self):
        return self._snapshot("CANARY_LOST_ETH_CSV", "lost-eth-repo/Lost Eth.csv", "Lost Eth.csv")

    @property
    def lost_eth_audit_path(self):
        name = "lost_eth_live_audit_2026-12-04.json"
        return self._snapshot("CANARY_LOST_ETH_AUDIT", "enrichment/" + name, name)

    @property
    def keys_path(self):
        return self.data_dir / "keys.json"


def _pem(key):
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                             serialization.NoEncryption()).decode("ascii")


def load_or_create_keys(keys_path):
    keys_json = os.getenv("CANARY_KEYS_JSON")
    if keys_json is not None:
        keys = json.loads(keys_json)
        fields = ("vapid_private_pem", "vapid_public_b64url", "oracle_private_pem",
                  "oracle_public_b64", "oracle_key_id")
        if not isinstance(keys, dict) or any(
            not isinstance(keys.get(name), str) or not keys[name] for name in fields
        ):
            raise ValueError("CANARY_KEYS_JSON must contain the five signing identity fields")
        return keys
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
