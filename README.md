# Crypto Canary

Crypto Canary monitors public-key exposure and signs of key compromise on Bitcoin and Ethereum. It tracks burns, documented losses, dormant cohorts, and proof canaries.

- The live dashboard includes the full backend, browser push, server-sent events (SSE), and webhooks. [crypto-canary.onrender.com](https://crypto-canary.onrender.com/)
- The GitHub Pages mirror serves a static dashboard and bundled snapshots. [jconorgrogan.github.io/crypto-canary](https://jconorgrogan.github.io/crypto-canary/)

## Public-key exposure

At block 978,177 in Nov 2026, 64.10% of circulating supply (12.90M BTC) was hidden at rest. A hash hides the public key while the output is unspent. Spending reveals it in the mempool. Long-term protection requires migration to post-quantum signatures before keys can be broken fast enough to intercept a spend. Exposed keys are already public through address reuse or an output type such as P2PK or Taproot.

The **Supply at Economic Risk of Cracking** table estimates the exposed BTC held in addresses whose balance meets each assumed break-even cost per key at the snapshot price. **All Exposed** applies the same balance cutoff across scripts. **Single-Key Only** covers P2PK, P2PKH, P2WPKH, and P2TR. A multisig output with a threshold of `m` signatures requires `m` key breaks, so the all-exposed curve is an upper bound under the per-key cost assumption. The last row includes all funded exposed addresses in scope. The single-key address count there is a lower bound because the census lacks per-script counts below 1 BTC.

## Heuristic confidence

The dashboard combines reviewed movements with the control index, which compares dormant exposed coins moving against same-age coins with keys still hidden. The scale reports evidence of a possible key break.

| Level | Signals |
| --- | --- |
| 0 · No Signal | No qualifying movement and a control ratio below 2.0x. |
| 1 · Low Confidence | A WATCH signal or a control ratio from 2.0x up to 3.0x. |
| 2 · Elevated Confidence | A HIGH signal, a 50% to below 85% key-break estimate, or a control ratio of at least 3.0x. |
| 3 · High Confidence | A qualifying proof-canary hit or a reviewed key-break estimate of at least 85%. |

## Local setup

The dashboard starts with the public snapshots in `bundle_data/` and builds its SQLite index in the runtime data directory. Local sibling snapshots take precedence when present. The bundle contains Tier 4B aggregates. Public P11 entries carry no Tier 4B membership.

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m uvicorn backend.app:app --host 127.0.0.1 --port 8787
```

Open [the dashboard](http://127.0.0.1:8787/). The first boot builds the index. Allow roughly 100 MB for SQLite and additional space when the index is rebuilt.

Run tests and rebuild the GitHub Pages snapshot from the repository root.

```sh
PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -v
PYTHONDONTWRITEBYTECODE=1 python scripts/build_static_site.py
```

To submit an address or change the methodology, see the [contributing guide](CONTRIBUTING.md). The project uses the [MIT License](LICENSE).

## Docker

```sh
docker build -t crypto-canary .
docker run --rm -p 8787:8787 -v crypto-canary-data:/data crypto-canary
```

Uvicorn runs as `canary` (UID 10001). The startup process initializes ownership on a fresh volume before dropping privileges.

## Render

In [Render Blueprints](https://dashboard.render.com/blueprints), select **New Blueprint Instance**, connect the GitHub repo containing `render.yaml`, and select **Deploy Blueprint**. The Starter service mounts a 1 GB disk at `/data`.

## Railway

In [Railway](https://railway.com/new), select **Deploy from GitHub Repo** and choose the repo containing `railway.json`. Add a volume mounted at `/data` to retain alerts and signing keys. Set `FORWARDED_ALLOW_IPS=*` in the service variables and generate a public domain under **Networking**.

## Fly.io

```sh
fly auth login
fly launch --copy-config --no-deploy
fly volumes list
# Run this only if launch did not create canary_data.
fly volumes create canary_data --region iad --size 1
fly deploy --remote-only
```

Choose an available app name if `crypto-canary` is taken. Keep one Machine with the SQLite volume.

## Environment variables

| Variable | Default or purpose |
| --- | --- |
| `PORT` | Container HTTP port, default `8787`. |
| `CANARY_DATA_DIR` | SQLite and file-based keys. Local default `data/`. Container default `/data`. |
| `CANARY_REGISTRY_DIR` | Registry snapshot directory. |
| `CANARY_EXPOSURE_DATA_DIR` | Override the directory for the exposure snapshots below. |
| `CANARY_P11_CSV` | P11 address snapshot, in CSV or gzip-compressed CSV format. |
| `CANARY_P11_METRICS` | P11 metrics JSON. |
| `CANARY_CENSUS_JSON` | Bitcoin address census JSON. |
| `CANARY_LOST_ETH_CSV` | Lost ETH CSV. |
| `CANARY_LOST_ETH_AUDIT` | Lost ETH audit JSON. |
| `CANARY_KEYS_JSON` | Secret containing the contents of a generated `data/keys.json`. Preserves signing identities with ephemeral storage. |
| `CANARY_RECENT_PULSE_LIVE_APPROVED` | Set to `1` to enable the public block feed from mempool.space. Container default `1`. |
| `FORWARDED_ALLOW_IPS` | Trusted proxy addresses for forwarded HTTPS headers. Use `*` only when access is restricted to a trusted proxy. |
