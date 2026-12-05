# Crypto Canary

Crypto Canary tracks public-key exposure and reviews transactions involving burn addresses, reported losses, dormant funds, vaults, and Bitcoin puzzles.

- Browse the snapshot dashboard and search its published address sample. [GitHub Pages dashboard](https://jconorgrogan.github.io/crypto-canary/)
- Use the full address registry, live transaction updates, and browser, ntfy.sh, or webhook alerts. [Live Render dashboard](https://crypto-canary.onrender.com/)

## Public-key exposure

At block 978,177 in November 2026, 64.10% of circulating supply (12.90 million BTC) had no recorded key exposure. Public keys can appear in a funded output such as P2PK or Taproot, or become visible through a previous spend.

The **Exposed Bitcoin above each assumed cost per key** chart totals balances meeting each cutoff at the snapshot price. **All Exposed (upper bound: 1 key/addr)** applies one key's cost to each address. **Single-Key Only** covers P2PK, P2PKH, P2WPKH, and P2TR output types. The last row includes all funded exposed addresses in scope. The selected-output address count in that row is a minimum because output type counts are unavailable below 1 BTC.

## How the alert level is set

The highest matching level wins. The comparison ratio uses illustrative quarterly values. The event rules exclude simulations and use fixed rule scores for review priority.

| Level | Rule |
| --- | --- |
| 0 · No flagged events | The comparison ratio is below 2 and no recorded event triggers a higher level. |
| 1 · Watch | The comparison ratio is at least 2 but below 3, a move is flagged for review, or a move scores at least 15% but below 50%. |
| 2 · Elevated alert | The comparison ratio reaches 3, a move is classified as an elevated alert, or a move scores at least 50% but below 85%. |
| 3 · High alert | A move scores at least 85%, or a move in burn groups 0A or 0B, vault group 6A, or puzzle group 6B is classified as a possible key compromise. |

## Local setup

The dashboard starts with the public snapshots in `bundle_data/` and builds its SQLite index in the runtime data directory. The live backend can use configured local snapshots. The Pages builder defaults to the public bundle, which publishes only aggregate figures for private watch group 4B.

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m uvicorn backend.app:app --host 127.0.0.1 --port 8787
```

Open [the dashboard](http://127.0.0.1:8787/). The first boot builds the index. Allow roughly 100 MB for SQLite and additional space when the index is rebuilt.

Install the test dependencies, run the suite, and rebuild the GitHub Pages snapshot from the repository root.

```sh
python -m pip install -r requirements-test.txt
PYTHONDONTWRITEBYTECODE=1 python -m unittest discover -s tests -v
PYTHONDONTWRITEBYTECODE=1 python scripts/build_static_site.py
```

Use the issue form to propose a public address or see the contributing guide for methodology changes. [Verified-address issue form](https://github.com/jconorgrogan/crypto-canary/issues/new?template=verified-address.yml) · [Contributing guide](CONTRIBUTING.md) The project uses the [MIT License](LICENSE).

## Docker

```sh
docker build -t crypto-canary .
docker run --rm -p 8787:8787 -v crypto-canary-data:/data crypto-canary
```

Uvicorn runs as `canary` (UID 10001). The startup process initializes ownership on a fresh volume before dropping privileges.

## Render

In [Render Blueprints](https://dashboard.render.com/blueprints), select **New Blueprint Instance**, connect the GitHub repo containing `render.yaml`, and select **Deploy Blueprint**. The blueprint uses the Free plan with ephemeral storage. Set `CANARY_KEYS_JSON` as a Render secret if the service needs a stable signing identity across restarts.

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
| `CANARY_P11_CSV` | Project Eleven address snapshot, in CSV or gzip-compressed CSV format. |
| `CANARY_P11_METRICS` | Project Eleven exposure metrics in JSON format. |
| `CANARY_CENSUS_JSON` | Bitcoin address census JSON. |
| `CANARY_LOST_ETH_CSV` | Lost ETH CSV. |
| `CANARY_LOST_ETH_AUDIT` | Lost ETH audit JSON. |
| `CANARY_KEYS_JSON` | Secret containing the contents of a generated `data/keys.json`. Preserves signing identities with ephemeral storage. |
| `CANARY_RECENT_PULSE_LIVE_APPROVED` | Set to `1` to enable the public block feed from mempool.space. Container default `1`. |
| `FORWARDED_ALLOW_IPS` | Trusted proxy addresses for forwarded HTTPS headers. Use `*` only when access is restricted to a trusted proxy. |
