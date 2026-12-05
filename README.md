# Crypto Canary

The dashboard starts with the public snapshots in `bundle_data/` and builds its SQLite index in the runtime data directory. Local sibling snapshots take precedence when present. The bundle contains Tier 4B aggregates. Public P11 entries carry no Tier 4B membership.

## Local

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m uvicorn backend.app:app --host 127.0.0.1 --port 8787
```

Open [the dashboard](http://127.0.0.1:8787/). The first boot builds the index. Allow roughly 100 MB for SQLite and additional space when the index is rebuilt.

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
