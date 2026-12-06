# syntax=docker/dockerfile:1
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CANARY_DATA_DIR=/data \
    CANARY_RECENT_PULSE_LIVE_APPROVED=1 \
    CANARY_METRICS_CHECKPOINT_LIVE=1
WORKDIR /app

RUN groupadd --gid 10001 canary \
    && useradd --uid 10001 --gid 10001 --no-create-home canary \
    && install -d -o canary -g canary /data
COPY requirements.txt .
RUN pip install --no-cache-dir --no-compile -r requirements.txt
COPY backend/ backend/
COPY frontend/ frontend/
COPY frontend/og-card.png frontend/og-card.png
COPY bundle_data/ bundle_data/
COPY scripts/live_canary_sweep.py scripts/live_canary_sweep.py
# The Atom endpoint is generated from the latest validated heartbeat at runtime.
COPY docs/api/live-heartbeat.json docs/api/live-heartbeat.json
COPY docs/api/site-metrics.json docs/api/site-metrics.json
COPY docs/api/migration-tracker.json docs/api/migration-tracker.json
RUN test -z "$(find bundle_data -name tier4_stealth_ladder.jsonl.gz -print -quit)"

EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --start-period=60s \
    CMD python -c 'import os, urllib.request; urllib.request.urlopen("http://127.0.0.1:" + (os.getenv("PORT") or "8787") + "/api/health", timeout=3).close()'

# Fresh volume roots can be owned by root. Prepare the directory and drop
# privileges before importing the app or handling traffic.
COPY <<'PY' /usr/local/bin/canary-start.py
import os
import pwd
import sys
from pathlib import Path

if os.getuid() == 0:
    runtime = Path(os.environ["CANARY_DATA_DIR"])
    runtime.mkdir(parents=True, exist_ok=True)
    user = pwd.getpwnam("canary")
    if runtime.stat().st_uid != user.pw_uid:
        os.chown(runtime, user.pw_uid, user.pw_gid)
    os.initgroups(user.pw_name, user.pw_gid)
    os.setgid(user.pw_gid)
    os.setuid(user.pw_uid)

port = os.getenv("PORT") or "8787"
os.execv(sys.executable, [
    sys.executable, "-m", "uvicorn", "backend.app:app",
    "--host", "0.0.0.0", "--port", port, "--no-access-log",
])
PY
CMD ["python", "/usr/local/bin/canary-start.py"]
