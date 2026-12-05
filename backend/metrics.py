"""Cookieless aggregate metrics. No raw request identifiers are persisted."""

import hashlib
import hmac
import ipaddress
import re
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Lock
from urllib.parse import urlsplit
from uuid import UUID, uuid4

EVENTS = ("pageview", "tab_overview", "tab_wallet", "tab_canaries", "wallet_check",
          "tipjar_open", "tipjar_copy", "citation_copy")
SITES = ("pages", "render", "other")
HOUR_FIELDS = {"pageviews": "pageview", "wallet_checks": "wallet_check", "tipjar_opens": "tipjar_open"}
ORIGINS = {"https://jconorgrogan.github.io", "https://crypto-canary.onrender.com"}
CHECKPOINT_PATH = Path(__file__).resolve().parents[1] / "docs/api/site-metrics.json"
LIVE_URL = "https://crypto-canary.onrender.com/api/metrics"
HOST_LIMIT = 200
SELF_HOSTS = {"jconorgrogan.github.io", "crypto-canary.onrender.com", "localhost", "127.0.0.1"}


def normalize_referrer(value):
    if not value or not isinstance(value, str):
        return "direct"
    try:
        parsed = urlsplit(value if "://" in value or value.startswith("//") else "//" + value)
        if parsed.scheme and parsed.scheme.lower() not in ("http", "https"):
            return "direct"
        host = (parsed.hostname or "").lower().removeprefix("www.")
    except ValueError:
        return "direct"
    if host in SELF_HOSTS or host == "direct":
        return "direct"
    if host == "other":
        return "other"
    if not re.fullmatch(r"[a-z0-9.-]{1,64}", host) or "." not in host:
        return "direct"
    try:
        ipaddress.ip_address(host)
        return "direct"
    except ValueError:
        pass
    # Reject numeric IP variants, malformed labels and wallet/hash-like labels.
    labels = host.split(".")
    if (not labels[-1].isalpha() or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?", label)
        or len(label) >= 26 for label in labels
    )):
        return "direct"
    return "x.com" if host == "twitter.com" else host


def iso(now):
    return now.astimezone(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def hour_key(now):
    return iso(now.replace(minute=0, second=0, microsecond=0))


def zero_counts(keys):
    return dict.fromkeys(keys, 0)


class Metrics:
    def __init__(self, db, clock=None):
        self.db = db
        self.clock = clock or (lambda: datetime.now(UTC))
        self.lock = Lock()
        self.day = None
        self.salt = None
        with db.connect() as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS metrics_totals(
                    metric_key TEXT PRIMARY KEY, count INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS metrics_hourly(
                    hour_utc TEXT NOT NULL, event TEXT NOT NULL, count INTEGER NOT NULL,
                    PRIMARY KEY(hour_utc, event));
                CREATE TABLE IF NOT EXISTS metrics_daily_uniques(
                    day_utc TEXT NOT NULL, visitor_hash TEXT PRIMARY KEY);
                CREATE TABLE IF NOT EXISTS metrics_meta(
                    key TEXT PRIMARY KEY, value TEXT NOT NULL);
            """)
            conn.executemany("INSERT OR IGNORE INTO metrics_meta VALUES (?, ?)",
                             [("instance_id", str(uuid4())), ("started_at_utc", iso(self.clock()))])
        self.rotate()

    def _rotate(self, conn, now):
        day = now.date().isoformat()
        if day != self.day:
            self.day, self.salt = day, secrets.token_bytes(32)
            conn.execute("PRAGMA secure_delete = ON")
            conn.execute("DELETE FROM metrics_daily_uniques WHERE day_utc != ?", (day,))

    def rotate(self):
        with self.lock, self.db.connect() as conn:
            self._rotate(conn, self.clock())

    def hit(self, event, site, referrer_host, client_ip, user_agent):
        if event not in EVENTS or site not in SITES:
            raise ValueError("Invalid metric")
        with self.lock, self.db.connect() as conn:
            now = self.clock()
            self._rotate(conn, now)
            if not conn.in_transaction:
                conn.execute("BEGIN IMMEDIATE")
            digest = hmac.new(self.salt, f"{client_ip}|{user_agent}".encode(), hashlib.sha256).hexdigest()[:16]
            conn.execute("INSERT OR IGNORE INTO metrics_daily_uniques VALUES (?, ?)", (self.day, digest))
            keys = ["event:" + event]
            # Source breakdowns describe visits, not repeated interactions.
            if event == "pageview":
                host = normalize_referrer(referrer_host)
                if host not in ("direct", "other"):
                    known = conn.execute("SELECT 1 FROM metrics_totals WHERE metric_key = ?", ("ref:" + host,)).fetchone()
                    if not known and conn.execute("""
                        SELECT COUNT(*) FROM metrics_totals WHERE metric_key LIKE 'ref:%'
                        AND metric_key NOT IN ('ref:direct', 'ref:other')
                    """).fetchone()[0] >= HOST_LIMIT:
                        host = "other"
                keys.extend(("site:" + site, "ref:" + host))
            conn.executemany("""
                INSERT INTO metrics_totals VALUES (?, 1)
                ON CONFLICT(metric_key) DO UPDATE SET count = count + 1
            """, [(key,) for key in keys])
            conn.execute("""
                INSERT INTO metrics_hourly VALUES (?, ?, 1)
                ON CONFLICT(hour_utc, event) DO UPDATE SET count = count + 1
            """, (hour_key(now), event))
            conn.execute("DELETE FROM metrics_hourly WHERE hour_utc < ?", (hour_key(now - timedelta(hours=47)),))

    def summary(self):
        with self.lock, self.db.connect() as conn:
            now = self.clock()
            self._rotate(conn, now)
            meta = dict(conn.execute("SELECT key, value FROM metrics_meta"))
            totals = dict(conn.execute("SELECT metric_key, count FROM metrics_totals"))
            hours = {}
            for hour, event, count in conn.execute(
                "SELECT hour_utc, event, count FROM metrics_hourly WHERE hour_utc >= ? ORDER BY hour_utc",
                (hour_key(now - timedelta(hours=47)),)
            ):
                bucket = hours.setdefault(hour, dict(hour_utc=hour, **zero_counts(HOUR_FIELDS)))
                for field, name in HOUR_FIELDS.items():
                    if event == name:
                        bucket[field] = count
            refs = [{"host": key[4:], "count": count} for key, count in totals.items() if key.startswith("ref:")]
            unique = conn.execute("SELECT COUNT(*) FROM metrics_daily_uniques WHERE day_utc = ?", (self.day,)).fetchone()[0]
            return dict(meta, updated_at_utc=iso(now), today_utc=self.day, unique_visitors_today=unique,
                        events={key: totals.get("event:" + key, 0) for key in EVENTS},
                        sites={key: totals.get("site:" + key, 0) for key in SITES},
                        referrers=sorted(refs, key=lambda row: (-row["count"], row["host"])), hourly=list(hours.values()))


def empty_checkpoint():
    return dict(updated_at_utc=None, total_events=zero_counts(EVENTS), total_sites=zero_counts(SITES),
                total_referrers={}, daily=[], hourly=[], last_instance=None)


# The checkpoint is a public artifact. Reject unknown fields, malformed keys,
# and arbitrary strings before any data from the live endpoint is published.
def require(condition):
    if not condition:
        raise ValueError("Invalid public metrics data")


def exact(value, keys):
    require(isinstance(value, dict) and set(value) == set(keys))


def counter(value):
    require(type(value) is int and 0 <= value <= 2**53 - 1)


def counts(value, keys=None):
    require(isinstance(value, dict))
    if keys is not None:
        require(set(value) <= set(keys))
    else:
        require(len(value) <= HOST_LIMIT + 2)
        require(all(normalize_referrer(host) == host for host in value))
    for count in value.values():
        counter(count)


def timestamp(value, day=False, hour=False):
    pattern = r"\d{4}-\d{2}-\d{2}" if day else r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?Z"
    require(isinstance(value, str) and re.fullmatch(pattern, value))
    parsed = datetime.fromisoformat(value)
    if hour:
        require(parsed.minute == parsed.second == parsed.microsecond == 0)
    return parsed


def instance_id(value):
    require(isinstance(value, str) and str(UUID(value)) == value)


def buckets(rows, daily=False):
    key = "day_utc" if daily else "hour_utc"
    fields = tuple(HOUR_FIELDS) + (("unique_visitors_est",) if daily else ())
    require(isinstance(rows, list) and len(rows) <= (30 if daily else 48))
    seen = set()
    for row in rows:
        exact(row, (key, *fields))
        timestamp(row[key], day=daily, hour=not daily)
        require(row[key] not in seen)
        seen.add(row[key])
        for field in fields:
            counter(row[field])


def validate_snapshot(live):
    exact(live, ("instance_id", "started_at_utc", "updated_at_utc", "today_utc",
                 "unique_visitors_today", "events", "sites", "referrers", "hourly"))
    instance_id(live["instance_id"])
    timestamp(live["started_at_utc"])
    timestamp(live["updated_at_utc"])
    timestamp(live["today_utc"], day=True)
    counter(live["unique_visitors_today"])
    counts(live["events"], EVENTS)
    counts(live["sites"], SITES)
    require(isinstance(live["referrers"], list))
    refs = {}
    for row in live["referrers"]:
        exact(row, ("host", "count"))
        require(isinstance(row["host"], str) and row["host"] not in refs)
        refs[row["host"]] = row["count"]
    counts(refs)
    buckets(live["hourly"])
    return refs


def validate_checkpoint(checkpoint):
    exact(checkpoint, empty_checkpoint())
    if checkpoint["updated_at_utc"] is not None:
        timestamp(checkpoint["updated_at_utc"])
    counts(checkpoint["total_events"], EVENTS)
    counts(checkpoint["total_sites"], SITES)
    counts(checkpoint["total_referrers"])
    buckets(checkpoint["daily"], daily=True)
    buckets(checkpoint["hourly"])
    last = checkpoint["last_instance"]
    if last is not None:
        exact(last, ("instance_id", "events", "sites", "referrers", "unique_visitors_today", "today_utc", "hourly"))
        instance_id(last["instance_id"])
        counts(last["events"], EVENTS)
        counts(last["sites"], SITES)
        counts(last["referrers"])
        counter(last["unique_visitors_today"])
        timestamp(last["today_utc"], day=True)
        buckets(last["hourly"])


def merge_site_metrics(checkpoint, live_snapshot):
    """Add only uncheckpointed counts; hour buckets need their own baselines."""
    from copy import deepcopy

    checkpoint = checkpoint or empty_checkpoint()
    validate_checkpoint(checkpoint)
    refs = validate_snapshot(live_snapshot)
    live = live_snapshot
    now = timestamp(live["updated_at_utc"])
    if checkpoint["updated_at_utc"] and now < timestamp(checkpoint["updated_at_utc"]):
        return deepcopy(checkpoint)
    result = deepcopy(checkpoint)
    previous = checkpoint["last_instance"] or {}
    same = previous.get("instance_id") == live["instance_id"]
    prior = previous if same else {}

    for category, current in (("events", live["events"]), ("sites", live["sites"]), ("referrers", refs)):
        totals = result["total_" + category]
        old = prior.get(category, {})
        for key, value in current.items():
            delta = max(0, value - old.get(key, 0))
            if not delta:
                continue
            target = key
            if category == "referrers" and key not in totals and key not in ("direct", "other"):
                if len(set(totals) - {"direct", "other"}) >= HOST_LIMIT:
                    target = "other"
            totals[target] = totals.get(target, 0) + delta

    hours = {row["hour_utc"]: row for row in result["hourly"]}
    days = {row["day_utc"]: row for row in result["daily"]}
    old_hours = {row["hour_utc"]: row for row in prior.get("hourly", [])}

    def daily(day):
        return days.setdefault(day, dict(day_utc=day, unique_visitors_est=0, **zero_counts(HOUR_FIELDS)))

    for row in live["hourly"]:
        hour = row["hour_utc"]
        bucket = hours.setdefault(hour, dict(hour_utc=hour, **zero_counts(HOUR_FIELDS)))
        day = daily(hour[:10])
        for field in HOUR_FIELDS:
            delta = max(0, row[field] - old_hours.get(hour, {}).get(field, 0))
            bucket[field] += delta
            day[field] += delta

    today = live["today_utc"]
    unique = daily(today)
    old_unique = prior.get("unique_visitors_today", 0) if prior.get("today_utc") == today else 0
    unique["unique_visitors_est"] += max(0, live["unique_visitors_today"] - old_unique)
    result.update(
        updated_at_utc=live["updated_at_utc"],
        daily=[days[key] for key in sorted(days) if (now.date() - timedelta(days=29)).isoformat() <= key <= today],
        hourly=[hours[key] for key in sorted(hours) if hour_key(now - timedelta(hours=47)) <= key <= hour_key(now)],
        last_instance=dict(instance_id=live["instance_id"], events=dict(live["events"]), sites=dict(live["sites"]),
                           referrers=refs, unique_visitors_today=max(old_unique, live["unique_visitors_today"]),
                           today_utc=today, hourly=deepcopy(live["hourly"])),
    )
    validate_checkpoint(result)
    return result
