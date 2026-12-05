"""SQLite storage for cookie-based alert profiles, subscriptions, and event records."""

import json
import os
import secrets
import sqlite3
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path


ACTIVE_PROFILE = """
    webhook_url IS NOT NULL OR ntfy_topic IS NOT NULL OR EXISTS (
        SELECT 1 FROM alert_push_devices WHERE profile_id = alert_profiles.id
    )
"""


def utc_iso(timestamp=None):
    value = datetime.now(UTC) if timestamp is None else datetime.fromtimestamp(timestamp, UTC)
    return value.isoformat().replace("+00:00", "Z")


class DeviceAlreadyRegistered(Exception):
    pass


class Database:
    def __init__(self, path):
        self.path = Path(path)

    @contextmanager
    def connect(self):
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA foreign_keys = ON")
            with connection:
                yield connection
        finally:
            connection.close()

    def initialize(self, normalize_event):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(self.path, os.O_CREAT | os.O_RDONLY, 0o600)
        try:
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
        with self.connect() as connection:
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS alert_profiles (
                    id INTEGER PRIMARY KEY,
                    cookie_id TEXT NOT NULL UNIQUE,
                    min_severity TEXT NOT NULL DEFAULT 'INFO',
                    webhook_url TEXT,
                    webhook_secret TEXT NOT NULL,
                    ntfy_topic TEXT
                );
                CREATE TABLE IF NOT EXISTS alert_push_devices (
                    id INTEGER PRIMARY KEY,
                    profile_id INTEGER NOT NULL REFERENCES alert_profiles(id) ON DELETE CASCADE,
                    endpoint TEXT NOT NULL UNIQUE,
                    p256dh TEXT NOT NULL,
                    auth TEXT NOT NULL,
                    user_agent TEXT
                );
                CREATE TABLE IF NOT EXISTS events (
                    id TEXT PRIMARY KEY NOT NULL,
                    created_at TEXT NOT NULL,
                    created_at_ts REAL NOT NULL,
                    is_simulated INTEGER NOT NULL,
                    payload_json TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS alert_delivery_logs (
                    id INTEGER PRIMARY KEY,
                    event_id TEXT NOT NULL,
                    profile_id INTEGER NOT NULL REFERENCES alert_profiles(id) ON DELETE CASCADE,
                    channel TEXT NOT NULL,
                    status TEXT NOT NULL,
                    detail TEXT,
                    created_at TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS events_created_at_idx ON events(created_at_ts DESC);
                CREATE INDEX IF NOT EXISTS alert_push_profile_idx ON alert_push_devices(profile_id);
            """)
            connection.execute("BEGIN IMMEDIATE")
            columns = {row["name"] for row in connection.execute("PRAGMA table_info(events)")}
            if "unlock_at_ts" in columns:
                for row in connection.execute("SELECT id, payload_json FROM events"):
                    event = normalize_event(json.loads(row["payload_json"]))
                    connection.execute("UPDATE events SET payload_json = ? WHERE id = ?",
                                       (json.dumps(event), row["id"]))
                connection.execute("ALTER TABLE events DROP COLUMN unlock_at_ts")

    @staticmethod
    def _profile(connection, cookie_id):
        if not cookie_id:
            return None
        row = connection.execute(
            "SELECT * FROM alert_profiles WHERE cookie_id = ?", (cookie_id,)
        ).fetchone()
        return dict(row) if row else None

    def profile(self, cookie_id):
        with self.connect() as connection:
            return self._profile(connection, cookie_id)

    @staticmethod
    def _create_profile(connection):
        return dict(connection.execute("""
            INSERT INTO alert_profiles (cookie_id, webhook_secret)
            VALUES (?, ?) RETURNING *
        """, (secrets.token_urlsafe(32), secrets.token_urlsafe(32))).fetchone())

    def save_preferences(self, cookie_id, changes):
        changes = {key: changes[key] for key in ("min_severity", "webhook_url", "ntfy_topic")
                   if key in changes}
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            profile = self._profile(connection, cookie_id) or self._create_profile(connection)
            if not changes:
                return profile
            if "webhook_url" in changes and changes["webhook_url"] != profile["webhook_url"]:
                changes["webhook_secret"] = secrets.token_urlsafe(32)
            assignments = ", ".join(f"{key} = ?" for key in changes)
            return dict(connection.execute(
                f"UPDATE alert_profiles SET {assignments} WHERE id = ? RETURNING *",
                (*changes.values(), profile["id"]),
            ).fetchone())

    def save_device(self, cookie_id, endpoint, p256dh, auth, user_agent):
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            profile = self._profile(connection, cookie_id) or self._create_profile(connection)
            row = connection.execute("""
                INSERT INTO alert_push_devices (profile_id, endpoint, p256dh, auth, user_agent)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(endpoint) DO UPDATE SET
                    p256dh = excluded.p256dh, auth = excluded.auth, user_agent = excluded.user_agent
                WHERE alert_push_devices.profile_id = excluded.profile_id
                RETURNING id
            """, (profile["id"], endpoint, p256dh, auth, user_agent)).fetchone()
            if row is None:
                raise DeviceAlreadyRegistered
            return profile, row["id"], self._device_count(connection, profile["id"])

    @staticmethod
    def _device_count(connection, profile_id):
        return connection.execute(
            "SELECT count(*) FROM alert_push_devices WHERE profile_id = ?", (profile_id,)
        ).fetchone()[0]

    def device_count(self, profile_id):
        with self.connect() as connection:
            return self._device_count(connection, profile_id)

    def devices(self, profile_id):
        with self.connect() as connection:
            return [dict(row) for row in connection.execute(
                "SELECT * FROM alert_push_devices WHERE profile_id = ? ORDER BY id", (profile_id,)
            )]

    def device_is_current(self, device):
        with self.connect() as connection:
            return connection.execute("""
                SELECT 1 FROM alert_push_devices
                WHERE id = ? AND profile_id = ? AND endpoint = ? AND p256dh = ? AND auth = ?
            """, (device["id"], device["profile_id"], device["endpoint"],
                  device["p256dh"], device["auth"])).fetchone() is not None

    def delete_devices(self, profile_id, endpoint):
        with self.connect() as connection:
            if endpoint is None:
                connection.execute("DELETE FROM alert_push_devices WHERE profile_id = ?", (profile_id,))
            else:
                connection.execute(
                    "DELETE FROM alert_push_devices WHERE profile_id = ? AND endpoint = ?",
                    (profile_id, endpoint),
                )
            return self._device_count(connection, profile_id)

    def delete_expired_device(self, device):
        with self.connect() as connection:
            connection.execute("""
                DELETE FROM alert_push_devices
                WHERE id = ? AND profile_id = ? AND endpoint = ? AND p256dh = ? AND auth = ?
            """, (device["id"], device["profile_id"], device["endpoint"],
                  device["p256dh"], device["auth"]))

    def destinations(self, severity_levels):
        placeholders = ", ".join("?" for _ in severity_levels)
        with self.connect() as connection:
            return [dict(row) for row in connection.execute(f"""
                SELECT * FROM alert_profiles
                WHERE min_severity IN ({placeholders}) AND ({ACTIVE_PROFILE})
            """, severity_levels)]

    def subscriber_count(self):
        with self.connect() as connection:
            return connection.execute(
                f"SELECT count(*) FROM alert_profiles WHERE {ACTIVE_PROFILE}"
            ).fetchone()[0]

    @staticmethod
    def _insert_event(connection, event):
        connection.execute("""
            INSERT INTO events (id, created_at, created_at_ts, is_simulated, payload_json)
            VALUES (?, ?, ?, ?, ?)
        """, (event["id"], event["created_at"], event["created_at_ts"],
              bool(event["is_simulated"]), json.dumps(event)))

    def save_event(self, event):
        with self.connect() as connection:
            self._insert_event(connection, event)

    def save_event_once(self, event):
        """Atomically claim an event ID before dispatching notifications."""
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if connection.execute("SELECT 1 FROM events WHERE id = ?", (event["id"],)).fetchone():
                return False
            self._insert_event(connection, event)
            return True

    def seed_if_empty(self, build_events):
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            if connection.execute("SELECT 1 FROM events LIMIT 1").fetchone() is None:
                for event in build_events():
                    self._insert_event(connection, event)

    def proof_break_events(self):
        with self.connect() as connection:
            return connection.execute("""
                SELECT count(*) FROM events
                WHERE is_simulated = 0 AND json_extract(payload_json, '$.verdict') = 'BREAK'
                AND CAST(json_extract(payload_json, '$.tier') AS TEXT) IN ('0', '0A', '0B', '6', '6A', '6B')
            """).fetchone()[0]

    def recent_events(self, limit):
        with self.connect() as connection:
            return [json.loads(row["payload_json"]) for row in connection.execute(
                "SELECT payload_json FROM events ORDER BY created_at_ts DESC, id DESC LIMIT ?",
                (limit,),
            )]

    def log_delivery(self, event_id, profile_id, channel, status, detail):
        with self.connect() as connection:
            connection.execute("""
                INSERT INTO alert_delivery_logs (event_id, profile_id, channel, status, detail, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
            """, (event_id, profile_id, channel, status, detail, utc_iso()))
