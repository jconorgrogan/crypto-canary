"""Recent block activity and trailing P11 exposure checkpoints."""

import asyncio
import json
from collections import Counter
from datetime import UTC, date, datetime
from http.client import HTTPException
from math import isfinite
from time import monotonic
from urllib.request import HTTPRedirectHandler, ProxyHandler, build_opener

from backend.db import utc_iso


BLOCKS_URL = "https://mempool.space/api/v1/blocks"
BLOCK_LIMIT = 15
FETCH_TIMEOUT = 3
CACHE_SECONDS = 60

# Heights come from the registry manifest. The Dec 4 source times vary in precision,
# and the last two timestamps record audit checks.
AUDIT_BLOCKS = (
    (978770, "2026-12-04T17:08:46Z"),
    (978773, "2026-12-04T17:25:00Z"),
    (978774, "2026-12-04T17:27:00Z"),
    (978787, "2026-12-04T20:13:13Z"),
    (978792, "2026-12-04T21:08:47Z"),
)


class _NoRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


urlopen = build_opener(ProxyHandler({}), _NoRedirects()).open


def _date_label(iso_date):
    value = date.fromisoformat(iso_date)
    return f"{value:%b} {value.day}"


def _exposure_window(history, days, checkpoints):
    recent = history[-checkpoints:]
    points = []
    for prev, curr in zip(recent, recent[1:]):
        delta_btc = round(curr["exposed_btc"] - prev["exposed_btc"], 2)
        points.append(dict(
            from_block=prev["block_height"], to_block=curr["block_height"],
            from_date=prev["date_est"], to_date=curr["date_est"], label=_date_label(curr["date_est"]),
            delta_exposed_btc=delta_btc, delta_secure_pp=round(curr["secure_pct"] - prev["secure_pct"], 2),
            exposed_btc=curr["exposed_btc"], secure_pct=curr["secure_pct"],
            direction="more_exposed" if delta_btc > 0 else "more_secure",
        ))
    first, last = recent[0], recent[-1]
    start, end = _date_label(first["date_est"]), _date_label(last["date_est"])
    year = date.fromisoformat(last["date_est"]).year
    if first["date_est"][:4] != last["date_est"][:4]:
        start += f", {first['date_est'][:4]}"
    return dict(
        window_label=f"Last {days} days ({start} to {end}, {year})",
        net_exposed_btc=round(sum(point["delta_exposed_btc"] for point in points), 2),
        net_secure_pp=round(sum(point["delta_secure_pp"] for point in points), 2),
        positive_weeks=sum(point["delta_exposed_btc"] > 0 for point in points),
        total_weeks=len(points), points=points,
    )


def _block(height, timestamp, tx_count=None, size_mb=None, median_fee_sat_vb=None):
    return dict(height=height, timestamp=timestamp,
                time_utc=datetime.fromtimestamp(timestamp, UTC).strftime("%H:%M UTC"),
                tx_count=tx_count, size_mb=size_mb, median_fee_sat_vb=median_fee_sat_vb)


def _fetch_blocks():
    deadline = monotonic() + FETCH_TIMEOUT

    def read_blocks(url, timeout):
        if timeout <= 0:
            raise TimeoutError
        with urlopen(url, timeout=timeout) as response:
            return json.load(response)

    rows = read_blocks(BLOCKS_URL, FETCH_TIMEOUT)
    heights = {int(row["height"]) for row in rows}
    if not heights:
        raise ValueError("Empty block response")
    if len(heights) < BLOCK_LIMIT:
        rows += read_blocks(f"{BLOCKS_URL}/{min(heights) - 1}", deadline - monotonic())
    by_height = {int(row["height"]): row for row in rows}
    tip = max(by_height)
    blocks = []
    for height in range(tip - BLOCK_LIMIT + 1, tip + 1):
        row = by_height[height]
        fee = (row.get("extras") or {}).get("medianFee")
        if fee is not None:
            fee = round(float(fee), 2)
            if not isfinite(fee):
                raise ValueError("Invalid median fee")
        blocks.append(_block(height, int(row["timestamp"]), int(row["tx_count"]),
                             round(int(row["size"]) / 1_000_000, 2), fee))
    return blocks


def _recorded_breaks(db, first_height, last_height):
    with db.connect() as connection:
        return Counter(dict(connection.execute("""
            SELECT CAST(json_extract(payload_json, '$.block_height') AS INTEGER) AS height, count(*)
            FROM events
            WHERE is_simulated = 0 AND json_extract(payload_json, '$.verdict') = 'BREAK'
            AND CAST(json_extract(payload_json, '$.tier') AS TEXT) IN ('6', '6A', '6B')
            AND height BETWEEN ? AND ?
            GROUP BY height
        """, (first_height, last_height))))


class RecentPulse:
    def __init__(self, history, db, live_approved):
        self.days_30 = _exposure_window(history, 30, 5)
        self.days_90 = _exposure_window(history, 90, 12)
        self.db = db
        self.live_approved = live_approved
        self._snapshot = [_block(height, int(datetime.fromisoformat(observed).timestamp()))
                          for height, observed in AUDIT_BLOCKS]
        self._lock = asyncio.Lock()
        self._blocks = None
        self._cache_until = 0

    async def _live_blocks(self):
        async with self._lock:
            if monotonic() >= self._cache_until:
                try:
                    self._blocks = await asyncio.wait_for(asyncio.to_thread(_fetch_blocks), FETCH_TIMEOUT)
                except (OSError, HTTPException, ValueError, TypeError, LookupError, AttributeError, OverflowError):
                    self._blocks = None
                self._cache_until = monotonic() + CACHE_SECONDS
            return self._blocks

    async def report(self, live, *, heartbeat=None):
        heartbeat_blocks = (heartbeat["blocks"] if live and self.live_approved and heartbeat
                            and heartbeat["source"] in {"live_sweep", "live_scan"} else None)
        live_blocks = heartbeat_blocks or (await self._live_blocks() if live and self.live_approved and heartbeat is None else None)
        if live_blocks:
            source, label = "mempool.space", "Last ~2.5 hours (15 blocks)"
            blocks = live_blocks
            # The scanner's activations count only high/critical wakeups, never routine spends.
            breaks = (Counter({block["height"]: block["activations"] for block in blocks}) if heartbeat_blocks
                      else await asyncio.to_thread(_recorded_breaks, self.db, blocks[0]["height"], blocks[-1]["height"]))
        else:
            source, label = "audit_snapshot", "Dec 4, 2026 audit (5 blocks)"
            blocks, breaks = self._snapshot, Counter()
        hours = dict(
            window_label=label, source=source, live=bool(live_blocks), tip_height=blocks[-1]["height"],
            total_txs=sum(block["tx_count"] for block in blocks) if live_blocks else None,
            canary_breaks=sum(breaks.values()),
            blocks=[dict(block, canary_breaks=breaks[block["height"]],
                         status="CODE_BLACK" if breaks[block["height"]] else "CLEAR") for block in blocks],
        )
        return dict(generated_utc=utc_iso(), hours=hours, days_30=self.days_30, days_90=self.days_90)
