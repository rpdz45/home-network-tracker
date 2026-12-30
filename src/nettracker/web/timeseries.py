"""Read-only, fixed-size ICMP time buckets without inferring temporal uptime."""

import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from nettracker.errors import DatabaseError

BUCKET_COUNT = 96
WINDOWS = {"24h": timedelta(hours=24), "7d": timedelta(days=7)}
_SQL = (
    "SELECT CAST((CAST(strftime('%s', substr(seen_at, 1, 19)) AS INTEGER) - ?) / ? AS INTEGER), "
    "COUNT(*), SUM(CASE WHEN online = 1 THEN 1 ELSE 0 END), "
    "AVG(CASE WHEN online = 1 THEN latency_ms END), "
    "MAX(CASE WHEN online = 1 THEN latency_ms END) "
    "FROM sightings WHERE device_id = ? AND source = 'ping' "
    "AND seen_at >= ? AND seen_at < ? GROUP BY 1 ORDER BY 1"
)
# The CTE bounds the devices; each one is then read through sightings(device_id, seen_at).
_STRIPS_SQL = (
    "WITH shown AS MATERIALIZED (SELECT id FROM devices WHERE merged_into IS NULL "
    "ORDER BY last_seen DESC, id DESC LIMIT ?) "
    "SELECT s.device_id, "
    "CAST((CAST(strftime('%s', substr(s.seen_at, 1, 19)) AS INTEGER) - ?) / ? AS INTEGER), "
    "COUNT(*), SUM(CASE WHEN s.online = 1 THEN 1 ELSE 0 END) "
    "FROM shown CROSS JOIN sightings s ON s.device_id = shown.id "
    "WHERE s.source = 'ping' AND s.seen_at >= ? AND s.seen_at < ? GROUP BY 1, 2"
)
UNKNOWN, NO_REPLY, REPLY, MIXED = "-", "0", "1", "m"
# Vertical extent of each state in a 20-unit band: full, half, baseline mark.
_SHAPES = {REPLY: (5, 11), MIXED: (10, 6), NO_REPLY: (13, 3)}


@dataclass(frozen=True)
class Strip:
    """One device over 24 hours: a state code per bucket, never interpolated."""

    codes: str
    count: int
    replies: int

    def path(self, code: str) -> str:
        """SVG path in a 96 by 20 box; adjacent buckets in the same state share a shape."""
        top, height = _SHAPES[code]
        parts: list[str] = []
        index = 0
        while index < len(self.codes):
            end = index
            while end < len(self.codes) and self.codes[end] == code:
                end += 1
            if end > index:
                parts.append(f"M{index} {top}h{end - index}v{height}h-{end - index}z")
            index = max(end, index + 1)
        return "".join(parts)

    @property
    def reply_path(self) -> str:
        return self.path(REPLY) + self.path(MIXED)

    @property
    def no_reply_path(self) -> str:
        return self.path(NO_REPLY)


@dataclass(frozen=True)
class Strips:
    """Strips by device id for one shared window; a device without a ping is absent."""

    start: str
    middle: str
    end: str
    minutes: int
    by_device: dict[int, Strip]


@dataclass(frozen=True)
class Bucket:
    start: str
    end: str
    count: int
    replies: int
    mean_ms: float | None
    peak_ms: float | None

    @property
    def status(self) -> str:
        if not self.count:
            return "unknown"
        if not self.replies:
            return "no_reply"
        return "reply" if self.replies == self.count else "mixed"


@dataclass(frozen=True)
class TimeSeries:
    window: str
    start: str
    end: str
    minutes: int
    buckets: tuple[Bucket, ...]

    @property
    def count(self) -> int:
        return sum(bucket.count for bucket in self.buckets)

    @property
    def replies(self) -> int:
        return sum(bucket.replies for bucket in self.buckets)

    @property
    def ratio(self) -> float | None:
        return self.replies / self.count * 100 if self.count else None

    @property
    def scale_ms(self) -> float:
        return max(1.0, max((bucket.peak_ms or 0.0 for bucket in self.buckets), default=0.0))


def _stamp(moment: datetime) -> str:
    return moment.isoformat(timespec="microseconds")


def load_series(
    conn: sqlite3.Connection, device_id: int, now: datetime, window: str = "24h"
) -> TimeSeries:
    """Aggregate all pings in [start, end), returning exactly 96 chronological buckets."""
    if window not in WINDOWS:
        raise ValueError("window must be 24h or 7d")
    if isinstance(device_id, bool) or device_id <= 0:
        raise ValueError("device_id must be positive")
    if now.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    end = now.astimezone(UTC).replace(microsecond=0)
    start = end - WINDOWS[window]
    seconds = int(WINDOWS[window].total_seconds()) // BUCKET_COUNT
    try:
        rows = conn.execute(
            _SQL, (int(start.timestamp()), seconds, device_id, _stamp(start), _stamp(end))
        ).fetchall()
    except sqlite3.Error as exc:
        raise DatabaseError("cannot read ICMP history") from exc
    populated: dict[int, Bucket] = {}
    for row in rows:
        if row[0] is None or not 0 <= int(row[0]) < BUCKET_COUNT:
            raise DatabaseError("invalid ICMP history timestamp")
        index = int(row[0])
        left = start + timedelta(seconds=index * seconds)
        populated[index] = Bucket(
            _stamp(left),
            _stamp(left + timedelta(seconds=seconds)),
            int(row[1]),
            int(row[2]),
            float(row[3]) if row[3] is not None else None,
            float(row[4]) if row[4] is not None else None,
        )
    buckets = tuple(
        populated.get(
            index,
            Bucket(
                _stamp(start + timedelta(seconds=index * seconds)),
                _stamp(start + timedelta(seconds=(index + 1) * seconds)),
                0,
                0,
                None,
                None,
            ),
        )
        for index in range(BUCKET_COUNT)
    )
    return TimeSeries(window, _stamp(start), _stamp(end), seconds // 60, buckets)


def load_strips(conn: sqlite3.Connection, now: datetime, limit: int) -> Strips:
    """Aggregate the last 24 hours of pings for the listed devices in one query."""
    if now.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    end = now.astimezone(UTC).replace(microsecond=0)
    start = end - WINDOWS["24h"]
    seconds = int(WINDOWS["24h"].total_seconds()) // BUCKET_COUNT
    try:
        rows = conn.execute(
            _STRIPS_SQL, (limit, int(start.timestamp()), seconds, _stamp(start), _stamp(end))
        ).fetchall()
    except sqlite3.Error as exc:
        raise DatabaseError("cannot read ICMP history") from exc
    codes: dict[int, list[str]] = {}
    totals: dict[int, tuple[int, int]] = {}
    for device_id, index, count, replies in rows:
        if index is None or not 0 <= int(index) < BUCKET_COUNT:
            raise DatabaseError("invalid ICMP history timestamp")
        state = NO_REPLY if not replies else REPLY if replies == count else MIXED
        codes.setdefault(device_id, [UNKNOWN] * BUCKET_COUNT)[int(index)] = state
        seen, answered = totals.get(device_id, (0, 0))
        totals[device_id] = (seen + count, answered + replies)
    return Strips(
        _stamp(start),
        _stamp(start + WINDOWS["24h"] / 2),
        _stamp(end),
        seconds // 60,
        {key: Strip("".join(value), *totals[key]) for key, value in codes.items()},
    )
