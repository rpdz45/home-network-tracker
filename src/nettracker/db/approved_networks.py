"""Networks the owner explicitly agreed to scan, identified by range and gateway MAC."""

import sqlite3
from datetime import UTC, datetime

from nettracker.db.repository import normalize_mac
from nettracker.errors import DatabaseError


def is_approved(conn: sqlite3.Connection, cidr: str, gateway_mac: str | None) -> bool:
    """A network whose gateway is not identified is never considered approved."""
    if gateway_mac is None:
        return False
    try:
        row = conn.execute(
            "SELECT 1 FROM approved_networks WHERE cidr = ? AND gateway_mac = ?",
            (cidr, normalize_mac(gateway_mac)),
        ).fetchone()
    except sqlite3.Error as exc:
        raise DatabaseError("cannot read approved networks") from exc
    return row is not None


def approve(
    conn: sqlite3.Connection, cidr: str, gateway_mac: str | None, now: datetime | None = None
) -> None:
    if gateway_mac is None:
        return
    try:
        conn.execute(
            "INSERT INTO approved_networks (cidr, gateway_mac, approved_at) VALUES (?, ?, ?) "
            "ON CONFLICT DO NOTHING",
            (cidr, normalize_mac(gateway_mac), (now or datetime.now(UTC)).isoformat()),
        )
    except sqlite3.Error as exc:
        raise DatabaseError("cannot save the approved network") from exc
