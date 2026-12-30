"""Versioned identity evidence storage, independent of trust and presence."""

import sqlite3
from dataclasses import dataclass
from datetime import UTC, datetime
from ipaddress import IPv4Address
from typing import Literal

from nettracker.errors import DatabaseError

IdentityField = Literal[
    "hostname",
    "interface_vendor",
    "brand",
    "model",
    "device_type",
    "friendly_name",
    "service",
    "software",
]
IdentitySource = Literal[
    "dns_ptr", "mdns", "ssdp", "ipp", "snmp", "cim", "oui", "netbios", "wsd", "local"
]
IdentityStatus = Literal[
    "reported",
    "no_record",
    "timeout",
    "unavailable",
    "invalid_response",
    "access_denied",
    "not_supported",
]
FIELDS = {
    "hostname",
    "interface_vendor",
    "brand",
    "model",
    "device_type",
    "friendly_name",
    "service",
    "software",
}
SOURCES = {"dns_ptr", "mdns", "ssdp", "ipp", "snmp", "cim", "oui", "netbios", "wsd", "local"}
STATUSES = {
    "reported",
    "no_record",
    "timeout",
    "unavailable",
    "invalid_response",
    "access_denied",
    "not_supported",
}

# Immutable V4 schema: future schema changes require a new migration.
NETWORK_IDENTITY_V4: tuple[str, ...] = (
    """
    CREATE TABLE network_identity_observations (
        id INTEGER PRIMARY KEY,
        device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
        matched_mac TEXT NOT NULL,
        matched_ip TEXT NOT NULL,
        field TEXT NOT NULL CHECK (field IN (
            'hostname', 'interface_vendor', 'brand', 'model', 'device_type')),
        source TEXT NOT NULL CHECK (source IN (
            'dns_ptr', 'mdns', 'ssdp', 'ipp', 'snmp', 'cim', 'oui')),
        endpoint TEXT NOT NULL,
        value TEXT CHECK (value IS NULL OR length(value) BETWEEN 1 AND 253),
        status TEXT NOT NULL CHECK (status IN (
            'reported', 'no_record', 'timeout', 'unavailable', 'invalid_response',
            'access_denied', 'not_supported')),
        retrieved_at TEXT NOT NULL,
        stored_at TEXT NOT NULL,
        CHECK ((status = 'reported' AND value IS NOT NULL)
            OR (status <> 'reported' AND value IS NULL))
    )
    """,
    "CREATE INDEX idx_network_identity_device ON network_identity_observations "
    "(device_id, retrieved_at DESC, id DESC)",
    "CREATE UNIQUE INDEX idx_network_identity_repeat ON network_identity_observations "
    "(device_id, matched_mac, matched_ip, field, source, endpoint, "
    "IFNULL(value, ''), status, retrieved_at)",
)

# SQLite cannot alter a CHECK constraint: rebuild the table with the additional fields and
# sources.
NETWORK_IDENTITY_EXTENSION: tuple[str, ...] = (
    """
    CREATE TABLE network_identity_extended (
        id INTEGER PRIMARY KEY,
        device_id INTEGER NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
        matched_mac TEXT NOT NULL,
        matched_ip TEXT NOT NULL,
        field TEXT NOT NULL CHECK (field IN (
            'hostname', 'interface_vendor', 'brand', 'model', 'device_type',
            'friendly_name', 'service', 'software')),
        source TEXT NOT NULL CHECK (source IN (
            'dns_ptr', 'mdns', 'ssdp', 'ipp', 'snmp', 'cim', 'oui', 'netbios', 'wsd', 'local')),
        endpoint TEXT NOT NULL,
        value TEXT CHECK (value IS NULL OR length(value) BETWEEN 1 AND 253),
        status TEXT NOT NULL CHECK (status IN (
            'reported', 'no_record', 'timeout', 'unavailable', 'invalid_response',
            'access_denied', 'not_supported')),
        retrieved_at TEXT NOT NULL,
        stored_at TEXT NOT NULL,
        CHECK ((status = 'reported' AND value IS NOT NULL)
            OR (status <> 'reported' AND value IS NULL))
    )
    """,
    "INSERT INTO network_identity_extended (id, device_id, matched_mac, matched_ip, field, "
    "source, endpoint, value, status, retrieved_at, stored_at) SELECT id, device_id, "
    "matched_mac, matched_ip, field, source, endpoint, value, status, retrieved_at, stored_at "
    "FROM network_identity_observations",
    "DROP TABLE network_identity_observations",
    "ALTER TABLE network_identity_extended RENAME TO network_identity_observations",
    *NETWORK_IDENTITY_V4[1:],
)


@dataclass(frozen=True)
class IdentityObservation:
    field: IdentityField
    source: IdentitySource
    endpoint: str
    value: str | None
    retrieved_at: datetime
    status: IdentityStatus = "reported"


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None or value.utcoffset() is None:
        raise ValueError("identity timestamps must be timezone-aware")
    return value.astimezone(UTC)


def _validate(observation: IdentityObservation, now: datetime) -> str:
    if observation.field not in FIELDS or observation.source not in SOURCES:
        raise ValueError("unsupported identity field or source")
    if observation.status not in STATUSES:
        raise ValueError("unsupported identity status")
    if observation.source == "dns_ptr" and observation.field != "hostname":
        raise ValueError("DNS PTR is not a brand or model source")
    if observation.source == "oui" and observation.field != "interface_vendor":
        raise ValueError("OUI is not a product brand or model source")
    IPv4Address(observation.endpoint)
    retrieved = _utc(observation.retrieved_at)
    if not 0 <= (now - retrieved).total_seconds() <= 600:
        raise ValueError("identity observation is expired or from the future")
    value = observation.value
    if observation.status == "reported":
        if not isinstance(value, str) or not 1 <= len(value) <= 253 or not value.strip():
            raise ValueError("reported identity requires a bounded nonempty value")
        if not value.isprintable():
            raise ValueError("control characters are forbidden in identity values")
    elif value is not None:
        raise ValueError("failed lookups must not contain an identity value")
    return retrieved.isoformat()


def save_observations(
    conn: sqlite3.Connection,
    *,
    device_id: int,
    matched_mac: str,
    matched_ip: str,
    observations: tuple[IdentityObservation, ...],
    confirmed: bool = False,
    now: datetime | None = None,
    observed_since: datetime | None = None,
) -> int:
    """Save a bounded batch against the latest observed MAC/IP, never changing devices.

    ``observed_since`` limits the ambiguity check to devices seen during the current scan:
    without it, an old device that once held a reused DHCP address blocks its new owner.

    The caller owns authenticated consent and authorized network collection. This
    function emits no packets, creates no schema and never commits a caller's transaction.
    """
    if confirmed is not True:
        raise ValueError("saving identity evidence requires explicit confirmation")
    if (
        not isinstance(device_id, int)
        or isinstance(device_id, bool)
        or device_id <= 0
        or not 1 <= len(observations) <= 64
    ):
        raise ValueError("invalid device or identity batch size")
    IPv4Address(matched_ip)
    stored = _utc(now or datetime.now(UTC))
    since = (
        "" if observed_since is None else _utc(observed_since).isoformat(timespec="microseconds")
    )
    retrieved = tuple(_validate(observation, stored) for observation in observations)
    try:
        conn.execute("SAVEPOINT network_identity_write")
        try:
            binding = conn.execute(
                "SELECT d.mac, d.merged_into, d.status, "
                "(SELECT s.ip FROM sightings s WHERE s.device_id = d.id "
                "AND s.source = 'discovery' ORDER BY s.seen_at DESC, s.id DESC LIMIT 1) "
                "FROM devices d WHERE d.id = ?",
                (device_id,),
            ).fetchone()
            if (
                binding is None
                or binding[0] != matched_mac
                or binding[1] is not None
                or binding[3] != matched_ip
            ):
                raise ValueError("device MAC/IP binding changed or is unavailable")
            if binding[2] == "ignored":
                raise ValueError("ignored devices must not be enriched")
            matches = conn.execute(
                "SELECT COUNT(*) FROM devices d WHERE d.merged_into IS NULL "
                "AND d.last_seen >= ? "
                "AND (SELECT s.ip FROM sightings s WHERE s.device_id = d.id "
                "AND s.source = 'discovery' ORDER BY s.seen_at DESC, s.id DESC LIMIT 1) = ?",
                (since, matched_ip),
            ).fetchone()
            if matches is None or matches[0] != 1:
                raise ValueError("IP is ambiguous in the recorded inventory")
            written = 0
            for observation, timestamp in zip(observations, retrieved, strict=True):
                cursor = conn.execute(
                    "INSERT INTO network_identity_observations "
                    "(device_id, matched_mac, matched_ip, field, source, endpoint, value, "
                    "status, retrieved_at, stored_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT DO NOTHING",
                    (
                        device_id,
                        matched_mac,
                        matched_ip,
                        observation.field,
                        observation.source,
                        observation.endpoint,
                        observation.value,
                        observation.status,
                        timestamp,
                        stored.isoformat(),
                    ),
                )
                written += cursor.rowcount
            conn.execute("RELEASE SAVEPOINT network_identity_write")
        except BaseException:
            if conn.in_transaction:
                conn.execute("ROLLBACK TO SAVEPOINT network_identity_write")
                conn.execute("RELEASE SAVEPOINT network_identity_write")
            raise
    except sqlite3.Error:
        raise DatabaseError("network identity storage failed") from None
    return written


def current_observations(
    conn: sqlite3.Connection, device_id: int, *, limit: int = 100
) -> list[sqlite3.Row]:
    """Read recorded evidence for the current observed binding; never contact devices."""
    if isinstance(limit, bool) or not 1 <= limit <= 500:
        raise ValueError("identity result limit must be between 1 and 500")
    try:
        rows = conn.execute(
            "SELECT o.* FROM network_identity_observations o "
            "JOIN devices d ON d.id = o.device_id AND d.mac = o.matched_mac "
            "WHERE o.device_id = ? AND d.merged_into IS NULL "
            "AND o.matched_ip = (SELECT s.ip FROM sightings s WHERE s.device_id = d.id "
            "AND s.source = 'discovery' ORDER BY s.seen_at DESC, s.id DESC LIMIT 1) "
            "ORDER BY o.retrieved_at DESC, o.id DESC LIMIT ?",
            (device_id, limit),
        ).fetchall()
    except sqlite3.Error:
        raise DatabaseError("network identity lookup failed") from None
    if any(not isinstance(row, sqlite3.Row) for row in rows):
        raise DatabaseError("identity lookup requires the repository row factory")
    return list(rows)


def drop_superseded(conn: sqlite3.Connection, device_id: int) -> int:
    """Keep only the latest copy of an unchanged statement; changed values are preserved."""
    try:
        return conn.execute(
            "DELETE FROM network_identity_observations WHERE device_id = ?1 AND id NOT IN ("
            "SELECT id FROM (SELECT id, ROW_NUMBER() OVER ("
            "PARTITION BY matched_mac, matched_ip, field, source, endpoint, value, status "
            "ORDER BY retrieved_at DESC, id DESC) AS position "
            "FROM network_identity_observations WHERE device_id = ?1) WHERE position = 1)",
            (device_id,),
        ).rowcount
    except sqlite3.Error:
        raise DatabaseError("network identity cleanup failed") from None


_SOURCE_ORDER = (
    "local",
    "mdns",
    "ssdp",
    "wsd",
    "ipp",
    "snmp",
    "cim",
    "dns_ptr",
    "netbios",
    "oui",
)
_SUMMARY_SQL = (
    "WITH bound AS (SELECT d.id, d.mac, (SELECT s.ip FROM sightings s WHERE s.device_id = d.id "
    "AND s.source = 'discovery' ORDER BY s.seen_at DESC, s.id DESC LIMIT 1) AS ip "
    "FROM devices d WHERE d.merged_into IS NULL AND (?1 IS NULL OR d.id = ?1) "
    "AND EXISTS (SELECT 1 FROM network_identity_observations e WHERE e.device_id = d.id)) "
    "SELECT o.device_id, o.field, o.source, o.value FROM network_identity_observations o "
    "JOIN bound b ON b.id = o.device_id AND b.mac = o.matched_mac AND b.ip = o.matched_ip "
    "WHERE o.status = 'reported' AND o.field IN ('friendly_name', 'brand', 'model', 'device_type') "
    "ORDER BY o.retrieved_at DESC, o.id DESC"
)


_ROLES_SQL = (
    "SELECT o.device_id, o.value FROM network_identity_observations o "
    "JOIN devices d ON d.id = o.device_id AND d.mac = o.matched_mac "
    "WHERE d.merged_into IS NULL AND o.source = 'local' AND o.status = 'reported' "
    "AND o.field = 'service' AND o.value IN ('gateway', 'this-computer') "
    "AND o.matched_ip = (SELECT s.ip FROM sightings s WHERE s.device_id = d.id "
    "AND s.source = 'discovery' ORDER BY s.seen_at DESC, s.id DESC LIMIT 1) "
    "ORDER BY o.retrieved_at, o.id"
)


def identity_summaries(
    conn: sqlite3.Connection, device_id: int | None = None
) -> dict[int, dict[str, str]]:
    """Pick one displayable value per field: preferred source first, then the latest value.

    The result is what devices declare about themselves. It never replaces an alias.
    """
    try:
        rows = conn.execute(_SUMMARY_SQL, (device_id,)).fetchall()
    except sqlite3.Error:
        raise DatabaseError("network identity lookup failed") from None
    ranks: dict[tuple[int, str], int] = {}
    summaries: dict[int, dict[str, str]] = {}
    for owner, name, source, value in rows:
        rank = _SOURCE_ORDER.index(source)
        if rank < ranks.get((owner, name), len(_SOURCE_ORDER)):
            ranks[(owner, name)] = rank
            summaries.setdefault(owner, {})[name] = value
    return summaries


def local_roles(conn: sqlite3.Connection) -> dict[int, str]:
    """Tell which devices are the gateway and this computer, as read from the routing table."""
    try:
        rows = conn.execute(_ROLES_SQL).fetchall()
    except sqlite3.Error:
        raise DatabaseError("network identity lookup failed") from None
    return dict(rows)


def describe(summary: dict[str, str]) -> str | None:
    """Join brand and model without repeating the brand ("Livebox" is already "Livebox 5")."""
    brand, model = summary.get("brand"), summary.get("model")
    if brand and model and model.casefold().startswith(brand.casefold()):
        return model
    return ", ".join(value for value in (brand, model) if value) or None
