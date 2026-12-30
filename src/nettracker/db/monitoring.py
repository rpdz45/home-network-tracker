"""Monitoring SQL, kept separate from discovery state and device trust."""

import math
from dataclasses import dataclass
from datetime import datetime
from ipaddress import IPv4Address

from nettracker.db.repository import Repository, to_iso
from nettracker.errors import DatabaseError

FOLLOW_LIMIT = 512


@dataclass(frozen=True)
class MonitorTarget:
    device_id: int
    ip: str
    observed_at: str


@dataclass(frozen=True)
class MonitorSample:
    """One validated measurement of one target."""

    target: MonitorTarget
    online: bool
    latency_ms: float | None
    packet_loss_pct: float

    def __post_init__(self) -> None:
        IPv4Address(self.target.ip)
        if not math.isfinite(self.packet_loss_pct) or not 0 <= self.packet_loss_pct <= 100:
            raise ValueError("invalid packet loss")
        if self.online != (self.packet_loss_pct < 100):
            raise ValueError("online must agree with packet loss")
        if self.latency_ms is not None and (
            not math.isfinite(self.latency_ms) or self.latency_ms < 0
        ):
            raise ValueError("invalid latency")
        if self.online != (self.latency_ms is not None):
            raise ValueError("online must agree with latency")


class MonitoringRepository(Repository):
    """Reuse transaction/error handling; never update device trust or discovery last_seen."""

    @property
    def in_transaction(self) -> bool:
        return self._conn.in_transaction

    def followed(self, gateway_mac: str) -> dict[int, str] | None:
        """Devices (id, MAC) of the last scanned network, or None if it is not this gateway's.

        Two networks can use the same addresses: only devices seen since the last scan of
        another network are kept.
        """
        gateways = self._fetch_all(
            "SELECT DISTINCT d.mac, d.last_seen FROM devices d "
            "JOIN network_identity_observations o ON o.device_id = d.id AND o.matched_mac = d.mac "
            "WHERE o.source = 'local' AND o.field = 'service' AND o.value = 'gateway'"
        )
        current = next((row["last_seen"] for row in gateways if row["mac"] == gateway_mac), None)
        others = max(
            (row["last_seen"] for row in gateways if row["mac"] != gateway_mac), default=""
        )
        if current is None or others >= current:
            return None
        rows = self._fetch_all(
            "SELECT id, mac FROM devices WHERE merged_into IS NULL AND status != 'ignored' "
            "AND last_seen > ? ORDER BY last_seen DESC, id LIMIT ?",
            (others, FOLLOW_LIMIT),
        )
        return {row["id"]: row["mac"] for row in rows}

    def target(self, device_id: int) -> MonitorTarget:
        device = self.get_device(device_id)
        if device is None or device.status == "ignored" or device.merged_into is not None:
            raise DatabaseError("monitor target must be an existing, unmerged, non-ignored device")
        row = self._fetch_one(
            "SELECT ip, seen_at FROM sightings WHERE device_id = ? AND source = 'discovery' "
            "ORDER BY seen_at DESC, id DESC LIMIT 1",
            (device_id,),
        )
        if row is None:
            raise DatabaseError("monitor target has no discovery observation")
        ip = row["ip"]
        # An IP is only a candidate if no other device currently claims it with
        # an equally recent or newer discovery record. Ping cannot authenticate MACs.
        conflict = self._fetch_one(
            "SELECT s.id FROM sightings s WHERE s.source = 'discovery' AND s.ip = ? "
            "AND s.device_id != ? AND s.seen_at >= ? AND s.id = "
            "(SELECT t.id FROM sightings t WHERE t.device_id = s.device_id "
            "AND t.source = 'discovery' ORDER BY t.seen_at DESC, t.id DESC LIMIT 1) LIMIT 1",
            (ip, device_id, row["seen_at"]),
        )
        if conflict is not None:
            raise DatabaseError("monitor target IP has a newer or ambiguous device owner")
        return MonitorTarget(device_id, ip, row["seen_at"])

    def targets(self) -> dict[int, MonitorTarget]:
        """Every address `target` would accept, read in one pass whatever the history size."""
        rows = self._fetch_all(
            "SELECT s.device_id, s.ip, s.seen_at, d.status, d.merged_into FROM ("
            "SELECT device_id, ip, seen_at, ROW_NUMBER() OVER "
            "(PARTITION BY device_id ORDER BY seen_at DESC, id DESC) AS position "
            "FROM sightings WHERE source = 'discovery') s "
            "JOIN devices d ON d.id = s.device_id WHERE s.position = 1"
        )
        claims: dict[str, list[str]] = {}
        for row in rows:
            claims.setdefault(row["ip"], []).append(row["seen_at"])
        return {
            row["device_id"]: MonitorTarget(row["device_id"], row["ip"], row["seen_at"])
            for row in rows
            if row["status"] != "ignored"
            and row["merged_into"] is None
            and sum(seen >= row["seen_at"] for seen in claims[row["ip"]]) == 1
        }

    def record_all(self, samples: list[MonitorSample], *, checked_at: datetime) -> list[bool]:
        """Save one cycle in one transaction; a sample whose discovery changed is skipped."""
        saved = []
        with self.transaction():
            current = self.targets()
            for sample in samples:
                try:
                    saved.append(
                        current.get(sample.target.device_id) == sample.target
                        and self._write(sample, checked_at)
                    )
                except DatabaseError:
                    saved.append(False)  # Refused before any write: the others stay valid.
        return saved

    def record(
        self,
        target: MonitorTarget,
        *,
        online: bool,
        latency_ms: float | None,
        packet_loss_pct: float,
        checked_at: datetime,
    ) -> bool:
        """Atomically save a measurement and at most one transition; retries are idempotent."""
        sample = MonitorSample(target, online, latency_ms, packet_loss_pct)
        with self.transaction():
            if self.target(target.device_id) != target:
                raise DatabaseError("discovery changed during monitoring; retry with fresh targets")
            return self._write(sample, checked_at)

    def _write(self, sample: MonitorSample, checked_at: datetime) -> bool:
        """Every check comes before the first write; the caller owns the transaction."""
        target, online = sample.target, sample.online
        stamp = to_iso(checked_at)
        state = self._fetch_one(
            "SELECT ip, online, checked_at FROM monitor_state WHERE device_id = ?",
            (target.device_id,),
        )
        if state is not None and stamp <= state["checked_at"]:
            if stamp == state["checked_at"]:
                return False
            raise DatabaseError("monitor timestamps must not move backwards")
        self._conn.execute(
            "INSERT INTO sightings (device_id, ip, online, latency_ms, packet_loss_pct, "
            "seen_at, source) VALUES (?, ?, ?, ?, ?, ?, 'ping')",
            (
                target.device_id,
                target.ip,
                int(online),
                sample.latency_ms,
                sample.packet_loss_pct,
                stamp,
            ),
        )
        if state is not None and state["ip"] == target.ip and bool(state["online"]) != online:
            self.add_event(
                "online" if online else "offline",
                device_id=target.device_id,
                created_at=checked_at,
                details={"source": "ping", "ip": target.ip},
            )
        self._conn.execute(
            "INSERT INTO monitor_state (device_id, ip, online, checked_at) VALUES (?, ?, ?, ?) "
            "ON CONFLICT(device_id) DO UPDATE SET ip=excluded.ip, "
            "online=excluded.online, checked_at=excluded.checked_at",
            (target.device_id, target.ip, int(online), stamp),
        )
        return True
