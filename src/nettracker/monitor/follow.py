"""Keep measuring the devices of the last scanned network while the dashboard is open.

Nothing is sent before a scan of the attached network: opening the dashboard on another
network stays silent. Every device is pinged at its last discovered address, and the system
neighbor cache is then read so that a reused address is never attributed to the wrong device.
"""

import logging
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from ipaddress import IPv4Address, IPv4Network
from threading import Event, Lock, Thread
from time import monotonic
from typing import Literal

from nettracker.config import MonitorSettings, Settings
from nettracker.db import connect
from nettracker.db.monitoring import MonitoringRepository, MonitorSample, MonitorTarget
from nettracker.db.repository import normalize_mac
from nettracker.discovery.network import (
    DetectedNetwork,
    NeighborReader,
    NetworkDetectionError,
    detect_network,
)
from nettracker.discovery.passive import read_neighbors
from nettracker.monitor.ping import PingError, PingResult, probe_ping

logger = logging.getLogger(__name__)

WORKERS = 16
RETRY_SECONDS = 60.0
# Windows can need about three seconds to report an address that nobody owns.
PROCESS_GRACE_SECONDS = 4.0

Status = Literal["starting", "ok", "silent", "unscanned", "disconnected", "failed"]
Probe = Callable[[str, IPv4Network], PingResult]


@dataclass(frozen=True)
class FollowState:
    """What the dashboard shows about the background measurements."""

    status: Status = "starting"
    measured: int = 0
    replied: int = 0
    finished_at: datetime | None = None
    interval_minutes: int = 5
    paused: bool = False


def system_probe(settings: MonitorSettings) -> Probe:
    def probe(ip: str, network: IPv4Network) -> PingResult:
        return probe_ping(
            ip,
            [network],
            enabled=True,
            packets=settings.packets,
            timeout=settings.timeout_seconds,
            grace=PROCESS_GRACE_SECONDS,
        )

    return probe


class NetworkFollower:
    """One background thread; cycles never overlap, including the one ending a scan."""

    def __init__(
        self,
        settings: Settings,
        *,
        scope: tuple[IPv4Network, ...] = (),
        detect: Callable[[], DetectedNetwork] = detect_network,
        probe: Probe | None = None,
        neighbors: NeighborReader = read_neighbors,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._settings = settings
        self._scope = scope
        self._detect = detect
        self._probe = probe or system_probe(settings.monitor)
        self._neighbors = neighbors
        self._clock = clock
        self._interval = float(settings.monitor.interval_seconds)
        self._cycle = Lock()
        self._lock = Lock()
        self._state = FollowState(interval_minutes=max(1, round(self._interval / 60)))
        self._due = 0.0
        self._stop = Event()
        self._wake = Event()
        self._thread: Thread | None = None

    @property
    def state(self) -> FollowState:
        with self._lock:
            return self._state

    def pause(self, paused: bool) -> None:
        with self._lock:
            self._state = replace(self._state, paused=paused)
        self._wake.set()

    def start(self) -> None:
        self._thread = Thread(target=self._run, name="network-follow", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        if self._thread is not None:
            self._thread.join(PROCESS_GRACE_SECONDS + 2)

    def _run(self) -> None:
        while not self._stop.is_set():
            left = self._due - monotonic()
            if self.state.paused or left > 0:
                self._wake.wait(None if self.state.paused else left)
                self._wake.clear()
                continue
            self.measure(periodic=True)

    def measure(self, *, periodic: bool = False) -> FollowState:
        """Run one cycle now. It never raises: the outcome is the published state."""
        with self._cycle:
            if self.state.paused or (periodic and self._due > monotonic()):
                return self.state
            try:
                status, measured, replied = self._measure()
            except Exception as exc:
                # The thread must survive any failure and show it instead of going silent.
                logger.warning("network measurement failed: %s", type(exc).__name__)
                status, measured, replied = "failed", 0, 0
            with self._lock:
                self._due = monotonic() + (self._interval if status == "ok" else RETRY_SECONDS)
                if status == "ok":
                    self._state = replace(
                        self._state,
                        status=status,
                        measured=measured,
                        replied=replied,
                        finished_at=self._clock(),
                    )
                else:
                    self._state = replace(self._state, status=status)
                return self._state

    def _measure(self) -> tuple[Status, int, int]:
        try:
            network = self._detect()
        except NetworkDetectionError:
            return "disconnected", 0, 0
        conn = connect(self._settings.database_path)
        try:
            repo = MonitoringRepository(conn)
            selected = (
                repo.followed(normalize_mac(network.gateway_mac)) if network.gateway_mac else None
            )
            if selected is None:
                return "unscanned", 0, 0
            targets = self._targets(repo, network, selected)
            if not targets:
                return "unscanned", 0, 0
            with ThreadPoolExecutor(max_workers=WORKERS) as pool:
                results = list(
                    pool.map(lambda item: self._ping(item[0].ip, network.target), targets)
                )
            if self._stop.is_set():
                return self.state.status, 0, 0
            return self._save(repo, network, targets, results)
        finally:
            conn.close()

    def _targets(
        self, repo: MonitoringRepository, network: DetectedNetwork, selected: dict[int, str]
    ) -> list[tuple[MonitorTarget, str]]:
        known = repo.targets()
        targets = []
        for device_id, mac in selected.items():
            target = known.get(device_id)
            if target is None:
                continue  # Another device now owns this address.
            address = IPv4Address(target.ip)
            if address not in network.target or address in (
                network.target.network_address,
                network.target.broadcast_address,
            ):
                continue
            if self._scope and not any(address in allowed for allowed in self._scope):
                continue
            targets.append((target, mac))
        return targets

    def _ping(self, ip: str, network: IPv4Network) -> PingResult | None:
        if self._stop.is_set():
            return None
        try:
            return self._probe(ip, network)
        except PingError as exc:
            logger.debug("one measurement was unusable: %s", exc)
            return None

    def _save(
        self,
        repo: MonitoringRepository,
        network: DetectedNetwork,
        targets: list[tuple[MonitorTarget, str]],
        results: list[PingResult | None],
    ) -> tuple[Status, int, int]:
        owners: dict[str, set[str]] = {}
        for entry in self._neighbors([network.target]):
            owners.setdefault(entry.ip, set()).add(entry.mac)
        answered = {
            target.ip
            for (target, _), result in zip(targets, results, strict=True)
            if result is not None and result.online
        }
        # If nobody else answers, this computer's connection is as likely a cause as theirs.
        if not answered - {network.address}:
            return "silent", 0, 0
        try:
            if self._detect().gateway_mac != network.gateway_mac:
                return "disconnected", 0, 0
        except NetworkDetectionError:
            return "disconnected", 0, 0
        samples = [
            MonitorSample(target, result.online, result.latency_ms, result.packet_loss_pct)
            for (target, mac), result in zip(targets, results, strict=True)
            if result is not None and mac in owners.get(target.ip, {mac})
        ]
        saved = repo.record_all(samples, checked_at=self._clock())
        replied = sum(done and sample.online for done, sample in zip(saved, samples, strict=True))
        return ("ok" if any(saved) else "failed"), sum(saved), replied
