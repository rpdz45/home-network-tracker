"""Find and identify the devices of one confirmed network, without router access.

Everything here runs without administrator rights or Npcap. The operating system resolves
each address with ARP, its neighbor cache is read, and devices are asked what they are with
the protocols they already use to be found on a home network. No port is scanned.
"""

import logging
import socket
import sqlite3
from collections import Counter
from collections.abc import Callable, Collection
from concurrent.futures import Future, ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import UTC, datetime

from nettracker.db.approved_networks import approve, is_approved
from nettracker.db.network_identity import (
    IdentityObservation,
    drop_superseded,
    save_observations,
)
from nettracker.db.repository import Repository, normalize_mac
from nettracker.discovery import dnssd, netbios, ssdp, wsd
from nettracker.discovery.bundled_vendors import bundled_vendors
from nettracker.discovery.collector import collect_observations
from nettracker.discovery.evidence import Evidence, EvidenceSet
from nettracker.discovery.network import DetectedNetwork, NeighborReader
from nettracker.discovery.oui_registry import load_local_registry
from nettracker.discovery.passive import Neighbor, read_neighbors
from nettracker.discovery.router_dns import PTRLookup, collect_router_dns
from nettracker.discovery.udp import Datagram, Exchange, exchange
from nettracker.errors import NetTrackerError

logger = logging.getLogger(__name__)

DISCARD_PORT = 9
SWEEP_PACE = 0.01
QUERY_PACE = 0.02
_MAX_EVIDENCE = 64
_SHARED_NAME_LIMIT = 3

Progress = Callable[[str], None]


class ConsentRequiredError(NetTrackerError):
    """The owner has not confirmed that this network may be scanned."""


@dataclass(frozen=True)
class Probes:
    """Every network access of a scan, replaceable in tests."""

    exchange: Exchange = exchange
    neighbors: NeighborReader = read_neighbors
    fetch: ssdp.Fetch = ssdp.fetch_description
    ptr_lookup: PTRLookup | None = None
    local_name: Callable[[], str] = socket.gethostname
    sweep_waits: tuple[float, float] = (2.0, 4.0)
    answer_wait: float = 3.0


@dataclass(frozen=True)
class ScanReport:
    devices: int
    new_devices: int
    identified: int
    failed_sources: tuple[str, ...] = ()


@dataclass
class _Findings:
    evidence: list[Evidence] = field(default_factory=list)
    failed: list[str] = field(default_factory=list)


def sweep(network: DetectedNetwork, probes: Probes) -> list[Neighbor]:
    """Make the system resolve every address, then read what answered.

    One empty datagram to the discard port is enough: ARP answers even when a firewall
    drops pings. The second pass gives sleeping phones another chance.
    """
    hosts = [str(host) for host in network.target.hosts() if str(host) != network.address]
    seen: dict[tuple[str, str], Neighbor] = {}
    for wait in probes.sweep_waits:
        reached = {ip for ip, _ in seen}
        probes.exchange(
            network.address,
            network.target,
            [Datagram(b"", host, DISCARD_PORT) for host in hosts if host not in reached],
            wait,
            SWEEP_PACE,
        )
        for entry in probes.neighbors([network.target]):
            seen[(entry.ip, entry.mac)] = entry
    if network.mac is not None:
        try:
            own = Neighbor(network.address, normalize_mac(network.mac))
            seen[(own.ip, own.mac)] = own
        except ValueError:
            logger.debug("local interface address is unavailable")
    return list(seen.values())


def _ask_mdns(network: DetectedNetwork, hosts: list[str], probes: Probes) -> list[Evidence]:
    first = probes.exchange(
        network.address, network.target, dnssd.queries(hosts) * 2, probes.answer_wait, QUERY_PACE
    )
    details = dnssd.follow_ups(dnssd.gather(first))
    second = (
        probes.exchange(network.address, network.target, details, probes.answer_wait, QUERY_PACE)
        if details
        else []
    )
    return dnssd.parse(dnssd.gather([*first, *second]))


def _ask_ssdp(network: DetectedNetwork, probes: Probes) -> list[Evidence]:
    replies = probes.exchange(
        network.address, network.target, ssdp.queries(), probes.answer_wait, QUERY_PACE
    )
    return ssdp.parse(replies, fetch=probes.fetch)


def _ask_wsd(network: DetectedNetwork, probes: Probes) -> list[Evidence]:
    replies = probes.exchange(
        network.address, network.target, wsd.queries(), probes.answer_wait, QUERY_PACE
    )
    return wsd.parse(replies)


def _ask_netbios(network: DetectedNetwork, hosts: list[str], probes: Probes) -> list[Evidence]:
    replies = probes.exchange(
        network.address, network.target, netbios.queries(hosts), probes.answer_wait, QUERY_PACE
    )
    return netbios.parse(replies)


def _ask_gateway_dns(network: DetectedNetwork, hosts: list[str], probes: Probes) -> list[Evidence]:
    """Read the names learned by the box through DHCP; this needs no router account."""

    def names(host: str) -> tuple[str, tuple[str, ...], str]:
        result = collect_router_dns(
            host,
            server=network.gateway,
            allowed_subnets=(network.target,),
            enabled=True,
            timeout=1.0,
            lookup=probes.ptr_lookup,
        )
        return host, result.names, result.status

    if network.gateway not in {str(host) for host in network.target.hosts()}:
        return []
    if names(network.gateway)[2] in ("timeout", "unavailable"):
        return []
    with ThreadPoolExecutor(max_workers=8) as pool:
        answers = list(pool.map(names, hosts))
    counts = Counter(name for _, found, _ in answers for name in found)
    evidence = EvidenceSet("dns_ptr")
    for host, found, _ in answers:
        for name in found:
            if counts[name] <= _SHARED_NAME_LIMIT:  # Some resolvers answer the same for all.
                evidence.add(host, "hostname", name)
    return evidence.items()


def _known_locally(network: DetectedNetwork, probes: Probes) -> list[Evidence]:
    evidence = EvidenceSet("local")
    evidence.add(network.gateway, "device_type", "network")
    evidence.add(network.gateway, "service", "gateway")
    if network.mac is not None:
        evidence.add(network.address, "hostname", probes.local_name())
        evidence.add(network.address, "device_type", "computer")
        evidence.add(network.address, "service", "this-computer")
    return evidence.items()


def identify(network: DetectedNetwork, hosts: Collection[str], probes: Probes) -> _Findings:
    """Run every protocol in parallel; one failing protocol never hides the others."""
    remote = [host for host in hosts if host != network.address]
    findings = _Findings(_known_locally(network, probes))
    with ThreadPoolExecutor(max_workers=5) as pool:
        jobs: dict[str, Future[list[Evidence]]] = {
            "mdns": pool.submit(_ask_mdns, network, remote, probes),
            "ssdp": pool.submit(_ask_ssdp, network, probes),
            "wsd": pool.submit(_ask_wsd, network, probes),
            "netbios": pool.submit(_ask_netbios, network, remote, probes),
            "dns_ptr": pool.submit(_ask_gateway_dns, network, remote, probes),
        }
        for source, job in jobs.items():
            try:
                findings.evidence.extend(job.result())
            except (OSError, ValueError, NetTrackerError) as exc:
                logger.warning("%s identification failed: %s", source, type(exc).__name__)
                findings.failed.append(source)
    allowed = set(hosts)
    findings.evidence = [item for item in findings.evidence if item.ip in allowed]
    return findings


def _hostnames(evidence: list[Evidence]) -> dict[str, str]:
    order = {"local": 0, "mdns": 1, "dns_ptr": 2, "netbios": 3}
    names: dict[str, str] = {}
    for item in sorted(evidence, key=lambda item: order.get(item.source, 9)):
        if item.field == "hostname":
            names.setdefault(item.ip, item.value)
    return names


def _gateway_mac(network: DetectedNetwork, neighbors: list[Neighbor]) -> str | None:
    """The gateway may be absent from the cache before the sweep, never replaced after it."""
    if network.gateway_mac is not None:
        return network.gateway_mac
    macs = {entry.mac for entry in neighbors if entry.ip == network.gateway}
    return macs.pop() if len(macs) == 1 else None


def _ignored_macs(conn: sqlite3.Connection) -> set[str]:
    return {device.mac for device in Repository(conn).list_devices("ignored")}


def scan_network(
    conn: sqlite3.Connection,
    network: DetectedNetwork,
    *,
    confirmed: bool = False,
    known_devices: Collection[str] = (),
    probes: Probes | None = None,
    progress: Progress = lambda step: None,
) -> ScanReport:
    """Scan the detected network after the owner's consent, then save sourced results."""
    if not confirmed and not is_approved(conn, str(network.cidr), network.gateway_mac):
        raise ConsentRequiredError("confirm that this network is yours before scanning it")
    active = probes or Probes()
    before = {device.mac for device in Repository(conn).list_devices()}
    findings = _Findings()

    def read(_: object) -> list[Neighbor]:
        progress("sweep")
        neighbors = sweep(network, active)
        if confirmed:
            approve(conn, str(network.cidr), _gateway_mac(network, neighbors))
        progress("identify")
        ignored = _ignored_macs(conn)
        hosts = {entry.ip for entry in neighbors if entry.mac not in ignored}
        result = identify(network, sorted(hosts), active)
        findings.evidence, findings.failed = result.evidence, result.failed
        names.update(_hostnames(findings.evidence))
        if registry is None:
            vendors.update(bundled_vendors(entry.mac for entry in neighbors))
        progress("save")
        found.extend(neighbors)
        return neighbors

    names: dict[str, str] = {}
    found: list[Neighbor] = []
    registry = load_local_registry()
    vendors: dict[str, str] = {} if registry is None else registry
    started = datetime.now(UTC)
    collect_observations(
        Repository(conn),
        [network.target],
        mode="active",
        reader=read,
        vendors=vendors,
        hostname_lookup=names.get,
        known_devices=known_devices,
    )
    identified = _save_evidence(conn, network, found, findings.evidence, started)
    macs = {normalize_mac(entry.mac) for entry in found}
    return ScanReport(len(macs), len(macs - before), identified, tuple(findings.failed))


def _save_evidence(
    conn: sqlite3.Connection,
    network: DetectedNetwork,
    neighbors: list[Neighbor],
    evidence: list[Evidence],
    started: datetime,
) -> int:
    by_ip: dict[str, list[Evidence]] = {}
    for item in evidence:
        by_ip.setdefault(item.ip, []).append(item)
    repo = Repository(conn)
    retrieved = datetime.now(UTC)
    identified = 0
    for neighbor in neighbors:
        device = repo.get_device_by_mac(neighbor.mac)
        items = by_ip.get(neighbor.ip, [])
        if device is None or not items or device.status == "ignored" or device.merged_into:
            continue
        observations = tuple(
            IdentityObservation(
                item.field,
                item.source,
                network.gateway if item.source == "dns_ptr" else item.ip,
                item.value,
                retrieved,
            )
            for item in items[:_MAX_EVIDENCE]
        )
        try:
            save_observations(
                conn,
                device_id=device.id,
                matched_mac=device.mac,
                matched_ip=neighbor.ip,
                observations=observations,
                confirmed=True,
                observed_since=started,
            )
        except ValueError as exc:
            # Two devices claimed this address: attributing the answers would be a guess.
            logger.warning("identity evidence skipped for one device: %s", exc)
            continue
        drop_superseded(conn, device.id)
        if any(item.source != "local" for item in items):
            identified += 1
    return identified
