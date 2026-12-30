"""Detect the private IPv4 network this computer is attached to, without sending packets."""

from collections.abc import Callable
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
from threading import Lock
from typing import Any

from nettracker.config import MIN_PREFIX_LENGTH, RFC1918_NETWORKS, Settings
from nettracker.discovery.passive import Neighbor, NeighborReadError, read_neighbors
from nettracker.errors import NetTrackerError

SCAN_PREFIX = 24
_MASK_ALL = 0xFFFFFFFF
_ROUTES_LOCK = Lock()  # Scapy refreshes one shared table; pages and measurements both read it.
# A tunnel is never the home network, even when it owns the preferred default route. Hyper-V
# adapters are kept: an external virtual switch legitimately carries the physical LAN.
_VIRTUAL = (
    "vpn", "tunnel", "wireguard", "tailscale", "zerotier", "openvpn", "tap-", "wintun", "ppp",
    "sophos", "fortinet", "anyconnect", "globalprotect", "docker", "loopback",
)  # fmt: skip
_VIRTUAL_PREFIXES = ("tun", "tap", "wg", "utun", "docker", "virbr", "zt")


class NetworkDetectionError(NetTrackerError):
    """No usable private network is attached to this computer."""


@dataclass(frozen=True)
class Route:
    """One IPv4 route, independent of the operating system."""

    destination: int
    mask: int
    gateway: str
    address: str
    metric: int
    interface: str
    description: str = ""
    mac: str | None = None


@dataclass(frozen=True)
class DetectedNetwork:
    """The attached network; ``target`` is the at most 256-address part that gets scanned."""

    interface: str
    address: str
    mac: str | None
    gateway: str
    gateway_mac: str | None
    cidr: IPv4Network
    target: IPv4Network


RouteReader = Callable[[], list[Route]]
NeighborReader = Callable[[list[IPv4Network]], list[Neighbor]]


def read_routes() -> list[Route]:
    """Read the system routing table through Scapy; works without Npcap or privileges."""
    try:
        import scapy.interfaces
        import scapy.route
        from scapy.config import conf

        with _ROUTES_LOCK:
            conf.ifaces.reload()
            conf.route.resync()
            table = list(conf.route.routes)
        routes: list[Route] = []
        for destination, mask, gateway, name, address, metric in table:
            card: Any = conf.ifaces.get(name)
            if card is None:
                try:
                    card = scapy.interfaces.resolve_iface(name)
                except ValueError:
                    card = None
            routes.append(
                Route(
                    destination=int(destination),
                    mask=int(mask),
                    gateway=str(gateway),
                    address=str(address),
                    metric=int(metric),
                    interface=str(getattr(card, "name", None) or name),
                    description=str(getattr(card, "description", None) or ""),
                    mac=str(getattr(card, "mac", None) or "") or None,
                )
            )
    except (ImportError, OSError, RuntimeError, ValueError, KeyError) as exc:
        raise NetworkDetectionError("cannot read the system routing table") from exc
    return routes


def is_virtual(route: Route) -> bool:
    label = f"{route.interface} {route.description}".lower()
    return route.interface.lower().startswith(_VIRTUAL_PREFIXES) or any(
        word in label for word in _VIRTUAL
    )


def _private(network: IPv4Network) -> bool:
    return any(network.subnet_of(private) for private in RFC1918_NETWORKS)


def _attached(routes: list[Route], default: Route, gateway: IPv4Address) -> list[IPv4Network]:
    found = []
    for route in routes:
        if (
            route.gateway != "0.0.0.0"  # noqa: S104  # nosec B104 - on-link marker
            or route.interface != default.interface
            or route.mask in (0, _MASK_ALL)
        ):
            continue
        network = IPv4Network((route.destination & route.mask, bin(route.mask).count("1")))
        if network.prefixlen <= 30 and gateway in network and _private(network):
            found.append(network)
    return sorted(found, key=lambda network: network.prefixlen, reverse=True)


def detect_network(
    *,
    routes: RouteReader = read_routes,
    neighbors: NeighborReader = read_neighbors,
) -> DetectedNetwork:
    """Return the network behind the preferred default route; public ranges are refused."""
    table = routes()
    defaults = [route for route in table if route.destination == 0 and route.mask == 0]
    virtual_only = bool(defaults)
    for default in sorted(defaults, key=lambda route: route.metric):
        if is_virtual(default):
            continue
        virtual_only = False
        try:
            gateway = IPv4Address(default.gateway)
        except ValueError:
            continue
        for cidr in _attached(table, default, gateway):
            address = next(
                (
                    route.address
                    for route in table
                    if route.interface == default.interface
                    and route.address != "0.0.0.0"  # noqa: S104  # nosec B104 - unset marker
                    and IPv4Address(route.address) in cidr
                ),
                None,
            )
            if address is None:
                continue
            target = (
                cidr
                if cidr.prefixlen >= SCAN_PREFIX
                else IPv4Network((address, SCAN_PREFIX), strict=False)
            )
            return DetectedNetwork(
                interface=default.interface,
                address=address,
                mac=default.mac,
                gateway=str(gateway),
                gateway_mac=_gateway_mac(str(gateway), cidr, neighbors),
                cidr=cidr,
                target=target,
            )
    if virtual_only:
        raise NetworkDetectionError("only a VPN or virtual network is active; connect to your LAN")
    raise NetworkDetectionError("no private IPv4 network with a gateway is attached")


def with_detected_scope(
    settings: Settings,
    *,
    required: bool = True,
    detect: Callable[[], DetectedNetwork] | None = None,
) -> Settings:
    """Use the attached network as the scope unless the owner configured ``allowed_subnets``."""
    if settings.allowed_subnets:
        return settings
    try:
        network = (detect or detect_network)()
    except NetworkDetectionError:
        if required:
            raise
        return settings
    scope = network.cidr if network.cidr.prefixlen >= MIN_PREFIX_LENGTH else network.target
    return settings.model_copy(update={"allowed_subnets": [scope]})


def _gateway_mac(gateway: str, cidr: IPv4Network, reader: NeighborReader) -> str | None:
    try:
        known = {entry.mac for entry in reader([cidr]) if entry.ip == gateway}
    except NeighborReadError:
        return None
    return known.pop() if len(known) == 1 else None
