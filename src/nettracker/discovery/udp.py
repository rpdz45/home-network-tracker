"""One bounded, scope-checked UDP exchange shared by every identification protocol."""

import select
import socket
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network
from time import monotonic

from nettracker.discovery.scope import ScopeError, require_allowed_target

MDNS_GROUP = ("224.0.0.251", 5353)
SSDP_GROUP = ("239.255.255.250", 1900)
WSD_GROUP = ("239.255.255.250", 3702)
GROUPS = frozenset({MDNS_GROUP, SSDP_GROUP, WSD_GROUP})
MAX_REPLIES = 4000
MAX_WAIT = 10.0
MIN_PACE = 0.005


@dataclass(frozen=True)
class Datagram:
    payload: bytes
    host: str
    port: int


@dataclass(frozen=True)
class Reply:
    ip: str
    payload: bytes


# (local address, authorized network, datagrams, wait after the last send, pace)
Exchange = Callable[[str, IPv4Network, Sequence[Datagram], float, float], list[Reply]]


def check_datagram(datagram: Datagram, network: IPv4Network) -> None:
    """Refuse every destination except the network's hosts and three link-local groups."""
    if (datagram.host, datagram.port) in GROUPS:
        return
    host = require_allowed_target(datagram.host, [network])
    if not isinstance(host, IPv4Address) or host in (
        network.network_address,
        network.broadcast_address,
    ):
        raise ScopeError("UDP target is not a host of the authorized network")


def exchange(
    local: str, network: IPv4Network, datagrams: Sequence[Datagram], wait: float, pace: float
) -> list[Reply]:
    """Send rate-limited datagrams from one unprivileged socket and gather unicast replies."""
    if not 0 <= wait <= MAX_WAIT or not MIN_PACE <= pace <= 1:
        raise ValueError("UDP timing is out of bounds")
    require_allowed_target(local, [network])
    for datagram in datagrams:
        check_datagram(datagram, network)
    replies: list[Reply] = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((local, 0))
        sock.setblocking(False)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, socket.inet_aton(local))
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)

        def drain(duration: float) -> None:
            deadline = monotonic() + duration
            while (left := deadline - monotonic()) > 0 and len(replies) < MAX_REPLIES:
                if not select.select([sock], [], [], left)[0]:
                    return
                try:
                    payload, (ip, _) = sock.recvfrom(9000)
                except OSError:
                    # Windows reports a closed remote port here; it says nothing about others.
                    continue
                if IPv4Address(ip) in network:
                    replies.append(Reply(ip, payload))

        for datagram in datagrams:
            try:
                sock.sendto(datagram.payload, (datagram.host, datagram.port))
            except OSError:
                continue  # One unreachable host must not stop the others.
            drain(pace)
        drain(wait)
    return replies
