"""Network detection from synthetic routing tables; nothing is transmitted."""

import os
import socket
from ipaddress import IPv4Network

import pytest

from nettracker.config import Settings
from nettracker.discovery.network import (
    DetectedNetwork,
    NetworkDetectionError,
    Route,
    detect_network,
    with_detected_scope,
)
from nettracker.discovery.passive import Neighbor, NeighborReadError

ON_LINK = "0.0.0.0"  # noqa: S104 - route marker, not a bind address
BOX = "44:d4:53:aa:00:01"


def number(ip: str) -> int:
    return int.from_bytes(socket.inet_aton(ip), "big")


def lan(
    address: str = "192.168.1.20",
    gateway: str = "192.168.1.1",
    network: str = "192.168.1.0/24",
    interface: str = "Wi-Fi",
    metric: int = 50,
    description: str = "Intel Wi-Fi 6",
) -> list[Route]:
    cidr = IPv4Network(network)
    mac = "d8:bb:c1:10:20:30"
    return [
        Route(0, 0, gateway, address, metric, interface, description, mac),
        Route(int(cidr.network_address), int(cidr.netmask), ON_LINK, address, metric, interface),
        Route(number(address), 0xFFFFFFFF, ON_LINK, address, metric, interface),
    ]


def detect(routes: list[Route], *known: Neighbor) -> DetectedNetwork:
    return detect_network(routes=lambda: routes, neighbors=lambda _: list(known))


def test_home_network_and_gateway_are_found() -> None:
    found = detect(lan(), Neighbor("192.168.1.1", BOX))
    assert str(found.cidr) == str(found.target) == "192.168.1.0/24"
    assert (found.address, found.gateway, found.gateway_mac) == (
        "192.168.1.20",
        "192.168.1.1",
        BOX,
    )


@pytest.mark.parametrize(
    ("interface", "description"),
    [("tun0", ""), ("Ethernet 3", "WireGuard Tunnel"), ("Sophos", "Sophos TAP Adapter")],
)
def test_vpn_never_replaces_the_home_network(interface: str, description: str) -> None:
    vpn = lan("10.8.0.2", "10.8.0.1", "10.8.0.0/24", interface, 1, description)
    assert str(detect([*vpn, *lan()]).cidr) == "192.168.1.0/24"
    with pytest.raises(NetworkDetectionError, match="VPN"):
        detect(vpn)


def test_lowest_metric_wins() -> None:
    cable = lan("192.168.50.9", "192.168.50.1", "192.168.50.0/24", "Ethernet", 10, "")
    assert detect([*lan(), *cable]).interface == "Ethernet"


def test_large_network_is_reduced_to_the_part_around_this_computer() -> None:
    found = detect(lan("10.0.7.20", "10.0.0.1", "10.0.0.0/16"))
    assert (str(found.cidr), str(found.target)) == ("10.0.0.0/16", "10.0.7.0/24")


@pytest.mark.parametrize(
    "routes",
    [
        [],
        lan("203.0.113.9", "203.0.113.1", "203.0.113.0/24"),
        lan("100.64.0.9", "100.64.0.1", "100.64.0.0/24"),
        lan()[1:],
        lan(gateway="192.168.9.1"),
        lan(gateway="fe80::1"),
        [route for route in lan() if route.destination == 0],
    ],
)
def test_unusable_or_public_networks_are_refused(routes: list[Route]) -> None:
    with pytest.raises(NetworkDetectionError, match="no private"):
        detect(routes)


def test_unreadable_or_ambiguous_cache_leaves_the_gateway_mac_unknown() -> None:
    def broken(_: list[IPv4Network]) -> list[Neighbor]:
        raise NeighborReadError("no cache")

    assert detect_network(routes=lan, neighbors=broken).gateway_mac is None
    twice = [Neighbor("192.168.1.1", BOX), Neighbor("192.168.1.1", "44:d4:53:aa:00:02")]
    assert detect(lan(), *twice).gateway_mac is None


def configured(**values: object) -> Settings:
    return Settings.model_validate(values)


@pytest.mark.parametrize(
    ("address", "gateway", "network", "scope"),
    [
        ("192.168.1.20", "192.168.1.1", "192.168.1.0/24", "192.168.1.0/24"),
        ("10.0.7.20", "10.0.0.1", "10.0.0.0/16", "10.0.0.0/16"),
        ("10.9.7.20", "10.0.0.1", "10.0.0.0/8", "10.9.7.0/24"),
    ],
)
def test_detected_network_is_the_default_scope(
    address: str, gateway: str, network: str, scope: str
) -> None:
    settings = with_detected_scope(
        configured(), detect=lambda: detect(lan(address, gateway, network))
    )
    assert settings.allowed_subnets == [IPv4Network(scope)]


def test_configured_scope_is_never_replaced() -> None:
    def forbidden() -> DetectedNetwork:
        pytest.fail("a configured scope needs no detection")

    settings = configured(allowed_subnets=["192.168.9.0/24"])
    assert with_detected_scope(settings, detect=forbidden) is settings


def test_missing_network_stops_only_commands_that_need_one() -> None:
    settings = configured()
    assert with_detected_scope(settings, required=False, detect=lambda: detect([])) is settings
    with pytest.raises(NetworkDetectionError):
        with_detected_scope(settings, detect=lambda: detect([]))


@pytest.mark.skipif("GITHUB_ACTIONS" not in os.environ, reason="reads the runner's own routes")
def test_real_system_routes_are_readable() -> None:
    """The only check of the Windows and Linux route readers; it sends nothing."""
    found = detect_network()
    assert found.target.subnet_of(found.cidr) and found.target.prefixlen >= 24
    assert found.address != found.gateway
