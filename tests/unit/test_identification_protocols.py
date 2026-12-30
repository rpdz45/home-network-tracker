"""Protocol parsers and their guards, fed with synthetic packets only."""

import struct
from ipaddress import IPv4Network

import dns.flags
import dns.message
import dns.name
import dns.rrset
import httpx
import pytest

from nettracker.discovery import dnssd, netbios, ssdp, wsd
from nettracker.discovery.bundled_vendors import bundled_vendors
from nettracker.discovery.evidence import Evidence, clean, type_from_text
from nettracker.discovery.scope import ScopeError
from nettracker.discovery.udp import MDNS_GROUP, Datagram, Reply, check_datagram, exchange

LAN = IPv4Network("192.168.77.0/24")
IP = "192.168.77.20"


def facts(evidence: list[Evidence]) -> set[tuple[str, str]]:
    return {(item.field, item.value) for item in evidence}


# UDP scope


@pytest.mark.parametrize(
    "host",
    ["192.168.78.1", "8.8.8.8", "192.168.77.0", "192.168.77.255", "224.0.0.1", "255.255.255.255"],
)
def test_udp_refuses_every_other_destination(host: str) -> None:
    with pytest.raises(ScopeError):
        check_datagram(Datagram(b"", host, 5353), LAN)


def test_udp_accepts_hosts_and_exact_discovery_groups() -> None:
    check_datagram(Datagram(b"", IP, 9), LAN)
    check_datagram(Datagram(b"", *MDNS_GROUP), LAN)
    with pytest.raises(ScopeError):
        check_datagram(Datagram(b"", MDNS_GROUP[0], 1900), LAN)


@pytest.mark.parametrize(("wait", "pace"), [(11.0, 0.01), (-1.0, 0.01), (1.0, 0.0), (1.0, 2.0)])
def test_udp_timing_is_bounded(wait: float, pace: float) -> None:
    with pytest.raises(ValueError, match="timing"):
        exchange("192.168.77.10", LAN, [], wait, pace)


# mDNS


def mdns(*records: tuple[str, str, str], ttl: int = 10) -> bytes:
    message = dns.message.Message(id=0)
    message.flags = dns.flags.QR | dns.flags.AA
    for name, kind, value in records:
        message.answer.append(dns.rrset.from_text(name, ttl, "IN", kind, value))
    return message.to_wire()


def announced(*packets: bytes, ip: str = IP) -> set[tuple[str, str]]:
    return facts(dnssd.parse(dnssd.gather([Reply(ip, packet) for packet in packets])))


CAST = "Chromecast-1._googlecast._tcp.local."


def test_chromecast_with_compressed_names() -> None:
    packet = mdns(
        ("_googlecast._tcp.local.", "PTR", CAST),
        (CAST, "TXT", '"md=Chromecast Ultra" "fn=TV du salon"'),
        (CAST, "SRV", "0 0 8009 cast-1.local."),
        ("cast-1.local.", "A", IP),
    )
    assert b"\xc0" in packet, "the packet must exercise name compression"
    assert announced(packet) == {
        ("service", "googlecast"),
        ("friendly_name", "TV du salon"),
        ("model", "Chromecast Ultra"),
        ("brand", "Google"),
        ("device_type", "tv"),
        ("hostname", "cast-1.local"),
    }


def test_cache_flush_bit_is_accepted_and_goodbye_is_ignored() -> None:
    packet = mdns(("cast-1.local.", "A", IP))
    flushed = packet.replace(struct.pack("!HH", 1, 1), struct.pack("!HH", 1, 0x8001), 1)
    assert flushed != packet
    assert announced(flushed) == {("hostname", "cast-1.local")}
    assert announced(mdns(("cast-1.local.", "A", IP), ttl=0)) == set()


def test_sleep_proxy_is_not_described_as_the_sleeping_device() -> None:
    packet = mdns(
        (CAST, "TXT", '"md=Chromecast Ultra"'),
        (CAST, "SRV", "0 0 8009 other.local."),
        ("other.local.", "A", "192.168.77.99"),
    )
    assert announced(packet) == set()


def test_apple_model_and_homekit_category() -> None:
    phone = "iPhone de Romain._companion-link._tcp.local.".replace(" ", "\\032")
    assert {
        ("brand", "Apple"),
        ("device_type", "phone"),
        ("friendly_name", "iPhone de Romain"),
    } <= (announced(mdns((phone, "TXT", '"rpMd=iPhone14,5"'))))
    camera = "Entree._hap._tcp.local."
    assert ("device_type", "camera") in announced(mdns((camera, "TXT", '"md=C1" "ci=17"')))
    plug = "Prise._hap._tcp.local."
    assert ("device_type", "iot") in announced(mdns((plug, "TXT", '"md=P1" "ci=7"')))


def test_queries_and_follow_ups_only_use_the_mdns_group() -> None:
    first = dnssd.queries([IP])
    hosts = dnssd.gather(
        [
            Reply(
                IP,
                mdns(
                    ("_services._dns-sd._udp.local.", "PTR", "_unknown._tcp.local."),
                    ("_ipp._tcp.local.", "PTR", "Imprimante._ipp._tcp.local."),
                ),
            )
        ]
    )
    second = dnssd.follow_ups(hosts)
    assert first and second
    assert {(item.host, item.port) for item in [*first, *second]} == {MDNS_GROUP}
    asked = {str(q.name) for item in second for q in dns.message.from_wire(item.payload).question}
    assert {"_unknown._tcp.local.", "Imprimante._ipp._tcp.local."} <= asked


@pytest.mark.parametrize(
    "payload", [b"", b"\x00" * 12, b"\xff" * 40, mdns((CAST, "TXT", '"a=b"'))[:-3]]
)
def test_malformed_mdns_is_ignored(payload: bytes) -> None:
    assert announced(payload) == set()


# UPnP


def ssdp_reply(location: str) -> Reply:
    text = f"HTTP/1.1 200 OK\r\nLOCATION: {location}\r\nSERVER: Linux UPnP/1.0\r\n\r\n"
    return Reply(IP, text.encode())


def description(**fields: str) -> bytes:
    body = "".join(f"<{name}>{value}</{name}>" for name, value in fields.items())
    return f'<root xmlns="urn:schemas-upnp-org:device-1-0"><device>{body}</device></root>'.encode()


def test_upnp_description() -> None:
    page = description(
        deviceType="urn:schemas-upnp-org:device:MediaRenderer:1",
        friendlyName="[TV] Samsung Q80",
        manufacturer="Samsung Electronics",
        modelName="QE55Q80T",
        modelNumber="1.0",
    )
    seen: list[str] = []

    def fetch(url: str) -> bytes:
        seen.append(url)
        return page

    found = facts(ssdp.parse([ssdp_reply(f"http://{IP}:9197/dmr")] * 2, fetch=fetch))
    assert seen == [f"http://{IP}:9197/dmr"]
    assert found == {
        ("software", "Linux UPnP/1.0"),
        ("friendly_name", "[TV] Samsung Q80"),
        ("brand", "Samsung Electronics"),
        ("model", "QE55Q80T"),
        ("device_type", "tv"),
        ("service", "media"),
    }


@pytest.mark.parametrize(
    "location",
    [
        "http://192.168.77.1/admin",
        "http://example.org/x",
        f"https://{IP}/x",
        f"http://user:pass@{IP}/x",
        f"http://{IP}:99999/x",
        f"http://{IP}/" + "a" * 600,
        "file:///etc/passwd",
        "",
    ],
)
def test_upnp_never_follows_a_location_outside_the_sender(location: str) -> None:
    assert ssdp.safe_location(location, IP) is None


def test_upnp_rejects_entity_expansion_and_junk() -> None:
    bomb = (
        b'<!DOCTYPE a [<!ENTITY b "bb">]><root><device><modelName>&b;</modelName></device></root>'
    )
    assert ssdp.parse_description(bomb) == {}
    assert ssdp.parse_description(b"<not xml") == {}
    assert ssdp.parse_headers(b"NOTIFY * HTTP/1.1\r\n\r\n") is None


@pytest.mark.parametrize(
    ("status", "body", "expected"),
    [(200, b"<a/>", b"<a/>"), (302, b"", None), (200, b"x" * 300_000, None)],
)
def test_upnp_fetch_is_bounded(
    monkeypatch: pytest.MonkeyPatch, status: int, body: bytes, expected: bytes | None
) -> None:
    def answer(self: httpx.HTTPTransport, request: httpx.Request) -> httpx.Response:
        return httpx.Response(status, content=body, headers={"location": "http://192.168.77.1/"})

    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", answer)
    assert ssdp.fetch_description(f"http://{IP}:80/d.xml") == expected


# WS-Discovery and NetBIOS


def test_onvif_camera() -> None:
    payload = (
        b'<e:Envelope xmlns:e="x" xmlns:d="y"><d:Types>dn:NetworkVideoTransmitter</d:Types>'
        b"<d:Scopes>onvif://www.onvif.org/hardware/DS-2CD2143 "
        b"onvif://www.onvif.org/name/Entr%C3%A9e http://evil/name/x</d:Scopes></e:Envelope>"
    )
    assert facts(wsd.parse([Reply(IP, payload), Reply(IP, b"<broken")])) == {
        ("device_type", "camera"),
        ("service", "onvif"),
        ("model", "DS-2CD2143"),
        ("friendly_name", "Entrée"),
    }


def node_status(*names: tuple[str, int, int]) -> bytes:
    table = b"".join(
        name.ljust(15).encode() + bytes([suffix]) + struct.pack("!H", flags)
        for name, suffix, flags in names
    )
    question = netbios.queries([IP])[0].payload[12:46]
    body = bytes([len(names)]) + table + b"\0" * 46
    header = struct.pack("!6H", 1, 0x8400, 0, 1, 0, 0)
    return header + question + struct.pack("!HHIH", 0x21, 1, 0, len(body)) + body


def test_netbios_name_but_not_the_workgroup() -> None:
    packet = node_status(
        ("PC-BUREAU", 0, 0x400), ("WORKGROUP", 0, 0x8400), ("PC-BUREAU", 32, 0x400)
    )
    assert facts(netbios.parse([Reply(IP, packet)])) == {
        ("hostname", "PC-BUREAU"),
        ("service", "smb"),
    }
    for cut in range(0, len(packet) - 46, 7):
        netbios.parse([Reply(IP, packet[:cut])])  # Truncation must never raise.
    assert netbios.parse([Reply(IP, packet[:70])]) == []


# Values and vendors


def test_device_values_are_bounded_and_printable() -> None:
    assert clean("  Salon\x00\x1b[31m \n TV ") == "Salon [31m TV"
    assert clean(b"caf\xc3\xa9") == "café"
    assert len(clean("a" * 5000) or "") == 128
    assert clean("\x00") is None and clean(None) is None


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Synology DS220+", "nas"),
        ("[TV] Samsung", "tv"),
        ("Livebox 5", "network"),
        ("MacBookPro18,3", "computer"),
        ("Sonos One", "iot"),
        ("Canastra", None),
        (None, None),
    ],
)
def test_type_requires_explicit_wording(text: str | None, expected: str | None) -> None:
    assert type_from_text(text) == expected


def test_vendor_uses_the_smallest_allocation_and_never_guesses() -> None:
    table = {
        "F4:F5:D8": ("Google", "Google, Inc."),
        "70:B3:D5": ("IEEE", "IEEE Registration Authority"),
        "70:B3:D5:12:30/36": ("A", "Company A"),
        "70:B3:D5:12:40/36": ("B", "Company B"),
    }
    first, second = "70:b3:d5:12:3a:bc", "70:b3:d5:12:4a:bc"
    assert bundled_vendors(["f4:f5:d8:00:00:01", "5e:11:22:33:44:55"], table) == {
        "F4F5D8": "Google, Inc."
    }
    assert bundled_vendors([first], table) == {"70B3D5": "Company A"}
    assert bundled_vendors([first, second], table) == {}
    assert bundled_vendors(["f4:f5:d8:00:00:01"]), "the installed Scapy must provide its list"
