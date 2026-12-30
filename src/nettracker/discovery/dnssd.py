"""mDNS service browsing: what each device announces about itself on the local link.

Queries leave from an ephemeral port, so responders answer in unicast to that port
(RFC 6762, section 6.7). No system mDNS service, port 5353 or privilege is needed.
"""

import struct
from collections.abc import Iterable
from dataclasses import dataclass, field

import dns.exception
import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
import dns.reversename
import dns.wire
from dns.rdtypes.ANY.PTR import PTR
from dns.rdtypes.ANY.TXT import TXT
from dns.rdtypes.IN.A import A
from dns.rdtypes.IN.SRV import SRV

from nettracker.discovery.evidence import Evidence, EvidenceSet, clean, type_from_text
from nettracker.discovery.udp import MDNS_GROUP, Datagram, Reply

LOCAL = dns.name.from_text("local.")
BROWSE = dns.name.from_text("_services._dns-sd._udp.local.")
DEVICE_INFO = dns.name.from_text("_device-info._tcp.local.")
SERVICES = (
    "_googlecast._tcp", "_androidtvremote2._tcp", "_airplay._tcp", "_raop._tcp",
    "_companion-link._tcp", "_apple-mobdev2._tcp", "_hap._tcp", "_homekit._tcp",
    "_ipp._tcp", "_ipps._tcp", "_printer._tcp", "_pdl-datastream._tcp", "_uscan._tcp",
    "_smb._tcp", "_afpovertcp._tcp", "_adisk._tcp", "_nfs._tcp", "_workstation._tcp",
    "_ssh._tcp", "_http._tcp", "_spotify-connect._tcp", "_sonos._tcp", "_hue._tcp",
    "_shelly._tcp", "_esphomelib._tcp", "_wled._tcp", "_miio._udp", "_matter._tcp",
    "_matterc._udp", "_meshcop._udp", "_amzn-wplay._tcp", "_nvstream._tcp", "_rtsp._tcp",
    "_axis-video._tcp", "_home-assistant._tcp", "_octoprint._tcp", "_mqtt._tcp",
    "_philipstv_rpc._tcp", "_viziocast._tcp", "_bose._tcp", "_ewelink._tcp", "_dyson_mqtt._tcp",
)  # fmt: skip
# Categories that the service itself guarantees; anything ambiguous is left out.
_TYPE_BY_SERVICE = {
    "androidtvremote2": "tv", "amzn-wplay": "tv", "philipstv_rpc": "tv", "viziocast": "tv",
    "axis-video": "camera", "sonos": "iot", "hue": "iot", "shelly": "iot", "esphomelib": "iot",
    "wled": "iot", "miio": "iot", "matter": "iot", "ewelink": "iot", "dyson_mqtt": "iot",
    "bose": "iot", "workstation": "computer", "nvstream": "computer",
}  # fmt: skip
# Apple publishes model identifiers such as "MacBookPro18,3".
_APPLE_TYPES = (
    ("iphone", "phone"), ("ipad", "phone"), ("ipod", "phone"), ("appletv", "tv"),
    ("audioaccessory", "iot"), ("airport", "network"), ("macbook", "computer"),
    ("imac", "computer"), ("macmini", "computer"), ("macpro", "computer"),
    ("mac1", "computer"), ("virtualmac", "computer"),
)  # fmt: skip
_HOMEKIT_TYPES = {"17": "camera", "18": "camera", "31": "tv", "33": "network", "35": "tv",
                  "36": "tv"}  # fmt: skip
_BRANDS = {"hue": "Philips Hue", "sonos": "Sonos", "shelly": "Shelly", "amzn-wplay": "Amazon"}
# Their instance names are technical identifiers or page titles, not device names.
_NAMELESS = {"raop", "device-info", "matter", "matterc", "meshcop", "apple-mobdev2", "http",
             "ssh", "homekit", "googlecast", "amzn-wplay", "spotify-connect", "miio"}  # fmt: skip
_MODEL_KEYS = ("model", "md", "am", "rpmd", "ty", "usb_mdl", "modelid")
_WANTED = {dns.rdatatype.PTR, dns.rdatatype.TXT, dns.rdatatype.SRV, dns.rdatatype.A}
_QUESTIONS_PER_PACKET = 12
_MAX_RECORDS = 300
_MAX_FOLLOW_UPS = 120


@dataclass(frozen=True)
class Record:
    name: dns.name.Name
    data: dns.rdata.Rdata


@dataclass
class HostRecords:
    """Records sent by one address. Nothing is merged between two senders."""

    pointers: dict[dns.name.Name, dict[dns.name.Name, None]] = field(default_factory=dict)
    texts: dict[dns.name.Name, dict[str, str]] = field(default_factory=dict)
    targets: dict[dns.name.Name, dns.name.Name] = field(default_factory=dict)
    addresses: dict[dns.name.Name, set[str]] = field(default_factory=dict)


def _question(name: dns.name.Name, rdtype: int) -> bytes:
    return (name.to_wire() or b"") + struct.pack("!HH", rdtype, 1)


def pack(questions: Iterable[tuple[dns.name.Name, int]]) -> list[Datagram]:
    wires = [_question(name, rdtype) for name, rdtype in questions]
    return [
        Datagram(
            struct.pack("!6H", 0, 0, len(chunk), 0, 0, 0) + b"".join(chunk),
            *MDNS_GROUP,
        )
        for start in range(0, len(wires), _QUESTIONS_PER_PACKET)
        for chunk in [wires[start : start + _QUESTIONS_PER_PACKET]]
    ]


def queries(hosts: Iterable[str]) -> list[Datagram]:
    """Browse known services and ask each observed host for its own local name."""
    services = [(dns.name.from_text(service, LOCAL), dns.rdatatype.PTR) for service in SERVICES]
    names = [(dns.reversename.from_address(host), dns.rdatatype.PTR) for host in hosts]
    return pack([(BROWSE, dns.rdatatype.PTR), *services, *names])


def parse_message(payload: bytes) -> list[Record]:
    """Decode a response, ignoring the mDNS cache-flush bit and unrelated record types."""
    parser = dns.wire.Parser(payload)
    _, flags, questions, *counts = parser.get_struct("!6H")
    if not flags & 0x8000 or questions + sum(counts) > _MAX_RECORDS:
        return []
    # Parser.get_name() refuses compressed names from dnspython 2.9; this form always reads them.
    for _ in range(questions):
        dns.name.from_wire_parser(parser)
        parser.get_struct("!HH")
    records = []
    for _ in range(sum(counts)):
        name = dns.name.from_wire_parser(parser)
        rdtype, rdclass, ttl, length = parser.get_struct("!HHIH")
        with parser.restrict_to(length):
            if rdtype in _WANTED and rdclass & 0x7FFF == 1:
                data = dns.rdata.from_wire_parser(
                    dns.rdataclass.IN, dns.rdatatype.RdataType(rdtype), parser
                )
                if ttl:
                    records.append(Record(name, data))
            else:
                parser.get_bytes(length)
    return records


def _text_values(data: TXT) -> dict[str, str]:
    values: dict[str, str] = {}
    for item in data.strings:
        key, separator, value = item.partition(b"=")
        text = clean(value)
        if separator and text:
            values.setdefault(key.decode("ascii", "ignore").lower(), text)
    return values


def gather(replies: Iterable[Reply]) -> dict[str, HostRecords]:
    hosts: dict[str, HostRecords] = {}
    for reply in replies:
        try:
            records = parse_message(reply.payload)
        except (dns.exception.DNSException, struct.error, ValueError, IndexError):
            continue
        host = hosts.setdefault(reply.ip, HostRecords())
        for record in records:
            if isinstance(record.data, PTR):
                host.pointers.setdefault(record.name, {})[record.data.target] = None
            elif isinstance(record.data, TXT):
                host.texts.setdefault(record.name, {}).update(_text_values(record.data))
            elif isinstance(record.data, SRV):
                host.targets[record.name] = record.data.target
            elif isinstance(record.data, A):
                host.addresses.setdefault(record.name, set()).add(record.data.address)
    return hosts


def _instances(host: HostRecords) -> list[tuple[str, str, dns.name.Name]]:
    """Return (service, readable instance name, full name) for everything announced."""
    found = []
    candidates: dict[dns.name.Name, None] = {}
    for owner, targets in host.pointers.items():
        if owner != BROWSE and owner.is_subdomain(LOCAL):
            candidates.update(dict.fromkeys(targets))
    candidates.update(dict.fromkeys([*host.targets, *host.texts]))
    for name in candidates:
        labels = name.labels
        if len(labels) != 5 or not name.is_subdomain(LOCAL) or not labels[1].startswith(b"_"):
            continue
        label = clean(labels[0])
        if label:
            found.append((labels[1][1:].decode("ascii", "ignore").lower(), label, name))
    return found


def follow_ups(hosts: dict[str, HostRecords]) -> list[Datagram]:
    """Ask for details that the first answers mentioned without giving them."""
    known = {dns.name.from_text(service, LOCAL) for service in SERVICES}
    questions: dict[tuple[dns.name.Name, int], None] = {}
    for host in hosts.values():
        for service in host.pointers.get(BROWSE, {}):
            if len(service.labels) == 4 and service.is_subdomain(LOCAL) and service not in known:
                questions[(service, dns.rdatatype.PTR)] = None
        for _, _, name in _instances(host):
            if name not in host.texts:
                questions[(name, dns.rdatatype.TXT)] = None
            if name not in host.targets:
                questions[(name, dns.rdatatype.SRV)] = None
            label = dns.name.Name([name.labels[0]])
            questions[(label.concatenate(DEVICE_INFO), dns.rdatatype.TXT)] = None
    return pack(list(questions)[:_MAX_FOLLOW_UPS])


def _apple_type(model: str) -> str | None:
    lowered = model.lower()
    return next((kind for prefix, kind in _APPLE_TYPES if lowered.startswith(prefix)), None)


def _hostname(name: dns.name.Name) -> str | None:
    if len(name.labels) != 3 or not name.is_subdomain(LOCAL):
        return None
    return clean(name.to_text(omit_final_dot=True))


def _readable(service: str, label: str) -> str | None:
    """Turn "RINCON_1@Salon" or "server [00:11:...]" into the readable part."""
    if service in _NAMELESS:
        return None
    return label.rpartition("@")[2].partition(" [")[0] or None


def _describe(found: EvidenceSet, ip: str, service: str, label: str, text: dict[str, str]) -> None:
    if service != "device-info":
        found.add(ip, "service", service)
    name = text.get("fn") or text.get("friendly_name")
    if service == "amzn-wplay":
        name = name or text.get("n")
    found.add(ip, "friendly_name", name or _readable(service, label))

    model = next((text[key] for key in _MODEL_KEYS if key in text), None)
    if service in {"shelly", "esphomelib"}:
        model = model or text.get("app") or text.get("board")
    found.add(ip, "model", f"Hue Bridge {model}" if service == "hue" and model else model)

    apple = _apple_type(model) if model else None
    brand = text.get("manufacturer") or text.get("usb_mfg") or _BRANDS.get(service)
    if brand is None and apple:
        brand = "Apple"
    if brand is None and service == "googlecast" and model and "chromecast" in model.lower():
        brand = "Google"
    found.add(ip, "brand", brand)

    kind = apple or _TYPE_BY_SERVICE.get(service)
    if service == "hap":
        kind = kind or _HOMEKIT_TYPES.get(text.get("ci", ""), "iot")
    if kind is None and service in {"googlecast", "airplay"}:
        kind = type_from_text(model, brand)
    found.add(ip, "device_type", kind)


def parse(hosts: dict[str, HostRecords]) -> list[Evidence]:
    """Turn announcements into evidence about the sender only, never about a third party."""
    found = EvidenceSet("mdns")
    for ip, host in hosts.items():
        reverse = dns.reversename.from_address(ip)
        for name in host.pointers.get(reverse, {}):
            found.add(ip, "hostname", _hostname(name))
        for name, addresses in host.addresses.items():
            if ip in addresses:
                found.add(ip, "hostname", _hostname(name))
        for service, label, name in _instances(host):
            target = host.targets.get(name)
            addresses = host.addresses.get(target, set()) if target is not None else set()
            if addresses and ip not in addresses:
                continue  # A sleep proxy answers on behalf of another device.
            _describe(found, ip, service, label, host.texts.get(name, {}))
    return found.items()
