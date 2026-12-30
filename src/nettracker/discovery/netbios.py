"""NetBIOS node status (UDP 137): the computer name and workgroup of Windows/Samba hosts."""

import struct
from collections.abc import Iterable

from nettracker.discovery.evidence import Evidence, EvidenceSet, clean
from nettracker.discovery.udp import Datagram, Reply

PORT = 137
_WILDCARD = b"\x20" + b"CK" + b"A" * 30 + b"\x00"
_QUERY = struct.pack("!6H", 0x4E54, 0, 1, 0, 0, 0) + _WILDCARD + struct.pack("!HH", 0x21, 1)
_GROUP = 0x8000


def queries(hosts: Iterable[str]) -> list[Datagram]:
    return [Datagram(_QUERY, host, PORT) for host in hosts]


def parse_names(payload: bytes) -> list[tuple[str, int, bool]]:
    """Return (name, suffix, is_group); malformed packets raise ``ValueError``."""
    if len(payload) < 57 or not payload[2] & 0x80:
        raise ValueError("not a NetBIOS response")
    offset = 12
    while payload[offset]:
        offset += payload[offset] + 1
        if offset >= len(payload):
            raise ValueError("truncated NetBIOS name")
    offset += 1 + 10  # terminator, type, class, TTL and length
    if offset >= len(payload):
        raise ValueError("truncated NetBIOS response")
    count = payload[offset]
    offset += 1
    if offset + count * 18 > len(payload):
        raise ValueError("truncated NetBIOS name table")
    names = []
    for index in range(count):
        entry = payload[offset + index * 18 : offset + (index + 1) * 18]
        name = clean(entry[:15].decode("cp850", "replace").rstrip("\x00 "))
        if name:
            names.append((name, entry[15], bool(int.from_bytes(entry[16:18], "big") & _GROUP)))
    return names


def parse(replies: Iterable[Reply]) -> list[Evidence]:
    found = EvidenceSet("netbios")
    for reply in replies:
        try:
            names = parse_names(reply.payload)
        except (ValueError, IndexError):
            continue
        for name, suffix, group in names:
            if suffix == 0 and not group:
                found.add(reply.ip, "hostname", name)
            elif suffix == 0x20 and not group:
                found.add(reply.ip, "service", "smb")
    return found.items()
