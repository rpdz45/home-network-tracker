"""WS-Discovery (UDP 3702): Windows computers, printers and ONVIF cameras."""

import uuid
from collections.abc import Iterable
from urllib.parse import unquote
from xml.etree.ElementTree import ParseError  # nosec B405 - exception type only

from defusedxml.common import DefusedXmlException
from defusedxml.ElementTree import fromstring

from nettracker.discovery.evidence import Evidence, EvidenceSet
from nettracker.discovery.udp import WSD_GROUP, Datagram, Reply

_PROBE = (
    '<?xml version="1.0" encoding="utf-8"?>'
    '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
    'xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
    'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery"><s:Header>'
    "<a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Probe</a:Action>"
    "<a:MessageID>urn:uuid:{message_id}</a:MessageID>"
    "<a:To>urn:schemas-xmlsoap-org:ws:2005:04:discovery</a:To>"
    "</s:Header><s:Body><d:Probe/></s:Body></s:Envelope>"
)
_SCOPE_FIELDS = {"/name/": "friendly_name", "/hardware/": "model"}


def queries() -> list[Datagram]:
    payload = _PROBE.format(message_id=uuid.uuid4()).encode()
    return [Datagram(payload, *WSD_GROUP)] * 2


def parse(replies: Iterable[Reply]) -> list[Evidence]:
    found = EvidenceSet("wsd")
    for reply in replies:
        try:
            root = fromstring(reply.payload)
        except (ParseError, DefusedXmlException, ValueError):
            continue
        for element in root.iter():
            tag = str(element.tag).rpartition("}")[2]
            words = (element.text or "").split()
            if tag == "Types":
                types = {word.rpartition(":")[2] for word in words}
                if "NetworkVideoTransmitter" in types:
                    found.add(reply.ip, "device_type", "camera")
                    found.add(reply.ip, "service", "onvif")
                if "Computer" in types:
                    found.add(reply.ip, "device_type", "computer")
                if types & {"PrintDeviceType", "PrinterServiceType"}:
                    found.add(reply.ip, "service", "printer")
            elif tag == "Scopes":
                for word in words:
                    if not word.startswith("onvif://www.onvif.org/"):
                        continue
                    for marker, field in _SCOPE_FIELDS.items():
                        _, matched, value = word.partition(marker)
                        if matched and field == "model":
                            found.add(reply.ip, "model", unquote(value))
                        elif matched:
                            found.add(reply.ip, "friendly_name", unquote(value))
    return found.items()
