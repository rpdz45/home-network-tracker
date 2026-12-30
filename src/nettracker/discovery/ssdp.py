"""UPnP/SSDP discovery and the device description each responder publishes about itself."""

import logging
import re
from collections.abc import Callable, Iterable
from concurrent.futures import ThreadPoolExecutor
from time import monotonic
from urllib.parse import urlsplit
from xml.etree.ElementTree import ParseError  # nosec B405 - exception type only

import httpx
from defusedxml.common import DefusedXmlException
from defusedxml.ElementTree import fromstring

from nettracker.discovery.evidence import Evidence, EvidenceSet, type_from_text
from nettracker.discovery.udp import SSDP_GROUP, Datagram, Reply

logger = logging.getLogger(__name__)
MAX_DESCRIPTION_BYTES = 256 * 1024
MAX_LOCATIONS_PER_HOST = 4
MAX_LOCATIONS = 200
_DESCRIPTION_SECONDS = 4.0
_SEARCH = (
    "M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n"
    'MAN: "ssdp:discover"\r\nMX: 2\r\nST: {target}\r\n\r\n'
)

Fetch = Callable[[str], bytes | None]


def queries() -> list[Datagram]:
    return [
        Datagram(_SEARCH.format(target=target).encode("ascii"), *SSDP_GROUP)
        for target in ("ssdp:all", "upnp:rootdevice", "ssdp:all")
    ]


def parse_headers(payload: bytes) -> dict[str, str] | None:
    lines = payload[:4096].decode("latin-1").split("\r\n")
    if not lines[0].startswith("HTTP/1.1 200"):
        return None
    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, separator, value = line.partition(":")
        if separator:
            headers.setdefault(name.strip().lower(), value.strip())
    return headers


def safe_location(location: str, sender: str) -> str | None:
    """Only follow a description hosted by the responder itself, over plain local HTTP."""
    try:
        url = urlsplit(location)
        port = url.port
    except ValueError:
        return None
    if url.scheme != "http" or url.hostname != sender or url.username or url.password:
        return None
    path = (url.path or "/") + (f"?{url.query}" if url.query else "")
    return f"http://{sender}:{port or 80}{path}" if len(path) <= 512 else None


def fetch_description(url: str) -> bytes | None:
    """Read one bounded document: no redirect, proxy, cookie or retry."""
    body = bytearray()
    deadline = monotonic() + _DESCRIPTION_SECONDS
    try:
        with (
            httpx.Client(timeout=2.0, follow_redirects=False, trust_env=False) as client,
            client.stream("GET", url) as response,
        ):
            if response.status_code != 200:
                return None
            for chunk in response.iter_bytes():
                body.extend(chunk)
                if len(body) > MAX_DESCRIPTION_BYTES or monotonic() > deadline:
                    return None
    except (httpx.HTTPError, httpx.InvalidURL, ValueError) as exc:
        logger.debug("UPnP description unavailable: %s", type(exc).__name__)
        return None
    return bytes(body)


def parse_description(payload: bytes) -> dict[str, str]:
    """Return the root device's direct text children; embedded devices are ignored."""
    try:
        root = fromstring(payload)
    except (ParseError, DefusedXmlException, ValueError):
        return {}
    for element in root.iter():
        if str(element.tag).rpartition("}")[2] == "device":
            return {
                str(child.tag).rpartition("}")[2]: child.text.strip()
                for child in element
                if child.text and child.text.strip()
            }
    return {}


def parse(replies: Iterable[Reply], *, fetch: Fetch = fetch_description) -> list[Evidence]:
    found = EvidenceSet("ssdp")
    locations: dict[str, dict[str, None]] = {}
    for reply in replies:
        headers = parse_headers(reply.payload)
        if headers is None:
            continue
        if server := headers.get("server"):
            found.add(reply.ip, "software", server)
        if "urn:dial-multiscreen-org:service:dial" in headers.get("st", ""):
            found.add(reply.ip, "service", "dial")
        url = safe_location(headers.get("location", ""), reply.ip)
        known = locations.setdefault(reply.ip, {})
        if url is not None and len(known) < MAX_LOCATIONS_PER_HOST:
            known[url] = None
    jobs = [(ip, url) for ip, urls in locations.items() for url in urls][:MAX_LOCATIONS]
    with ThreadPoolExecutor(max_workers=8) as pool:
        documents = list(pool.map(lambda job: fetch(job[1]), jobs))
    for (ip, _), document in zip(jobs, documents, strict=True):
        device = parse_description(document) if document else {}
        found.add(ip, "friendly_name", device.get("friendlyName"))
        found.add(ip, "brand", device.get("manufacturer"))
        name, number = device.get("modelName"), device.get("modelNumber")
        # "S18" completes a commercial name; "1.0" is a firmware detail that would blur it.
        precise = name and number and number not in name and re.search(r"[A-Za-z]", number)
        found.add(ip, "model", f"{name} {number}" if precise else name)
        kind = device.get("deviceType", "")
        if ":InternetGatewayDevice:" in kind:
            found.add(ip, "device_type", "network")
        else:
            found.add(
                ip,
                "device_type",
                type_from_text(device.get("manufacturer"), name, device.get("friendlyName")),
            )
        if ":MediaRenderer:" in kind:
            found.add(ip, "service", "media")
    return found.items()
