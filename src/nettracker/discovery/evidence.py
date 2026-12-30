"""Sourced, untrusted statements made by devices about themselves."""

import re
from dataclasses import dataclass

from nettracker.db.network_identity import IdentityField, IdentitySource

MAX_VALUE = 128


@dataclass(frozen=True)
class Evidence:
    ip: str
    field: IdentityField
    source: IdentitySource
    value: str


def clean(value: object) -> str | None:
    """Bound a device-controlled value and drop control characters."""
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    if not isinstance(value, str):
        return None
    text = " ".join(
        "".join(char if char.isprintable() else " " for char in value[: MAX_VALUE * 4]).split()
    )
    return text[:MAX_VALUE].strip() or None


class EvidenceSet:
    """Collect deduplicated evidence for one protocol."""

    def __init__(self, source: IdentitySource) -> None:
        self.source: IdentitySource = source
        self._items: dict[Evidence, None] = {}

    def add(self, ip: str, field: IdentityField, value: object) -> None:
        text = clean(value)
        if text is not None:
            self._items[Evidence(ip, field, self.source, text)] = None

    def items(self) -> list[Evidence]:
        return list(self._items)


_TYPE_WORDS: tuple[tuple[str, str], ...] = (
    ("nas", r"synology|qnap|diskstation|readynas|truenas|nas"),
    ("camera", r"camera|caméra|webcam|ipc|onvif|doorbell"),
    ("network", r"router|routeur|gateway|access point|livebox|bbox|freebox|repeater|répéteur"),
    ("tv", r"tv|smarttv|television|téléviseur|chromecast.*|bravia.*|roku|appletv.*|décodeur"),
    ("phone", r"iphone.*|ipad.*|galaxy s\d+|pixel \d+|smartphone"),
    ("computer", r"macbook.*|imac.*|macmini.*|macpro.*|laptop|thinkpad"),
    (
        "iot",
        r"sonos|homepod|audioaccessory.*|nest|google home|echo|hue|shelly.*|esp32|esp8266"
        r"|tasmota|speaker|enceinte|thermostat",
    ),
)
_TYPE_PATTERNS = tuple(
    (kind, re.compile(rf"\b(?:{words})\b", re.IGNORECASE)) for kind, words in _TYPE_WORDS
)


def type_from_text(*values: str | None) -> str | None:
    """Suggest a category from explicit product wording only; unknown stays unknown."""
    text = " ".join(value for value in values if value)
    return next((kind for kind, pattern in _TYPE_PATTERNS if pattern.search(text)), None)
