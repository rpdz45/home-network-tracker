"""Group stored identity evidence into readable rows; no network access."""

import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

FIELD_LABELS = {
    "friendly_name": "Nom donné à l'appareil",
    "hostname": "Nom sur le réseau",
    "brand": "Marque",
    "model": "Modèle",
    "device_type": "Type suggéré",
    "service": "Services",
    "software": "Logiciel",
}
SOURCE_LABELS = {
    "local": "la configuration réseau de ce PC",
    "mdns": "mDNS",
    "ssdp": "UPnP",
    "wsd": "WS-Discovery",
    "netbios": "NetBIOS",
    "dns_ptr": "le DNS de la box",
    "ipp": "IPP",
    "snmp": "SNMP",
    "cim": "CIM",
    "oui": "le registre IEEE",
}
SERVICE_LABELS = {
    "gateway": "passerelle du réseau",
    "this-computer": "ordinateur qui a lancé le scan",
    "googlecast": "Google Cast",
    "androidtvremote2": "télécommande Android TV",
    "airplay": "AirPlay",
    "raop": "audio AirPlay",
    "companion-link": "continuité Apple",
    "apple-mobdev2": "synchronisation iPhone ou iPad",
    "hap": "HomeKit",
    "homekit": "HomeKit",
    "ipp": "impression",
    "ipps": "impression",
    "printer": "impression",
    "pdl-datastream": "impression",
    "uscan": "numérisation",
    "smb": "partage de fichiers",
    "afpovertcp": "partage de fichiers Apple",
    "adisk": "sauvegarde Time Machine",
    "nfs": "partage NFS",
    "workstation": "poste de travail",
    "ssh": "SSH",
    "http": "page web locale",
    "spotify-connect": "Spotify Connect",
    "sonos": "Sonos",
    "hue": "pont Hue",
    "matter": "Matter",
    "matterc": "Matter, à associer",
    "meshcop": "routeur Thread",
    "amzn-wplay": "Fire TV",
    "nvstream": "streaming de jeux",
    "rtsp": "flux vidéo",
    "onvif": "caméra ONVIF",
    "dial": "lancement d'applications TV",
    "media": "lecture multimédia UPnP",
    "home-assistant": "Home Assistant",
    "octoprint": "OctoPrint",
    "mqtt": "MQTT",
}


@dataclass
class Entry:
    """One declared value and every source that agrees on it."""

    value: str
    retrieved_at: str
    sources: list[str] = field(default_factory=list)

    @property
    def origin(self) -> str:
        *first, last = self.sources
        return f"{', '.join(first)} et {last}" if first else last


@dataclass
class Row:
    field: str
    label: str
    entries: list[Entry]


def identity_rows(observations: Iterable[sqlite3.Row | dict[str, Any]]) -> list[Row]:
    """Merge identical values, most recent first; failed lookups are not displayed."""
    grouped: dict[str, dict[str, Entry]] = {name: {} for name in FIELD_LABELS}
    for item in observations:
        if item["status"] != "reported" or item["field"] not in grouped:
            continue
        value = str(item["value"])
        if item["field"] == "service":
            value = SERVICE_LABELS.get(value, value)
        entry = grouped[item["field"]].setdefault(
            value.casefold(), Entry(value, str(item["retrieved_at"]))
        )
        source = SOURCE_LABELS.get(item["source"], item["source"])
        if source not in entry.sources:
            entry.sources.append(source)
    return [
        Row(name, FIELD_LABELS[name], list(entries.values()))
        for name, entries in grouped.items()
        if entries
    ]
