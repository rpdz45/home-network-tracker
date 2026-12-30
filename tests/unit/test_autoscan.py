"""Automatic scan, storage, command and dashboard page with fake probes; no real packet."""

import re
import secrets
import sqlite3
from collections.abc import Iterator, Sequence
from dataclasses import replace
from datetime import UTC, datetime
from ipaddress import IPv4Network
from pathlib import Path
from threading import Event
from time import monotonic, sleep
from typing import Any

import dns.flags
import dns.message
import dns.rrset
import pytest
from fastapi.testclient import TestClient

from nettracker import discover_cli
from nettracker.config import Settings
from nettracker.db import Repository, connect, migrate
from nettracker.db import migrations as migrations_module
from nettracker.db.approved_networks import approve, is_approved
from nettracker.db.network_identity import current_observations, describe, identity_summaries
from nettracker.discovery.autoscan import (
    ConsentRequiredError,
    Probes,
    ScanReport,
    scan_network,
)
from nettracker.discovery.network import DetectedNetwork, NetworkDetectionError
from nettracker.discovery.passive import Neighbor
from nettracker.discovery.udp import MDNS_GROUP, SSDP_GROUP, Datagram, Reply
from nettracker.web import scan_dashboard
from nettracker.web.app import create_app
from nettracker.web.identity_view import identity_rows

LAN = IPv4Network("192.168.77.0/24")
PC, BOX, CAST, MUTE = "192.168.77.10", "192.168.77.1", "192.168.77.20", "192.168.77.24"
BOX_MAC, CAST_MAC, MUTE_MAC = "44:d4:53:aa:00:01", "f4:f5:d8:01:02:03", "a4:cf:12:01:02:07"
NETWORK = DetectedNetwork("eth0", PC, "d8:bb:c1:10:20:30", BOX, BOX_MAC, LAN, LAN)
TOKEN = secrets.token_urlsafe(24)


def cast_packet(name: str = "TV du salon") -> bytes:
    message = dns.message.Message(id=0)
    message.flags = dns.flags.QR
    owner = "c._googlecast._tcp.local."
    message.answer.append(
        dns.rrset.from_text(owner, 10, "IN", "TXT", f'"md=Chromecast" "fn={name}"')
    )
    return message.to_wire()


class FakeLan:
    """Answer like three devices and remember every requested datagram."""

    def __init__(self) -> None:
        self.sent: list[Datagram] = []
        self.neighbors = [
            Neighbor(BOX, BOX_MAC),
            Neighbor(CAST, CAST_MAC),
            Neighbor(MUTE, MUTE_MAC),
        ]
        self.broken: tuple[str, int] | None = None
        self.gate = Event()
        self.gate.set()
        self.cast_name = "TV du salon"

    def exchange(
        self, local: str, network: IPv4Network, items: Sequence[Datagram], wait: float, pace: float
    ) -> list[Reply]:
        assert self.gate.wait(10)
        self.sent.extend(items)
        groups = {(item.host, item.port) for item in items}
        if self.broken in groups:
            raise OSError("adapter lost")
        if MDNS_GROUP in groups:
            stranger = Reply("192.168.77.99", cast_packet("Inconnu"))
            return [Reply(CAST, cast_packet(self.cast_name)), stranger]
        return []

    def probes(self) -> Probes:
        return Probes(
            exchange=self.exchange,
            neighbors=lambda _: list(self.neighbors),
            fetch=lambda _: None,
            ptr_lookup=lambda ip, *_: ("prise.home.",) if ip == MUTE else (),
            local_name=lambda: "PC-TEST",
            sweep_waits=(0.0, 0.0),
            answer_wait=0.0,
        )


@pytest.fixture
def lan() -> FakeLan:
    return FakeLan()


@pytest.fixture
def conn(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    connection = connect(tmp_path / "scan.db")
    migrate(connection)
    yield connection
    connection.close()


def scan(conn: sqlite3.Connection, lan: FakeLan, **options: Any) -> ScanReport:
    options.setdefault("confirmed", True)
    return scan_network(conn, NETWORK, probes=lan.probes(), **options)


# Engine


def test_nothing_is_sent_without_consent(conn: sqlite3.Connection, lan: FakeLan) -> None:
    with pytest.raises(ConsentRequiredError):
        scan(conn, lan, confirmed=False)
    assert lan.sent == []


def test_scan_finds_names_and_identifies(conn: sqlite3.Connection, lan: FakeLan) -> None:
    steps: list[str] = []
    report = scan(conn, lan, progress=steps.append)
    assert report == ScanReport(devices=4, new_devices=4, identified=2)
    assert steps == ["sweep", "identify", "save"]
    repo = Repository(conn)
    cast, mute = repo.get_device_by_mac(CAST_MAC), repo.get_device_by_mac(MUTE_MAC)
    assert cast is not None and mute is not None and mute.hostname == "prise.home"
    summary = identity_summaries(conn)[cast.id]
    assert summary == {
        "friendly_name": "TV du salon",
        "model": "Chromecast",
        "brand": "Google",
        "device_type": "tv",
    }
    assert describe(summary) == "Google, Chromecast"
    assert cast.device_type is None, "a declared type never becomes the user's type"
    hosts = {item.host for item in lan.sent if item.port == 9}
    assert len(hosts) == 253 and PC not in hosts


def test_first_consent_is_remembered_for_this_box_only(
    conn: sqlite3.Connection, lan: FakeLan
) -> None:
    unknown_gateway = replace(NETWORK, gateway_mac=None)
    scan_network(conn, unknown_gateway, confirmed=True, probes=lan.probes())
    assert is_approved(conn, "192.168.77.0/24", BOX_MAC.upper())
    assert scan(conn, lan, confirmed=False).new_devices == 0
    assert not is_approved(conn, "192.168.77.0/24", "44:d4:53:aa:00:02")
    assert not is_approved(conn, "192.168.77.0/24", None)


def test_ignored_device_is_not_questioned(conn: sqlite3.Connection, lan: FakeLan) -> None:
    scan(conn, lan)
    conn.execute("UPDATE devices SET status = 'ignored' WHERE mac = ?", (CAST_MAC,))
    conn.execute("DELETE FROM network_identity_observations")
    lan.sent.clear()
    scan(conn, lan)
    assert not [item for item in lan.sent if item.host == CAST and item.port != 9]
    cast = Repository(conn).get_device_by_mac(CAST_MAC)
    assert cast is not None and current_observations(conn, cast.id) == []


def test_one_failed_protocol_does_not_hide_the_others(
    conn: sqlite3.Connection, lan: FakeLan
) -> None:
    lan.broken = SSDP_GROUP
    report = scan(conn, lan)
    assert set(report.failed_sources) == {"ssdp", "wsd"} or report.failed_sources == ("ssdp",)
    assert report.identified == 2


def test_reused_address_belongs_to_its_current_owner(
    conn: sqlite3.Connection, lan: FakeLan
) -> None:
    scan(conn, lan)
    lan.neighbors[1] = Neighbor(CAST, "f4:f5:d8:99:99:99")
    lan.cast_name = "TV de la chambre"
    scan(conn, lan)
    owner = Repository(conn).get_device_by_mac("f4:f5:d8:99:99:99")
    assert owner is not None
    assert identity_summaries(conn)[owner.id]["friendly_name"] == "TV de la chambre"


def test_repeated_scan_keeps_one_copy_and_the_latest_name(
    conn: sqlite3.Connection, lan: FakeLan
) -> None:
    scan(conn, lan)
    count = conn.execute("SELECT COUNT(*) FROM network_identity_observations").fetchone()[0]
    scan(conn, lan)
    assert conn.execute("SELECT COUNT(*) FROM network_identity_observations").fetchone()[0] == count
    lan.cast_name = "Projecteur"
    scan(conn, lan)
    cast = Repository(conn).get_device_by_mac(CAST_MAC)
    assert cast is not None
    assert identity_summaries(conn, cast.id)[cast.id]["friendly_name"] == "Projecteur"


# Storage


def test_upgrade_keeps_existing_identity_rows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    connection = connect(tmp_path / "old.db")
    with monkeypatch.context() as patch:
        patch.setattr(migrations_module, "LATEST_VERSION", 5)
        patch.setattr(
            migrations_module,
            "MIGRATIONS",
            migrations_module.MIGRATIONS[:5],
        )
        assert migrate(connection) == 5
    now = datetime.now(UTC).isoformat()
    connection.execute(
        "INSERT INTO devices (id, mac, is_randomized_mac, status, first_seen, last_seen) "
        "VALUES (1, ?, 0, 'known', ?, ?)",
        (CAST_MAC, now, now),
    )
    connection.execute(
        "INSERT INTO network_identity_observations (device_id, matched_mac, matched_ip, field, "
        "source, endpoint, value, status, retrieved_at, stored_at) "
        "VALUES (1, ?, ?, 'hostname', 'dns_ptr', ?, 'tv.home', 'reported', ?, ?)",
        (CAST_MAC, CAST, BOX, now, now),
    )
    assert migrate(connection) == 6
    row = connection.execute("SELECT value, source FROM network_identity_observations").fetchone()
    assert tuple(row) == ("tv.home", "dns_ptr")
    approve(connection, "192.168.77.0/24", BOX_MAC)
    assert is_approved(connection, "192.168.77.0/24", BOX_MAC)
    connection.close()


def test_identity_rows_merge_sources_and_translate() -> None:
    def item(
        field: str, source: str, value: str | None, status: str = "reported"
    ) -> dict[str, Any]:
        return {
            "field": field,
            "source": source,
            "value": value,
            "status": status,
            "retrieved_at": "2026-12-30T14:00:00+00:00",
        }

    rows = identity_rows(
        [
            item("service", "mdns", "googlecast"),
            item("brand", "mdns", "Google"),
            item("brand", "ssdp", "GOOGLE"),
            item("brand", "wsd", "Google"),
            item("hostname", "dns_ptr", None, "timeout"),
        ]
    )
    assert [row.label for row in rows] == ["Marque", "Services"]
    assert len(rows[0].entries) == 1
    assert rows[0].entries[0].origin == "mDNS, UPnP et WS-Discovery"
    assert rows[1].entries[0].value == "Google Cast"


# Command


def command(tmp_path: Path, lan: FakeLan, *args: str, answer: bool = True) -> tuple[int, list[str]]:
    config = tmp_path / "config.toml"
    database = (tmp_path / "cli.db").as_posix()
    config.write_text(
        f'allowed_subnets = ["192.168.1.0/24"]\ndatabase_path = "{database}"\n', encoding="utf-8"
    )
    asked: list[str] = []

    def ask(prompt: str) -> bool:
        asked.append(prompt)
        return answer

    code = discover_cli.main(
        ["-c", str(config), *args], detect=lambda: NETWORK, ask=ask, probes=lan.probes()
    )
    return code, asked


def test_command_asks_once_then_lists_devices(
    tmp_path: Path, lan: FakeLan, capsys: pytest.CaptureFixture[str]
) -> None:
    assert command(tmp_path, lan, "--detect-only") == (0, [])
    assert command(tmp_path, lan, answer=False)[0] == 1
    assert lan.sent == []
    assert "nothing was sent" in capsys.readouterr().err
    code, asked = command(tmp_path, lan)
    output = capsys.readouterr().out
    assert code == 0 and len(asked) == 1
    assert "TV du salon" in output and "Google, Chromecast" in output
    assert 'allowed_subnets = ["192.168.77.0/24"]' in output
    assert command(tmp_path, lan) == (0, [])


# Dashboard


def hidden(text: str, name: str) -> str:
    match = re.search(rf'name="{name}" value="([^"]*)"', text)
    assert match is not None
    return match[1]


class Page:
    def __init__(self, tmp_path: Path, lan: FakeLan, *, token: bool = True) -> None:
        self.path = tmp_path / "web.db"
        connection = connect(self.path)
        migrate(connection)
        connection.close()
        settings = Settings.model_validate(
            {
                "allowed_subnets": ["192.168.1.0/24"],
                "database_path": str(self.path),
                "api": {"token": TOKEN if token else None},
            }
        )
        self.network: DetectedNetwork | None = NETWORK
        self.problem = "no private IPv4 network with a gateway is attached"
        self.client = TestClient(
            create_app(settings, network_detector=self.detect, scan_probes=lan.probes())
        )
        if token:
            page = self.client.get("/login").text
            self.client.post("/login", data={"csrf": hidden(page, "csrf"), "token": TOKEN})

    def detect(self) -> DetectedNetwork:
        if self.network is None:
            raise NetworkDetectionError(self.problem)
        return self.network

    def form(self, **changes: str) -> dict[str, str]:
        text = self.client.get("/scan").text
        return {
            "csrf": hidden(text, "csrf"),
            "network": hidden(text, "network"),
            "consent": "yes",
        } | changes

    def finish(self) -> str:
        deadline = monotonic() + 10
        while "data-running" in (text := self.client.get("/scan").text):
            assert monotonic() < deadline
            sleep(0.02)
        return str(text)


def test_opening_the_page_sends_nothing(tmp_path: Path, lan: FakeLan) -> None:
    text = Page(tmp_path, lan).client.get("/scan").text
    assert "192.168.77.0/24" in text and BOX_MAC in text
    assert 'name="consent" value="yes" required' in text
    assert lan.sent == []


def test_scan_from_the_dashboard(
    tmp_path: Path, lan: FakeLan, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(scan_dashboard, "COOLDOWN_SECONDS", 0.0)
    page = Page(tmp_path, lan)
    lan.gate.clear()
    form = page.form()
    assert page.client.post("/scan", data=form, follow_redirects=False).status_code == 303
    assert 'aria-current="step"' in page.client.get("/scan").text
    assert page.client.post("/scan", data=form).status_code == 429
    lan.gate.set()
    text = page.finish()
    assert "4 appareils trouvés" in text and 'type="checkbox"' not in text
    listing = page.client.get("/").text
    assert "TV du salon" in listing and "Google, Chromecast" in listing
    match = re.search(r'href="(/devices/\d+)">TV du salon', listing)
    assert match is not None
    detail = page.client.get(match[1]).text
    assert "Ce que l'appareil annonce" in detail and "selon mDNS" in detail
    assert "Télévision d'après ses annonces" in detail
    assert " selected" not in detail, "a suggestion is never preselected"
    assert page.client.post("/scan", data=page.form(), follow_redirects=False).status_code == 303
    page.finish()


@pytest.mark.parametrize(
    ("changes", "status"),
    [
        ({"csrf": "0" * 64}, 403),
        ({"network": "192.168.1.0/24|192.168.1.1|"}, 409),
        ({"consent": "known"}, 422),
    ],
)
def test_refused_requests_send_nothing(
    tmp_path: Path, lan: FakeLan, changes: dict[str, str], status: int
) -> None:
    page = Page(tmp_path, lan)
    assert page.client.post("/scan", data=page.form(**changes)).status_code == status
    assert lan.sent == []


def test_bearer_token_or_missing_token_cannot_start_a_scan(tmp_path: Path, lan: FakeLan) -> None:
    page = Page(tmp_path, lan)
    form = page.form()
    page.client.cookies.clear()
    headers = {"Authorization": f"Bearer {TOKEN}"}
    assert page.client.post("/scan", data=form, headers=headers).status_code == 403
    (tmp_path / "local").mkdir()
    local = Page(tmp_path / "local", lan, token=False)
    text = local.client.get("/scan").text
    assert "nettracker discover" in text and "<form" not in text
    assert local.client.post("/scan", data=form).status_code == 403
    assert lan.sent == []


def test_missing_network_and_vpn_are_explained(tmp_path: Path, lan: FakeLan) -> None:
    page = Page(tmp_path, lan)
    form = page.form()
    page.network = None
    assert "Aucun réseau privé" in page.client.get("/scan").text
    page.problem = "only a VPN or virtual network is active; connect to your LAN"
    assert "Seul un VPN est actif" in page.client.get("/scan").text
    assert page.client.post("/scan", data=form).status_code == 409


def test_failed_scan_is_reported_without_details(tmp_path: Path, lan: FakeLan) -> None:
    def broken(*_: object) -> list[Reply]:
        raise RuntimeError("secret internal detail")

    lan.exchange = broken  # type: ignore[method-assign,assignment]
    page = Page(tmp_path, lan)
    page.client.post("/scan", data=page.form())
    text = page.finish()
    assert "s'est interrompu" in text or "s&#39;est interrompu" in text
    assert "secret internal detail" not in text


def test_declared_values_are_escaped(tmp_path: Path, lan: FakeLan) -> None:
    lan.cast_name = "<script>x</script>"
    page = Page(tmp_path, lan)
    page.client.post("/scan", data=page.form())
    page.finish()
    listing = page.client.get("/").text
    assert "<script>x" not in listing and "&lt;script&gt;x" in listing
