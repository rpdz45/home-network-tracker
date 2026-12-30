"""Background measurements of the scanned network, with fake probes; no real packet."""

import re
from collections.abc import Callable
from contextlib import suppress
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Network
from pathlib import Path
from threading import Event
from time import monotonic, sleep

import pytest
import uvicorn
from fastapi.testclient import TestClient

from nettracker.cli import main
from nettracker.config import Settings
from nettracker.db import Repository, connect, migrate
from nettracker.db.monitoring import MonitoringRepository
from nettracker.db.network_identity import IdentityObservation, save_observations
from nettracker.discovery.autoscan import Probes
from nettracker.discovery.network import DetectedNetwork, NetworkDetectionError
from nettracker.discovery.passive import Neighbor
from nettracker.errors import DatabaseError
from nettracker.monitor.follow import NetworkFollower
from nettracker.monitor.ping import PingError, PingResult, probe_ping
from nettracker.web.app import create_app

LAN = IPv4Network("192.168.77.0/24")
PC, BOX, TV, PHONE = "192.168.77.10", "192.168.77.1", "192.168.77.20", "192.168.77.25"
MACS = {
    PC: "d8:bb:c1:10:20:30",
    BOX: "44:d4:53:aa:00:01",
    TV: "f4:f5:d8:01:02:03",
    PHONE: "a4:cf:12:01:02:07",
}
NETWORK = DetectedNetwork("eth0", PC, MACS[PC], BOX, MACS[BOX], LAN, LAN)
OTHER_BOX = "44:d4:53:aa:00:99"
UP, DOWN = PingResult(3, 3, 2.5), PingResult(3, 0, None)


class Lan:
    """A scanned network whose answers can be changed between two cycles."""

    def __init__(self, folder: Path) -> None:
        self.path = folder / "follow.db"
        self.network: DetectedNetwork | None = NETWORK
        self.answers: dict[str, PingResult | Exception] = {PC: UP, BOX: UP, TV: UP, PHONE: DOWN}
        self.neighbors = [Neighbor(ip, mac) for ip, mac in MACS.items() if ip != PC]
        self.asked: list[str] = []
        self.now = datetime.now(UTC)
        conn = connect(self.path)
        migrate(conn)
        conn.close()

    def settings(self, **monitor: object) -> Settings:
        return Settings.model_validate({"database_path": str(self.path), "monitor": monitor})

    def scan(self, macs: dict[str, str] | None = None, gateway: str = MACS[BOX]) -> None:
        self.now += timedelta(minutes=1)
        conn = connect(self.path)
        repo = Repository(conn)
        for ip, mac in (macs or MACS).items():
            device = repo.upsert_device(mac, seen_at=self.now)
            repo.add_sighting(device_id=device.id, ip=ip, online=True, seen_at=self.now)
            if mac == gateway:
                role = IdentityObservation("service", "local", ip, "gateway", self.now)
                save_observations(
                    conn,
                    device_id=device.id,
                    matched_mac=mac,
                    matched_ip=ip,
                    observations=(role,),
                    confirmed=True,
                    now=self.now,
                    observed_since=self.now,
                )
        conn.close()

    def detect(self) -> DetectedNetwork:
        if self.network is None:
            raise NetworkDetectionError("no network")
        return self.network

    def probe(self, ip: str, network: IPv4Network) -> PingResult:
        self.asked.append(ip)
        answer = self.answers[ip]
        if isinstance(answer, Exception):
            raise answer
        return answer

    def clock(self) -> datetime:
        self.now += timedelta(seconds=1)
        return self.now

    def follower(self, scope: tuple[IPv4Network, ...] = ()) -> NetworkFollower:
        return NetworkFollower(
            self.settings(),
            scope=scope,
            detect=self.detect,
            probe=self.probe,
            neighbors=lambda _: list(self.neighbors),
            clock=self.clock,
        )

    def saved(self) -> dict[str, int]:
        conn = connect(self.path)
        rows = conn.execute("SELECT ip, online FROM monitor_state").fetchall()
        conn.close()
        return {row[0]: row[1] for row in rows}


@pytest.fixture
def lan(tmp_path: Path) -> Lan:
    return Lan(tmp_path)


def wait_for(check: Callable[[], object]) -> None:
    deadline = monotonic() + 10
    while not check():
        assert monotonic() < deadline
        sleep(0.01)


def test_nothing_is_sent_before_a_scan(lan: Lan) -> None:
    assert lan.follower().measure().status == "unscanned"
    assert lan.asked == []


def test_every_scanned_device_is_measured(lan: Lan) -> None:
    lan.scan()
    state = lan.follower().measure()
    assert (state.status, state.measured, state.replied) == ("ok", 4, 3)
    assert lan.saved() == {PC: 1, BOX: 1, TV: 1, PHONE: 0}


def test_ignored_devices_are_left_alone(lan: Lan) -> None:
    lan.scan()
    conn = connect(lan.path)
    conn.execute("UPDATE devices SET status = 'ignored' WHERE mac = ?", (MACS[TV],))
    conn.close()
    lan.follower().measure()
    assert TV not in lan.asked and PHONE in lan.asked


def test_another_network_stays_silent_until_it_is_scanned(lan: Lan) -> None:
    lan.scan()
    lan.network = replace(NETWORK, gateway_mac=OTHER_BOX)
    follower = lan.follower()
    assert follower.measure().status == "unscanned"
    lan.network = replace(NETWORK, gateway_mac=None)
    assert follower.measure().status == "unscanned"
    assert lan.asked == []


def test_devices_of_the_previous_network_are_not_followed(lan: Lan) -> None:
    lan.scan()
    lan.scan({BOX: OTHER_BOX, TV: "00:11:22:33:44:55"}, gateway=OTHER_BOX)
    follower = lan.follower()
    assert follower.measure().status == "unscanned", "the last scan was on the other network"
    lan.network = replace(NETWORK, gateway_mac=OTHER_BOX)
    lan.neighbors = [Neighbor(BOX, OTHER_BOX), Neighbor(TV, "00:11:22:33:44:55")]
    assert follower.measure().measured == 2
    assert sorted(lan.asked) == [BOX, TV], "same addresses, but only the devices of this network"


def test_a_reused_address_is_not_attributed_to_the_old_device(lan: Lan) -> None:
    lan.scan()
    lan.neighbors = [Neighbor(BOX, MACS[BOX]), Neighbor(TV, "00:11:22:33:44:55")]
    lan.follower().measure()
    assert TV in lan.asked and TV not in lan.saved()


def test_a_cut_connection_does_not_mark_everyone_absent(lan: Lan) -> None:
    lan.scan()
    follower = lan.follower()
    follower.measure()
    lan.answers = {**dict.fromkeys(MACS, DOWN), PC: UP}
    assert follower.measure().status == "silent"
    lan.network = None
    assert follower.measure().status == "disconnected"
    assert lan.saved()[TV] == 1


def test_one_unusable_answer_does_not_lose_the_others(lan: Lan) -> None:
    lan.scan()
    lan.answers[TV] = PingError("unreadable")
    assert lan.follower().measure().measured == 3
    assert TV not in lan.saved()


def test_unexpected_failure_is_published(lan: Lan) -> None:
    lan.scan()
    lan.answers[TV] = RuntimeError("boom")
    assert lan.follower().measure().status == "failed"
    assert lan.saved() == {}


def test_configured_ranges_still_limit_the_measurements(lan: Lan) -> None:
    lan.scan()
    lan.follower((IPv4Network("192.168.77.0/28"),)).measure()
    assert sorted(lan.asked) == [BOX, PC]


def test_thread_measures_pauses_and_stops(lan: Lan) -> None:
    lan.scan()
    follower = lan.follower()
    follower.pause(True)
    follower.start()
    assert follower.measure().paused and lan.asked == []
    follower.pause(False)
    wait_for(lambda: follower.state.status == "ok")
    follower.stop()
    assert len(lan.asked) == 4, "one cycle, then it waits for the interval"


# Windows messages, as ping.exe writes them in a French console


def french(text: str) -> str:
    return text.encode("cp850").decode("utf-8", "replace")


@pytest.mark.parametrize(
    ("text", "code"),
    [
        ("Délai d'attente de la demande dépassé.", 1),
        ("Réponse de 192.168.77.10 : Impossible de joindre l'hôte de destination.", 0),
        ("Réponse de 192.168.77.10 : Impossible de joindre l'hôte de destination.", 1),
        ("Reply from 192.168.77.10: Destination host unreachable.", 0),
    ],
)
def test_windows_no_reply_is_understood(text: str, code: int) -> None:
    import subprocess

    done = subprocess.CompletedProcess(["ping"], code, french(text), "")
    result = probe_ping(
        TV, [LAN], enabled=True, packets=1, runner=lambda *_: done, system="Windows"
    )
    assert not result.online


@pytest.mark.parametrize("grace", [0.1, 6.0, float("nan")])
def test_grace_is_bounded(grace: float) -> None:
    with pytest.raises(ValueError, match="grace"):
        probe_ping(TV, [LAN], enabled=True, grace=grace)


# Dashboard and command


def client(lan: Lan, follower: NetworkFollower) -> TestClient:
    quiet = Probes(
        exchange=lambda *_: [],
        neighbors=lambda _: list(lan.neighbors),
        fetch=lambda _: None,
        ptr_lookup=lambda *_: (),
        local_name=lambda: "PC-TEST",
        sweep_waits=(0.0, 0.0),
        answer_wait=0.0,
    )
    app = create_app(
        lan.settings(), network_detector=lan.detect, scan_probes=quiet, follower=follower
    )
    return TestClient(app, base_url="http://127.0.0.1")


def token(text: str) -> str:
    match = re.search(r'name="csrf" value="([0-9a-f]+)"', text)
    assert match is not None
    return match[1]


def test_scan_from_the_dashboard_fills_the_measurements(lan: Lan) -> None:
    page = client(lan, lan.follower())
    assert "Lancez un scan" not in page.get("/").text, "no verdict before the first cycle"
    assert lan.asked == []
    lan.now = datetime.now(UTC) + timedelta(seconds=5)
    page.post("/scan", data={"csrf": token(page.get("/scan").text)})
    wait_for(lambda: "data-running" not in page.get("/scan").text)
    assert "3 répondent au ping" in page.get("/scan").text
    text = page.get("/").text
    assert "Suivi : 3 sur 4 répondent au ping" in text
    assert "2,5 ms" in text and "Pas encore mesuré" not in text


def test_pause_needs_a_valid_form(lan: Lan) -> None:
    follower = lan.follower()
    page = client(lan, follower)
    csrf = token(page.get("/scan").text)
    bad = page.post("/scan/suivi", data={"csrf": "0" * 64, "action": "pause"})
    assert bad.status_code == 403 and not follower.state.paused
    assert page.post("/scan/suivi", data={"csrf": csrf, "action": "stop"}).status_code == 422
    assert (
        "Reprendre le suivi"
        in page.post("/scan/suivi", data={"csrf": csrf, "action": "pause"}).text
    )
    assert "Suivi en pause" in page.get("/").text
    page.post("/scan/suivi", data={"csrf": csrf, "action": "resume"})
    assert not follower.state.paused


@pytest.mark.parametrize("enabled", [True, False])
def test_serve_starts_and_stops_the_follower(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, enabled: bool
) -> None:
    monkeypatch.chdir(tmp_path)
    for name in ("NETTRACKER_CONFIG", "NETTRACKER_API_TOKEN", "NETTRACKER_DATABASE_PATH"):
        monkeypatch.delenv(name, raising=False)
    Path("config.toml").write_text(
        'allowed_subnets = ["192.168.77.0/24"]\n[monitor]\n'
        f"follow_network = {str(enabled).lower()}\n",
        encoding="utf-8",
    )
    assert main(["init-db"]) == 0
    started, stopped = Event(), Event()
    monkeypatch.setattr(NetworkFollower, "start", lambda self: started.set())
    monkeypatch.setattr(NetworkFollower, "stop", lambda self: stopped.set())
    monkeypatch.setattr(uvicorn, "run", lambda *_, **__: None)
    assert main(["serve"]) == 0
    assert started.is_set() is enabled and stopped.is_set() is enabled


def test_bulk_targets_agree_with_the_single_lookup(lan: Lan) -> None:
    lan.scan()
    lan.scan({TV: "00:11:22:33:44:55", BOX: MACS[BOX]})
    conn = connect(lan.path)
    repo = MonitoringRepository(conn)
    conn.execute("UPDATE devices SET status = 'ignored' WHERE mac = ?", (MACS[PHONE],))
    single = {}
    for device in repo.list_devices():
        with suppress(DatabaseError):
            single[device.id] = repo.target(device.id)
    assert repo.targets() == single
    assert sorted(target.ip for target in single.values()) == [BOX, PC, TV]
    conn.close()
