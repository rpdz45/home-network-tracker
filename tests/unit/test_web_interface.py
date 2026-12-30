"""Static assets, strict CSP, HTML errors and the 24-hour strips; no network."""

import re
import sqlite3
from contextlib import closing
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from nettracker.config import Settings
from nettracker.db import Repository, connect, migrate
from nettracker.db.network_identity import local_roles
from nettracker.errors import DatabaseError
from nettracker.web.app import create_app
from nettracker.web.assets import STATIC_DIR
from nettracker.web.timeseries import load_strips

NOW = datetime(2026, 10, 23, 12, 0, tzinfo=UTC)
CREDENTIAL = "correct-horse-battery-staple"
PAGES = ("/", "/devices/1", "/events", "/routers", "/routers/livebox", "/identification/fing")
TEMPLATES = STATIC_DIR.parent / "templates"


def add_ping(conn: sqlite3.Connection, device_id: int, moment: datetime, online: bool) -> None:
    stamp = moment.isoformat(timespec="microseconds")
    conn.execute(
        "INSERT INTO sightings (device_id, ip, online, seen_at, source) "
        "VALUES (?, '192.168.1.20', ?, ?, 'ping')",
        (device_id, int(online), stamp),
    )


def make_client(tmp_path: Path, credential: str | None = None) -> TestClient:
    settings = Settings.model_validate(
        {
            "allowed_subnets": ["192.168.1.0/24"],
            "database_path": str(tmp_path / "interface.db"),
            "api": {"token": credential, "require_login": True} if credential else {},
        }
    )
    with closing(connect(settings.database_path)) as conn:
        migrate(conn)
        repo = Repository(conn)
        for index in (1, 2):
            repo.upsert_device(f"aa:bb:cc:dd:ee:0{index}", seen_at=NOW, hostname=f"host-{index}")
        for minutes, online in ((5, True), (10, False), (20, True), (40, False)):
            add_ping(conn, 1, NOW - timedelta(minutes=minutes), online)
    return TestClient(create_app(settings, clock=lambda: NOW), base_url="http://127.0.0.1")


@pytest.mark.parametrize(
    ("name", "media_type"),
    [
        ("app.css", "text/css"),
        ("app.js", "text/javascript"),
        ("favicon.svg", "image/svg+xml"),
        ("fonts/hanken-grotesk.woff2", "font/woff2"),
        ("fonts/geist-mono.woff2", "font/woff2"),
    ],
)
def test_assets_are_public_typed_and_revalidated(
    tmp_path: Path, name: str, media_type: str
) -> None:
    response = make_client(tmp_path, CREDENTIAL).get(f"/static/{name}")
    assert response.status_code == 200
    assert response.headers["content-type"].split(";")[0] == media_type
    assert response.headers["cache-control"] == "no-cache"
    assert response.headers["x-content-type-options"] == "nosniff"


def test_static_mount_does_not_expose_other_files(tmp_path: Path) -> None:
    client = make_client(tmp_path)
    assert client.get("/static/").status_code == 404
    assert client.get("/static/%2e%2e/app.py").status_code == 404


@pytest.mark.parametrize("path", PAGES)
def test_pages_use_only_packaged_assets(tmp_path: Path, path: str) -> None:
    response = make_client(tmp_path).get(path)
    assert response.status_code == 200
    policy = response.headers["content-security-policy"]
    assert "script-src 'self'" in policy
    assert "unsafe" not in policy
    assert response.headers["referrer-policy"] == "same-origin"
    assert response.headers["cache-control"] == "no-store"
    for url in re.findall(r'<(?:script|link|img)[^>]+(?:src|href)="([^"]+)"', response.text):
        assert url.startswith("/static/")
        assert (STATIC_DIR / url.removeprefix("/static/")).is_file()


def test_templates_have_no_inline_code_blocked_by_the_policy() -> None:
    for template in TEMPLATES.glob("*.html"):
        text = template.read_text(encoding="utf-8")
        assert not re.search(r"\sstyle=|<style|\son[a-z]+=|<script(?![^>]*\ssrc=)", text), template


def test_stylesheet_and_script_never_leave_the_dashboard() -> None:
    for name in ("app.css", "app.js"):
        assert not re.search(r"https?://", (STATIC_DIR / name).read_text(encoding="utf-8"))


def test_errors_are_pages_for_browsers_and_json_for_clients(tmp_path: Path) -> None:
    client = make_client(tmp_path)
    page = client.get("/devices/999", headers={"accept": "text/html"})
    assert page.status_code == 404
    assert "<h1>Page introuvable</h1>" in page.text
    assert "Revenir aux appareils" in page.text
    assert client.get("/devices/999", headers={"accept": "application/json"}).json()["detail"]


def test_failed_login_shows_the_form_again(tmp_path: Path) -> None:
    client = make_client(tmp_path, CREDENTIAL)
    match = re.search(r'name="csrf" value="([a-f0-9]+)"', client.get("/login").text)
    assert match is not None
    response = client.post("/login", data={"csrf": match[1], "token": "wrong-token"})
    assert response.status_code == 401
    assert "Jeton invalide." in response.text
    assert "wrong-token" not in response.text
    assert f'value="{match[1]}"' in response.text


def test_list_draws_one_strip_per_measured_device(tmp_path: Path) -> None:
    text = make_client(tmp_path).get("/").text
    assert text.count('class="lane"') == 1
    assert "2 réponses sur 4 mesures en 24 heures" in text
    # Oldest to newest: no reply, one reply, then replies and failures together.
    codes = re.search(r'data-codes="([^"]+)"', text)
    assert codes is not None
    assert codes[1] == "-" * 93 + "01m"


def test_strips_ignore_discovery_and_older_pings(tmp_path: Path) -> None:
    with closing(connect(tmp_path / "strips.db")) as conn:
        migrate(conn)
        repo = Repository(conn)
        device = repo.upsert_device("aa:bb:cc:dd:ee:01", seen_at=NOW)
        repo.add_sighting(device_id=device.id, ip="192.168.1.20", online=True, seen_at=NOW)
        for moment in (NOW - timedelta(days=1, seconds=1), NOW):
            add_ping(conn, device.id, moment, True)
        strips = load_strips(conn, NOW, 500)
        assert strips.by_device == {}
        assert strips.minutes == 15
        with pytest.raises(ValueError, match="timezone"):
            load_strips(conn, NOW.replace(tzinfo=None), 500)
        conn.execute("DROP TABLE sightings")
        with pytest.raises(DatabaseError):
            load_strips(conn, NOW, 500)


def add_role(conn: sqlite3.Connection, device_id: int, role: str, source: str = "local") -> None:
    conn.execute(
        "INSERT INTO network_identity_observations "
        "(device_id, matched_mac, matched_ip, field, source, endpoint, value, status, "
        "retrieved_at, stored_at) SELECT id, mac, ?, 'service', ?, ?, ?, 'reported', ?, ? "
        "FROM devices WHERE id = ?",
        (
            f"192.168.1.{device_id}",
            source,
            f"192.168.1.{device_id}",
            role,
            NOW.isoformat(),
            NOW.isoformat(),
            device_id,
        ),
    )


def test_map_knows_the_gateway_and_this_computer_only_from_local_evidence(tmp_path: Path) -> None:
    client = make_client(tmp_path)
    with closing(connect(tmp_path / "interface.db")) as conn, conn:
        repo = Repository(conn)
        for index in (1, 2):
            repo.add_sighting(device_id=index, ip=f"192.168.1.{index}", online=True, seen_at=NOW)
        assert local_roles(conn) == {}
        # A device cannot claim to be the gateway: only the routing table decides.
        add_role(conn, 2, "gateway", source="mdns")
        assert local_roles(conn) == {}
        add_role(conn, 1, "gateway")
        add_role(conn, 2, "this-computer")
        assert local_roles(conn) == {1: "gateway", 2: "this-computer"}
    text = client.get("/").text
    assert re.search(r'<tr data-id="1" data-type="none" data-role="gateway"', text)
    assert re.search(r'<tr data-id="2" data-type="none" data-role="this-computer"', text)
    assert "Ils ne montrent ni les câbles, ni les répéteurs." in text
    with closing(connect(tmp_path / "interface.db")) as conn, conn:
        # The role belongs to an address: it does not follow a device that moved.
        later = NOW + timedelta(minutes=1)
        Repository(conn).add_sighting(device_id=1, ip="192.168.1.9", online=True, seen_at=later)
        assert local_roles(conn) == {2: "this-computer"}
        conn.execute("DROP TABLE network_identity_observations")
        with pytest.raises(DatabaseError):
            local_roles(conn)


def test_list_stays_the_default_and_the_map_starts_hidden(tmp_path: Path) -> None:
    text = make_client(tmp_path).get("/?vue=carte").text
    assert '<table class="devices">' in text
    assert re.search(r"<div class=\"map\" data-map [^>]*hidden>", text)
