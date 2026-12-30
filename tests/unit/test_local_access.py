"""The dashboard opens without a login on this computer, and only there."""

import re
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from nettracker.config import Settings
from nettracker.db import Repository, connect, migrate
from nettracker.web.app import create_app

TOKEN = "synthetic-local-access-token"  # noqa: S105
LOCAL = "http://127.0.0.1:8080"


def client(
    tmp_path: Path, api: dict[str, object] | None = None, base_url: str = LOCAL
) -> TestClient:
    path = tmp_path / "local.db"
    conn = connect(path)
    migrate(conn)
    Repository(conn).upsert_device("aa:bb:cc:dd:ee:01", seen_at=datetime.now(UTC), hostname="phone")
    conn.close()
    settings = Settings.model_validate({"database_path": str(path), "api": api or {}})
    return TestClient(create_app(settings), base_url=base_url)


def edit_form(browser: TestClient) -> dict[str, str]:
    match = re.search(r'name="csrf" value="([^"]+)"', browser.get("/devices/1").text)
    assert match is not None
    return {"csrf": match[1], "alias": "Mon téléphone", "device_type": "phone"}


@pytest.mark.parametrize("api", [{}, {"token": TOKEN}], ids=["no token", "token left in .env"])
def test_every_page_opens_and_edits_without_login(tmp_path: Path, api: dict[str, object]) -> None:
    browser = client(tmp_path, api)
    for path in ("/", "/scan", "/events", "/routers", "/routers/setup", "/devices/1"):
        page = browser.get(path, follow_redirects=False)
        assert page.status_code == 200, path
        assert "Se déconnecter" not in page.text and "jeton" not in page.text.lower(), path
    assert browser.get("/login", follow_redirects=False).headers["location"] == "/"
    saved = browser.post("/devices/1/edit", data=edit_form(browser))
    assert saved.status_code == 200 and "Mon téléphone" in saved.text


@pytest.mark.parametrize("host", ["127.0.0.1:8080", "localhost:8080", "[::1]:8080", "127.0.0.1"])
def test_names_of_this_computer_are_accepted(tmp_path: Path, host: str) -> None:
    assert client(tmp_path).get("/", headers={"Host": host}).status_code == 200


@pytest.mark.parametrize(
    "host",
    ["attacker.example", "attacker.example:8080", "127.0.0.1.attacker.example", "192.168.1.5", "["],
)
def test_a_foreign_domain_pointed_at_this_computer_is_refused(tmp_path: Path, host: str) -> None:
    browser = client(tmp_path)
    form = edit_form(browser)
    page = browser.get("/", headers={"Host": host})
    assert page.status_code == 400 and "phone" not in page.text
    assert browser.post("/devices/1/edit", data=form, headers={"Host": host}).status_code == 400
    assert browser.post("/scan", data=form, headers={"Host": host}).status_code == 400


@pytest.mark.parametrize(
    "headers",
    [
        {"Origin": "https://attacker.example"},
        {"Origin": "http://127.0.0.1:3000"},
        {"Origin": "null"},
        {"Sec-Fetch-Site": "cross-site"},
    ],
)
def test_another_site_cannot_submit_forms(tmp_path: Path, headers: dict[str, str]) -> None:
    browser = client(tmp_path)
    assert (
        browser.post("/devices/1/edit", data=edit_form(browser), headers=headers).status_code == 403
    )
    assert browser.post("/scan", data={"csrf": "0" * 64}, headers=headers).status_code == 403


def test_a_guessed_form_secret_is_refused(tmp_path: Path) -> None:
    browser = client(tmp_path)
    form = edit_form(browser) | {"csrf": "0" * 64}
    assert browser.post("/devices/1/edit", data=form).status_code == 403


@pytest.mark.parametrize(
    "api",
    [{"host": "192.168.1.5", "token": TOKEN}, {"token": TOKEN, "require_login": True}],
    ids=["exposed", "behind a proxy"],
)
def test_login_remains_when_other_machines_can_connect(
    tmp_path: Path, api: dict[str, object]
) -> None:
    browser = client(tmp_path, api, "http://192.168.1.5:8080")
    page = browser.get("/", follow_redirects=False)
    assert page.status_code == 303 and page.headers["location"] == "/login"
    assert "Jeton d'accès" in browser.get("/login").text


@pytest.mark.parametrize("api", [{"host": "192.168.1.5"}, {"require_login": True}])
def test_login_without_a_token_is_a_configuration_error(api: dict[str, object]) -> None:
    with pytest.raises(ValueError, match="token is required"):
        Settings.model_validate({"api": api})
