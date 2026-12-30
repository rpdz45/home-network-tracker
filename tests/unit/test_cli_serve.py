"""Tests for the serve command (the web server itself is replaced)."""

from pathlib import Path

import pytest
import uvicorn
from fastapi import FastAPI

from nettracker.cli import main
from nettracker.db import LATEST_VERSION, connect, migrations
from nettracker.monitor.follow import NetworkFollower

BASE = 'allowed_subnets = ["192.168.1.0/24"]\ndatabase_path = "serve-test.db"\n'


@pytest.fixture(autouse=True)
def isolated_cwd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(NetworkFollower, "start", lambda self: None)
    for name in ("NETTRACKER_CONFIG", "NETTRACKER_API_TOKEN", "NETTRACKER_DATABASE_PATH"):
        monkeypatch.delenv(name, raising=False)
    return tmp_path


def write_config(directory: Path, text: str) -> None:
    (directory / "config.toml").write_text(text, encoding="utf-8")


def test_serve_starts_the_dashboard_on_the_configured_address(
    isolated_cwd: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    write_config(isolated_cwd, BASE + "\n[api]\nport = 9191\n")
    assert main(["init-db"]) == 0
    calls: list[tuple[object, dict[str, object]]] = []

    def fake_run(app: object, **options: object) -> None:
        calls.append((app, options))

    monkeypatch.setattr(uvicorn, "run", fake_run)
    assert main(["serve"]) == 0
    app, options = calls[0]
    assert isinstance(app, FastAPI)
    assert options["host"] == "127.0.0.1"
    assert options["port"] == 9191


def test_serve_refuses_to_start_without_a_database(
    isolated_cwd: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    write_config(isolated_cwd, BASE)
    calls: list[object] = []
    monkeypatch.setattr(uvicorn, "run", lambda *args, **kwargs: calls.append(args))
    assert main(["serve"]) == 1
    assert "init-db" in capsys.readouterr().err
    assert calls == []


def test_serve_refuses_a_lan_address_without_a_token(
    isolated_cwd: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    write_config(isolated_cwd, BASE + '\n[api]\nhost = "192.168.1.5"\n')
    assert main(["serve"]) == 1
    assert "api.token" in capsys.readouterr().err


def old_database(path: Path, version: int) -> None:
    conn = connect(path)
    migrations.current_version(conn)
    for target in range(1, version + 1):
        migrations._apply(conn, target, migrations.MIGRATIONS[target - 1])
    conn.execute(
        "INSERT INTO devices (mac, status, first_seen, last_seen) "
        "VALUES ('00:11:22:33:44:55', 'known', '2026-01-01', '2026-01-01')"
    )
    conn.close()


def recorded(path: Path) -> tuple[int, int]:
    conn = connect(path)
    devices = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
    version = migrations.current_version(conn)
    conn.close()
    return version, devices


@pytest.mark.parametrize("version", range(1, LATEST_VERSION))
@pytest.mark.parametrize("command", ["serve", "init-db"])
def test_an_old_database_is_copied_then_upgraded(
    isolated_cwd: Path, monkeypatch: pytest.MonkeyPatch, version: int, command: str
) -> None:
    write_config(isolated_cwd, BASE)
    database = isolated_cwd / "serve-test.db"
    old_database(database, version)
    monkeypatch.setattr(uvicorn, "run", lambda *args, **kwargs: None)
    assert main([command]) == 0
    assert recorded(database) == (LATEST_VERSION, 1)
    (backup,) = isolated_cwd.glob("*.bak")
    assert recorded(backup) == (version, 1)
    assert main([command]) == 0
    assert len(list(isolated_cwd.glob("*.bak"))) == 1, "nothing to upgrade, nothing to copy"


def test_a_failed_copy_leaves_the_database_unchanged(
    isolated_cwd: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    write_config(isolated_cwd, BASE)
    database = isolated_cwd / "serve-test.db"
    old_database(database, 3)
    monkeypatch.setattr(
        "nettracker.db.upgrade.Path.with_name", lambda self, name: isolated_cwd / "no" / name
    )
    calls: list[object] = []
    monkeypatch.setattr(uvicorn, "run", lambda *args, **kwargs: calls.append(args))
    assert main(["serve"]) == 1
    assert "backup failed" in capsys.readouterr().err
    assert recorded(database) == (3, 1) and calls == []


def test_a_newer_database_is_refused_before_starting(
    isolated_cwd: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    write_config(isolated_cwd, BASE)
    assert main(["init-db"]) == 0
    conn = connect(isolated_cwd / "serve-test.db")
    conn.execute("INSERT INTO schema_version (version) VALUES (?)", (LATEST_VERSION + 1,))
    conn.close()
    calls: list[object] = []
    monkeypatch.setattr(uvicorn, "run", lambda *args, **kwargs: calls.append(args))
    assert main(["serve"]) == 1
    assert "newer" in capsys.readouterr().err and calls == []
