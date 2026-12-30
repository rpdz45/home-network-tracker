"""Upgrade a database in place, keeping a copy of the previous one next to it."""

import sqlite3
from datetime import UTC, datetime
from pathlib import Path

from nettracker.db.connection import connect
from nettracker.db.migrations import LATEST_VERSION, current_version, migrate
from nettracker.errors import DatabaseError


def upgrade_database(path: Path) -> Path | None:
    """Create or upgrade the schema; return the backup made before an upgrade, if any.

    A database that cannot be copied is not migrated.
    """
    conn = connect(path)
    try:
        version = current_version(conn)
        backup = _backup(conn, path, version) if 0 < version < LATEST_VERSION else None
        migrate(conn)
        return backup
    finally:
        conn.close()


def _backup(conn: sqlite3.Connection, path: Path, version: int) -> Path:
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%S%f")
    target = path.with_name(f"{path.name}.v{version}-{stamp}.bak")
    try:
        copy = sqlite3.connect(target)
        try:
            conn.backup(copy)
        finally:
            copy.close()
    except sqlite3.Error as exc:
        target.unlink(missing_ok=True)
        raise DatabaseError(f"backup failed, database left unchanged: {exc}") from exc
    return target
