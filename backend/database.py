"""SQLite storage for the AI Agent Firewall (Member 3: database).

Two tables:
  logs      - audit trail of everything the firewall did
  approvals - sensitive actions that need a human yes/no
"""
from __future__ import annotations

import json
import os
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Tuple

from backend.storage import Storage

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "nexus.db"


class StorageError(RuntimeError):
    """The database could not be read or written. Callers must fail closed."""

SCHEMA = """
CREATE TABLE IF NOT EXISTS logs (
    id          INTEGER PRIMARY KEY,
    timestamp   REAL,
    event       TEXT,
    user_id     TEXT,
    tool        TEXT,
    decision    TEXT,
    risk_score  INTEGER,
    reason      TEXT,
    details     TEXT              -- JSON
);

CREATE TABLE IF NOT EXISTS approvals (
    id              TEXT PRIMARY KEY,
    tool            TEXT,
    arguments       TEXT,         -- JSON
    user_id         TEXT,
    action_hash     TEXT,
    status          TEXT,         -- pending/approved/rejected/expired/used
    risk_score      INTEGER,
    reason          TEXT,
    created_at      REAL,
    expires_at      REAL,
    decided_by      TEXT,
    decided_at      REAL,
    used_at         REAL,
    signature       TEXT,
    grant_signature TEXT
);
"""

LOG_COLUMNS = ("timestamp", "event", "user_id", "tool", "decision",
               "risk_score", "reason", "details")

APPROVAL_COLUMNS = ("id", "tool", "arguments", "user_id", "action_hash", "status",
                    "risk_score", "reason", "created_at", "expires_at", "decided_by",
                    "decided_at", "used_at", "signature", "grant_signature")


def _to_db(column: str, value: Any) -> Any:
    """SQLite cannot store dicts, so turn them into JSON text."""
    if column in ("arguments", "details") and value is not None:
        return json.dumps(value)
    return value


def _from_db(row: sqlite3.Row) -> Dict[str, Any]:
    """Turn a database row back into a normal Python dict."""
    data = dict(row)
    for column in ("arguments", "details"):
        if data.get(column) is not None:
            try:
                data[column] = json.loads(data[column])
            except (ValueError, TypeError) as exc:
                raise StorageError(f"corrupt {column} data in the database") from exc
    return data


class SqliteStorage(Storage):
    def __init__(self, path: Optional[str] = None) -> None:
        self.path = str(path or os.environ.get("NEXUS_DB_PATH") or DEFAULT_DB_PATH)
        with self._connect() as db:
            db.executescript(SCHEMA)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        """Open a connection, save (commit) on success, always close."""
        try:
            db = sqlite3.connect(self.path, timeout=10)
            db.row_factory = sqlite3.Row
            try:
                with db:
                    yield db
            finally:
                db.close()
        except sqlite3.Error as exc:
            raise StorageError(f"database error: {exc}") from exc

    # ---------------------------------------------------------------- logs
    def add_log(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        values = [_to_db(c, entry.get(c)) for c in LOG_COLUMNS]
        marks = ", ".join("?" for _ in LOG_COLUMNS)
        with self._connect() as db:
            cursor = db.execute(
                f"INSERT INTO logs ({', '.join(LOG_COLUMNS)}) VALUES ({marks})", values)
        return {**entry, "id": cursor.lastrowid}

    def list_logs(self, limit: int = 100, offset: int = 0) -> List[Dict[str, Any]]:
        with self._connect() as db:
            rows = db.execute("SELECT * FROM logs ORDER BY id DESC LIMIT ? OFFSET ?",
                              (limit, offset)).fetchall()
        return [_from_db(r) for r in rows]

    def count_logs(self) -> List[Tuple[str, Optional[str], int]]:
        with self._connect() as db:
            rows = db.execute("SELECT event, decision, COUNT(*) FROM logs "
                              "GROUP BY event, decision").fetchall()
        return [(r[0], r[1], r[2]) for r in rows]

    # ----------------------------------------------------------- approvals
    def save_approval(self, record: Dict[str, Any]) -> None:
        values = [_to_db(c, record.get(c)) for c in APPROVAL_COLUMNS]
        marks = ", ".join("?" for _ in APPROVAL_COLUMNS)
        updates = ", ".join(f"{c}=excluded.{c}" for c in APPROVAL_COLUMNS[1:])
        with self._connect() as db:
            db.execute(f"INSERT INTO approvals ({', '.join(APPROVAL_COLUMNS)}) "
                       f"VALUES ({marks}) ON CONFLICT(id) DO UPDATE SET {updates}", values)

    def get_approval(self, approval_id: str) -> Optional[Dict[str, Any]]:
        with self._connect() as db:
            row = db.execute("SELECT * FROM approvals WHERE id = ?",
                             (approval_id,)).fetchone()
        return _from_db(row) if row else None

    def list_approvals(self, status: Optional[str] = None) -> List[Dict[str, Any]]:
        query, params = "SELECT * FROM approvals", ()
        if status is not None:
            query, params = query + " WHERE status = ?", (status,)
        with self._connect() as db:
            rows = db.execute(query + " ORDER BY created_at DESC, rowid", params).fetchall()
        return [_from_db(r) for r in rows]

    def compare_and_update_approval(self, approval_id: str, expected_status: str,
                                    updates: Dict[str, Any]) -> bool:
        # Column names go into the SQL text, so only allow known ones.
        unknown = set(updates) - set(APPROVAL_COLUMNS)
        if unknown:
            raise ValueError(f"unknown columns: {unknown}")
        columns = list(updates) or ["status"]
        values = ([_to_db(c, updates[c]) for c in updates] if updates
                  else [expected_status])
        sets = ", ".join(f"{c} = ?" for c in columns)
        # Check and update in ONE statement, so an approval can't be used twice.
        with self._connect() as db:
            cursor = db.execute(f"UPDATE approvals SET {sets} WHERE id = ? AND status = ?",
                                (*values, approval_id, expected_status))
        return cursor.rowcount == 1

    # --------------------------------------------------------------- admin
    def reset(self) -> None:
        with self._connect() as db:
            db.execute("DELETE FROM logs")
            db.execute("DELETE FROM approvals")
