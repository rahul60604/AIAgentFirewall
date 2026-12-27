"""Storage boundary.

``Storage`` is the ONLY interface the firewall (agent, policy, approvals,
gateway, API) uses to persist anything. ``InMemoryStorage`` is used by tests; the
running app uses ``SqliteStorage`` (``backend/database.py``).

Data shapes are plain ``dict``s (JSON-serialisable) so they map 1:1 to table
rows. Approval record keys:

    id, tool, arguments(JSON), user_id, action_hash, status, risk_score, reason,
    created_at, expires_at, decided_by, decided_at, used_at,
    signature, grant_signature

Log entry keys:
    id(int, assigned by storage), timestamp, event, user_id, tool, decision,
    risk_score, reason, details(JSON)

IMPORTANT semantic requirement: ``compare_and_update_approval`` must be
atomic (in SQL: ``UPDATE approvals SET ... WHERE id=? AND status=?`` and check
the affected row count). Single-use approvals depend on it.
"""
from __future__ import annotations

import copy
import threading
from abc import ABC, abstractmethod
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple


class Storage(ABC):
    # ---------------------------------------------------------------- logs
    @abstractmethod
    def add_log(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        """Append a log entry; assign and return it with an integer ``id``."""

    @abstractmethod
    def list_logs(self, limit: int = 100, offset: int = 0) -> List[Dict[str, Any]]:
        """Return log entries, newest first."""

    @abstractmethod
    def count_logs(self) -> List[Tuple[str, Optional[str], int]]:
        """Return (event, decision, count) over the WHOLE audit log."""

    # ----------------------------------------------------------- approvals
    @abstractmethod
    def save_approval(self, record: Dict[str, Any]) -> None:
        """Insert (or fully replace) an approval record keyed by ``record['id']``."""

    @abstractmethod
    def get_approval(self, approval_id: str) -> Optional[Dict[str, Any]]:
        """Return a copy of the record or ``None``."""

    @abstractmethod
    def list_approvals(self, status: Optional[str] = None) -> List[Dict[str, Any]]:
        """Return approvals (newest first), optionally filtered by status."""

    @abstractmethod
    def compare_and_update_approval(self, approval_id: str, expected_status: str,
                                    updates: Dict[str, Any]) -> bool:
        """ATOMICALLY apply ``updates`` iff current status == expected_status.

        Returns True when the update was applied, False otherwise.
        """

    # --------------------------------------------------------------- admin
    @abstractmethod
    def reset(self) -> None:
        """Delete everything (used by tests / demo reset)."""


class InMemoryStorage(Storage):
    """Thread-safe, non-persistent storage."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._logs: List[Dict[str, Any]] = []
        self._approvals: Dict[str, Dict[str, Any]] = {}
        self._next_log_id = 1

    def add_log(self, entry: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            row = copy.deepcopy(entry)
            row["id"] = self._next_log_id
            self._next_log_id += 1
            self._logs.append(row)
            return copy.deepcopy(row)

    def list_logs(self, limit: int = 100, offset: int = 0) -> List[Dict[str, Any]]:
        with self._lock:
            rows = list(reversed(self._logs))
            return copy.deepcopy(rows[offset: offset + limit])

    def count_logs(self) -> List[Tuple[str, Optional[str], int]]:
        with self._lock:
            counts = Counter((r.get("event"), r.get("decision")) for r in self._logs)
        return [(e, d, n) for (e, d), n in counts.items()]

    def save_approval(self, record: Dict[str, Any]) -> None:
        with self._lock:
            self._approvals[record["id"]] = copy.deepcopy(record)

    def get_approval(self, approval_id: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            rec = self._approvals.get(approval_id)
            return copy.deepcopy(rec) if rec else None

    def list_approvals(self, status: Optional[str] = None) -> List[Dict[str, Any]]:
        with self._lock:
            rows = [r for r in self._approvals.values()
                    if status is None or r["status"] == status]
            rows.sort(key=lambda r: r["created_at"], reverse=True)
            return copy.deepcopy(rows)

    def compare_and_update_approval(self, approval_id: str, expected_status: str,
                                    updates: Dict[str, Any]) -> bool:
        with self._lock:
            rec = self._approvals.get(approval_id)
            if rec is None or rec["status"] != expected_status:
                return False
            rec.update(copy.deepcopy(updates))
            return True

    def reset(self) -> None:
        with self._lock:
            self._logs.clear()
            self._approvals.clear()
            self._next_log_id = 1
