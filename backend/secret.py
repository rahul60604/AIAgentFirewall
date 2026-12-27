"""Approval signing key that survives restarts.

Approvals are now stored in SQLite, so a random per-process key would make every
pending approval fail its integrity check after a restart.
"""
from __future__ import annotations

import os
import secrets
import time
from pathlib import Path


def load_or_create_secret(db_path: str) -> bytes:
    """``NEXUS_APPROVAL_SECRET`` if set, otherwise a key file next to the database."""
    env = os.environ.get("NEXUS_APPROVAL_SECRET")
    if env:
        return env.encode("utf-8")
    path = Path(str(db_path) + ".secret")
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        pass
    else:
        with os.fdopen(fd, "w", encoding="ascii") as fh:
            fh.write(secrets.token_hex(32))
    for _ in range(50):   # another process may still be writing it
        value = path.read_text(encoding="ascii").strip()
        if len(value) >= 32:
            break
        time.sleep(0.05)
    if len(value) < 32:
        raise RuntimeError(f"approval key file {path} is empty or damaged; delete it and restart")
    return value.encode("ascii")
