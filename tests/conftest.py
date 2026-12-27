"""Shared fixtures for the backend tests (Rahul's test_detector.py does not use them)."""
import os
import tempfile

# Importing backend.main creates the default app; keep its database out of the repo.
os.environ["NEXUS_DB_PATH"] = os.path.join(tempfile.mkdtemp(), "import.db")

import pytest
from fastapi.testclient import TestClient

from backend.firewall import Firewall
from backend.main import create_app
from backend.scanner import Scanner


class FakeClock:
    def __init__(self, start: float = 1_000_000.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def fw(clock):
    return Firewall(clock=clock, ttl_seconds=300, approval_secret=b"test-secret")


@pytest.fixture
def client(fw):
    return TestClient(create_app(fw))


def failing_detector(_text):
    raise RuntimeError("detector exploded")


def make_failing_firewall(clock, fail_when=None):
    """Firewall whose detector raises (always, or only when fail_when(text))."""
    from backend.detector import detect_prompt_injection

    def det(text):
        if fail_when is None or fail_when(text):
            raise RuntimeError("detector exploded")
        return detect_prompt_injection(text)

    return Firewall(scanner=Scanner(det), clock=clock, approval_secret=b"test-secret")
