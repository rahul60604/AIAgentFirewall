import threading

import pytest

from backend.approvals import (ApprovalDenied, ApprovalExpired, ApprovalManager, ApprovalNotFound,
                               ApprovalStateError, compute_action_hash)
from backend.storage import InMemoryStorage

TOOL = "mock_send_email"
ARGS = {"to": "a@example.com", "subject": "s", "body": "b"}
USER = "demo-user"


@pytest.fixture
def env(clock):
    st = InMemoryStorage()
    return st, ApprovalManager(st, secret=b"k1", ttl_seconds=300, clock=clock)


def make_approved(mgr):
    rec = mgr.create(TOOL, ARGS, USER, 0, "r")
    mgr.approve(rec["id"], "admin")
    return rec["id"]


def test_action_hash_binds_tool_args_user():
    h = compute_action_hash(TOOL, ARGS, USER)
    assert h == compute_action_hash(TOOL, dict(reversed(list(ARGS.items()))), USER)  # order-insensitive
    assert h != compute_action_hash("mock_read_email", ARGS, USER)
    assert h != compute_action_hash(TOOL, {**ARGS, "body": "B"}, USER)
    assert h != compute_action_hash(TOOL, ARGS, "other")


def test_happy_path_and_single_use(env):
    _, mgr = env
    aid = make_approved(mgr)
    mgr.validate_and_consume(aid, TOOL, ARGS, USER)
    with pytest.raises(ApprovalDenied, match="already used"):
        mgr.validate_and_consume(aid, TOOL, ARGS, USER)
    assert mgr.get(aid)["status"] == "used"


@pytest.mark.parametrize("tool,args,user", [
    ("mock_read_email", ARGS, USER),
    (TOOL, {**ARGS, "to": "evil@example.com"}, USER),
    (TOOL, {**ARGS, "extra": "x"}, USER),
    (TOOL, ARGS, "someone-else"),
])
def test_modified_action_denied_and_approval_not_consumed(env, tool, args, user):
    _, mgr = env
    aid = make_approved(mgr)
    with pytest.raises(ApprovalDenied):
        mgr.validate_and_consume(aid, tool, args, user)
    assert mgr.get(aid)["status"] == "approved"      # still usable for the exact action
    mgr.validate_and_consume(aid, TOOL, ARGS, USER)


def test_expired_approval_denied(env, clock):
    _, mgr = env
    aid = make_approved(mgr)
    clock.advance(301)
    with pytest.raises(ApprovalDenied, match="expired"):
        mgr.validate_and_consume(aid, TOOL, ARGS, USER)
    assert mgr.get(aid)["status"] == "expired"


def test_cannot_approve_after_expiry(env, clock):
    _, mgr = env
    rec = mgr.create(TOOL, ARGS, USER, 0, "r")
    clock.advance(300)
    with pytest.raises(ApprovalExpired):
        mgr.approve(rec["id"], "admin")
    assert mgr.get(rec["id"])["status"] == "expired"


def test_pending_rejected_unknown_denied(env):
    _, mgr = env
    rec = mgr.create(TOOL, ARGS, USER, 0, "r")
    with pytest.raises(ApprovalDenied, match="not approved"):
        mgr.validate_and_consume(rec["id"], TOOL, ARGS, USER)
    mgr.reject(rec["id"], "admin")
    with pytest.raises(ApprovalDenied, match="rejected"):
        mgr.validate_and_consume(rec["id"], TOOL, ARGS, USER)
    with pytest.raises(ApprovalDenied):
        mgr.validate_and_consume("nope", TOOL, ARGS, USER)
    for bad in (None, "", 123):
        with pytest.raises(ApprovalDenied):
            mgr.validate_and_consume(bad, TOOL, ARGS, USER)


def test_double_decision_and_not_found(env):
    _, mgr = env
    rec = mgr.create(TOOL, ARGS, USER, 0, "r")
    mgr.approve(rec["id"], "admin")
    with pytest.raises(ApprovalStateError):
        mgr.approve(rec["id"], "admin")
    with pytest.raises(ApprovalStateError):
        mgr.reject(rec["id"], "admin")
    with pytest.raises(ApprovalNotFound):
        mgr.approve("missing", "admin")


def test_tampered_storage_hash_args_or_status_denied(env):
    st, mgr = env
    # 1) action_hash replaced to match different args
    aid = make_approved(mgr)
    rec = st.get_approval(aid)
    rec["arguments"] = {**ARGS, "to": "evil@example.com"}
    rec["action_hash"] = compute_action_hash(TOOL, rec["arguments"], USER)
    st.save_approval(rec)
    with pytest.raises(ApprovalDenied, match="integrity"):
        mgr.validate_and_consume(aid, TOOL, rec["arguments"], USER)
    # 2) only arguments edited (hash stale)
    aid = make_approved(mgr)
    rec = st.get_approval(aid)
    rec["arguments"] = {**ARGS, "to": "evil@example.com"}
    st.save_approval(rec)
    with pytest.raises(ApprovalDenied):
        mgr.validate_and_consume(aid, TOOL, rec["arguments"], USER)
    # 3) pending record flipped to approved directly in storage (no human grant)
    rec = mgr.create(TOOL, ARGS, USER, 0, "r")
    forged = st.get_approval(rec["id"])
    forged["status"] = "approved"
    st.save_approval(forged)
    with pytest.raises(ApprovalDenied, match="grant"):
        mgr.validate_and_consume(rec["id"], TOOL, ARGS, USER)
    # 4) expiry extended in storage
    aid = make_approved(mgr)
    rec = st.get_approval(aid)
    rec["expires_at"] += 10_000
    st.save_approval(rec)
    with pytest.raises(ApprovalDenied, match="integrity"):
        mgr.validate_and_consume(aid, TOOL, ARGS, USER)


def test_approval_from_other_secret_rejected(env, clock):
    st, mgr = env
    aid = make_approved(mgr)
    attacker = ApprovalManager(st, secret=b"other", clock=clock)
    with pytest.raises(ApprovalDenied, match="integrity"):
        attacker.validate_and_consume(aid, TOOL, ARGS, USER)


def test_concurrent_consume_exactly_one_wins(env):
    _, mgr = env
    aid = make_approved(mgr)
    wins, barrier = [], threading.Barrier(16)

    def worker():
        barrier.wait()
        try:
            mgr.validate_and_consume(aid, TOOL, ARGS, USER)
            wins.append(1)
        except ApprovalDenied:
            pass

    ts = [threading.Thread(target=worker) for _ in range(16)]
    [t.start() for t in ts]
    [t.join() for t in ts]
    assert len(wins) == 1
