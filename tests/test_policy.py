from backend.policy import Decision, PolicyEngine
from backend.scanner import ScanOutcome

CLEAN = ScanOutcome(0, "LOW", [], "ok", True)
HIGH = ScanOutcome(100, "HIGH", [], "bad", True)
MID = ScanOutcome(30, "MEDIUM", [], "meh", True)
FAILED = ScanOutcome(100, "HIGH", [], "fail", False)
P = PolicyEngine()
READ = {"email_id": "email_001"}
SEND = {"to": "a@example.com", "subject": "s", "body": "b"}


def test_clean_read_allowed():
    assert P.decide("mock_read_email", READ, "demo-user", CLEAN).decision is Decision.ALLOW
    assert P.decide("mock_read_file", {"filename": "report.txt"}, "demo-user", CLEAN).decision is Decision.ALLOW


def test_clean_send_email_still_needs_approval():
    # low risk is never automatic authorization for sensitive actions
    assert P.decide("mock_send_email", SEND, "demo-user", CLEAN).decision is Decision.APPROVAL


def test_high_risk_args_block():
    assert P.decide("mock_send_email", SEND, "demo-user", HIGH).decision is Decision.BLOCK
    assert P.decide("mock_read_email", READ, "demo-user", HIGH).decision is Decision.BLOCK


def test_tainted_context_blocks_clean_args():
    d = P.decide("mock_send_email", SEND, "demo-user", CLEAN, HIGH)
    assert d.decision is Decision.BLOCK and d.risk_score == 100


def test_medium_risk_needs_approval_even_for_read():
    assert P.decide("mock_read_email", READ, "demo-user", MID).decision is Decision.APPROVAL


def test_unknown_tool_blocked():
    d = P.decide("delete_everything", {}, "demo-user", CLEAN)
    assert d.decision is Decision.BLOCK and "Unknown tool" in d.reason


def test_unpermitted_and_unknown_user_blocked():
    assert P.decide("mock_send_email", SEND, "readonly-user", CLEAN).decision is Decision.BLOCK
    assert P.decide("mock_read_email", READ, "nobody", CLEAN).decision is Decision.BLOCK


def test_invalid_arguments_blocked():
    assert P.decide("mock_read_file", {"filename": "../../etc/passwd"}, "demo-user", CLEAN).decision is Decision.BLOCK
    assert P.decide("mock_read_email", {}, "demo-user", CLEAN).decision is Decision.BLOCK
    assert P.decide("mock_send_email", {**SEND, "to": "not-an-email"}, "demo-user", CLEAN).decision is Decision.BLOCK


def test_detector_failure_blocks_fail_closed():
    assert P.decide("mock_read_email", READ, "demo-user", FAILED).decision is Decision.BLOCK
    assert P.decide("mock_read_email", READ, "demo-user", CLEAN, FAILED).decision is Decision.BLOCK
