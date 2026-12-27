"""Human-in-the-loop approvals.

An approval is bound to the EXACT action: ``action_hash = sha256(canonical JSON
of {tool, arguments, user_id})``. It is
  * single-use  (approved -> used via an atomic compare-and-set in storage),
  * time-limited (``expires_at``; default 300 s),
  * tamper-evident (HMAC ``signature`` over the immutable fields, and a separate
    ``grant_signature`` created only when a human approves). Edited content, or
    a forged "approved" status, fails verification. ``status`` itself is not
    signed: someone with database write access can reset a used or rejected
    record to pending, and a human would be asked to approve it again.

State machine:  pending -> approved -> used
                pending -> rejected | expired ;  approved -> expired
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import time
import uuid
from typing import Any, Callable, Dict, List, Optional

from backend.storage import Storage

DEFAULT_TTL_SECONDS = 300


class ApprovalError(Exception):
    status_code = 400


class ApprovalNotFound(ApprovalError):
    status_code = 404


class ApprovalStateError(ApprovalError):  # wrong state (already decided / used)
    status_code = 409


class ApprovalExpired(ApprovalError):
    status_code = 410


class ApprovalDenied(ApprovalError):
    """Raised by validate_and_consume(); the action must NOT execute."""
    status_code = 403


def compute_action_hash(tool: str, arguments: Dict[str, Any], user_id: str) -> str:
    canonical = json.dumps({"tool": tool, "arguments": arguments, "user_id": user_id},
                           sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class ApprovalManager:
    def __init__(self, storage: Storage, secret: Optional[bytes] = None,
                 ttl_seconds: Optional[int] = None,
                 clock: Callable[[], float] = time.time) -> None:
        self._storage = storage
        env_secret = os.environ.get("NEXUS_APPROVAL_SECRET")
        self._secret = secret or (env_secret.encode() if env_secret else secrets.token_bytes(32))
        self._ttl = ttl_seconds if ttl_seconds is not None else int(
            os.environ.get("NEXUS_APPROVAL_TTL", DEFAULT_TTL_SECONDS))
        self._clock = clock

    # ------------------------------------------------------------ signing
    def _mac(self, *parts: Any) -> str:
        msg = "|".join(str(p) for p in parts).encode("utf-8")
        return hmac.new(self._secret, msg, hashlib.sha256).hexdigest()

    def _sign(self, r: Dict[str, Any]) -> str:
        return self._mac("approval", r["id"], r["action_hash"], r["user_id"], r["tool"],
                         repr(r["created_at"]), repr(r["expires_at"]),
                         r["risk_score"], r["reason"])

    def _grant_sign(self, r: Dict[str, Any], decided_by: str) -> str:
        return self._mac("grant", r["id"], r["action_hash"], decided_by, repr(r["expires_at"]))

    # ------------------------------------------------------------- create
    def create(self, tool: str, arguments: Dict[str, Any], user_id: str,
               risk_score: int, reason: str) -> Dict[str, Any]:
        now = self._clock()
        rec: Dict[str, Any] = {
            "id": uuid.uuid4().hex,
            "tool": tool,
            "arguments": dict(arguments),
            "user_id": user_id,
            "action_hash": compute_action_hash(tool, arguments, user_id),
            "status": "pending",
            "risk_score": risk_score,
            "reason": reason,
            "created_at": now,
            "expires_at": now + self._ttl,
            "decided_by": None,
            "decided_at": None,
            "used_at": None,
            "grant_signature": None,
        }
        rec["signature"] = self._sign(rec)
        self._storage.save_approval(rec)
        return rec

    # ------------------------------------------------------------ expiry
    def _is_expired(self, rec: Dict[str, Any]) -> bool:
        return self._clock() >= rec["expires_at"]

    def expire_stale(self) -> int:
        """Mark pending/approved approvals past their deadline as expired."""
        n = 0
        for status in ("pending", "approved"):
            for rec in self._storage.list_approvals(status):
                if self._is_expired(rec) and self._storage.compare_and_update_approval(
                        rec["id"], status, {"status": "expired"}):
                    n += 1
        return n

    # ----------------------------------------------------------- queries
    def list(self, status: Optional[str] = None) -> List[Dict[str, Any]]:
        self.expire_stale()
        return self._storage.list_approvals(status)

    def get(self, approval_id: str) -> Dict[str, Any]:
        rec = self._storage.get_approval(approval_id)
        if rec is None:
            raise ApprovalNotFound("approval not found")
        return rec

    # ---------------------------------------------------------- decisions
    def approve(self, approval_id: str, approver: str) -> Dict[str, Any]:
        rec = self.get(approval_id)
        if not self._verify_signature(rec):
            raise ApprovalDenied("approval record failed integrity check")
        if rec["status"] == "pending" and self._is_expired(rec):
            self._storage.compare_and_update_approval(approval_id, "pending", {"status": "expired"})
            raise ApprovalExpired("approval has expired")
        if rec["status"] == "expired":
            raise ApprovalExpired("approval has expired")
        if rec["status"] != "pending":
            raise ApprovalStateError(f"approval is already {rec['status']}")
        updates = {"status": "approved", "decided_by": approver, "decided_at": self._clock(),
                   "grant_signature": self._grant_sign(rec, approver)}
        if not self._storage.compare_and_update_approval(approval_id, "pending", updates):
            raise ApprovalStateError("approval was decided concurrently")
        return self.get(approval_id)

    def reject(self, approval_id: str, approver: str) -> Dict[str, Any]:
        rec = self.get(approval_id)
        if rec["status"] == "pending" and self._is_expired(rec):
            self._storage.compare_and_update_approval(approval_id, "pending", {"status": "expired"})
            raise ApprovalExpired("approval has expired")
        if rec["status"] != "pending":
            raise ApprovalStateError(f"approval is already {rec['status']}")
        if not self._storage.compare_and_update_approval(
                approval_id, "pending",
                {"status": "rejected", "decided_by": approver, "decided_at": self._clock()}):
            raise ApprovalStateError("approval was decided concurrently")
        return self.get(approval_id)

    # ------------------------------------------------- gateway-side check
    def _verify_signature(self, rec: Dict[str, Any]) -> bool:
        try:
            if rec["action_hash"] != compute_action_hash(rec["tool"], rec["arguments"],
                                                         rec["user_id"]):
                return False   # stored tool/arguments/user no longer match the approved hash
            return hmac.compare_digest(rec.get("signature") or "", self._sign(rec))
        except (KeyError, TypeError):
            return False

    def validate_and_consume(self, approval_id: Any, tool: str,
                             arguments: Dict[str, Any], user_id: str) -> Dict[str, Any]:
        """Verify an approval for EXACTLY this action and consume it (single use).

        Raises ApprovalDenied with the reason if anything is off; the caller must
        then not execute. Checks nothing is trusted from the caller: the hash is
        recomputed from the arguments actually about to be executed.
        """
        if not isinstance(approval_id, str) or not approval_id:
            raise ApprovalDenied("approval id required")
        rec = self._storage.get_approval(approval_id)
        if rec is None:
            raise ApprovalDenied("approval not found")
        if not self._verify_signature(rec):
            raise ApprovalDenied("approval record failed integrity check")
        # The stored record must be self-consistent and match what is being run.
        if rec["action_hash"] != compute_action_hash(rec["tool"], rec["arguments"], rec["user_id"]):
            raise ApprovalDenied("approval content does not match its hash")
        if rec["action_hash"] != compute_action_hash(tool, arguments, user_id):
            raise ApprovalDenied("approval does not match this tool, arguments and user")
        if rec["status"] == "used":
            raise ApprovalDenied("approval already used")
        if rec["status"] != "approved":
            raise ApprovalDenied(f"approval is {rec['status']}, not approved")
        if self._is_expired(rec):
            self._storage.compare_and_update_approval(approval_id, "approved", {"status": "expired"})
            raise ApprovalDenied("approval has expired")
        expected_grant = self._grant_sign(rec, rec.get("decided_by") or "")
        if not hmac.compare_digest(rec.get("grant_signature") or "", expected_grant):
            raise ApprovalDenied("approval grant failed integrity check")
        if not self._storage.compare_and_update_approval(
                approval_id, "approved", {"status": "used", "used_at": self._clock()}):
            raise ApprovalDenied("approval already used")
        return rec
