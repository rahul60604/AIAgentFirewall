"""Orchestration layer wiring agent -> scanner -> policy -> (approvals) -> gateway.

Separation of duties:
  detector (Scanner)  identifies suspicious content
  PolicyEngine        decides ALLOW / BLOCK / APPROVAL
  ToolGateway         independently validates and is the only executor
  MockAgent           proposes actions only
"""
from __future__ import annotations

import logging
import time
import uuid
from typing import Any, Callable, Dict, List, Optional

from backend.agent import MockAgent, ProposedAction
from backend.approvals import ApprovalManager
from backend.policy import Decision, PolicyEngine
from backend.scanner import BLOCK_THRESHOLD, ScanOutcome, Scanner
from backend.schemas import ApproveRequest, TaskRequest
from backend.storage import InMemoryStorage, Storage
from backend.tool_gateway import ToolGateway
from backend.tools.mock_tools import MockToolbox
from backend.util import collect_text

logger = logging.getLogger("nexus.firewall")

MAX_STEPS = 8
_PREVIEW = 200


class Firewall:
    def __init__(self, storage: Optional[Storage] = None, scanner: Optional[Scanner] = None,
                 toolbox: Optional[MockToolbox] = None, ttl_seconds: Optional[int] = None,
                 clock: Callable[[], float] = time.time,
                 approval_secret: Optional[bytes] = None) -> None:
        self.storage = storage or InMemoryStorage()
        self.scanner = scanner or Scanner()
        self.toolbox = toolbox or MockToolbox()
        self.clock = clock
        self.policy = PolicyEngine()
        self.approvals = ApprovalManager(self.storage, secret=approval_secret,
                                         ttl_seconds=ttl_seconds, clock=clock)
        self.gateway = ToolGateway(self.toolbox.registry(), self.approvals, self.scanner)
        self.agent = MockAgent()

    # ------------------------------------------------------------ logging
    def log(self, event: str, user_id: Optional[str] = None, tool: Optional[str] = None,
            decision: Optional[str] = None, risk_score: Optional[int] = None,
            reason: Optional[str] = None, **details: Any) -> None:
        self.storage.add_log({"timestamp": self.clock(), "event": event, "user_id": user_id,
                              "tool": tool, "decision": decision, "risk_score": risk_score,
                              "reason": reason, "details": details})

    def log_outcome(self, event: str, **fields: Any) -> None:
        """Log something that ALREADY happened. A failing database must not turn
        an executed action into an error response (which invites a retry)."""
        try:
            self.log(event, **fields)
        except Exception as exc:  # noqa: BLE001
            logger.error("could not write audit entry %s: %s", event, exc)

    # --------------------------------------------------------------- scan
    @staticmethod
    def _content_decision(s: ScanOutcome) -> str:
        if not s.ok or s.risk_score >= BLOCK_THRESHOLD:
            return Decision.BLOCK.value
        if s.risk_score > 0:
            return Decision.APPROVAL.value
        return Decision.ALLOW.value  # content not flagged; NOT an authorization to act

    def scan_text(self, text: str) -> Dict[str, Any]:
        s = self.scanner.scan(text)
        decision = self._content_decision(s)
        self.log("scan" if s.ok else "detector_failure", decision=decision,
                 risk_score=s.risk_score, reason=s.reason, preview=text[:_PREVIEW])
        return {"risk_level": s.risk_level, "risk_score": s.risk_score,
                "matched_patterns": s.matched_patterns, "reason": s.reason,
                "decision": decision, "detector_ok": s.ok}

    # --------------------------------------------------------------- task
    def run_task(self, req: TaskRequest) -> Dict[str, Any]:
        task_id = uuid.uuid4().hex
        user = req.user_id
        self.log("task_received", user_id=user, task_id=task_id, preview=req.task[:_PREVIEW])

        task_scan = self.scanner.scan(req.task)
        steps: List[Dict[str, Any]] = []
        if not task_scan.ok or task_scan.risk_score >= BLOCK_THRESHOLD:
            self.log("task_blocked", user_id=user, decision="BLOCK",
                     risk_score=task_scan.risk_score, reason=task_scan.reason, task_id=task_id)
            return self._task_response(task_id, user, "blocked", task_scan.risk_score,
                                       "Task rejected: it contains high-risk suspicious "
                                       "instructions (or the detector failed, so the firewall "
                                       "failed closed).", steps)

        context: ScanOutcome = task_scan
        queue: List[ProposedAction] = list(self.agent.plan(req.task))
        while queue and len(steps) < MAX_STEPS:
            action = queue.pop(0)
            args_scan = self.scanner.scan_arguments(action.arguments)
            pd = self.policy.decide(action.tool, action.arguments, user, args_scan, context)
            step: Dict[str, Any] = {
                "step": len(steps) + 1, "tool": action.tool, "arguments": action.arguments,
                "origin": action.origin, "decision": pd.decision.value,
                "risk_score": pd.risk_score, "reason": pd.reason, "executed": False,
                "output": None, "output_risk_score": None, "error": None, "approval_id": None}
            self.log("policy_decision", user_id=user, tool=action.tool,
                     decision=pd.decision.value, risk_score=pd.risk_score, reason=pd.reason,
                     task_id=task_id, origin=action.origin, arguments=action.arguments)

            if pd.decision is Decision.APPROVAL:
                rec = self.approvals.create(action.tool, action.arguments, user,
                                            pd.risk_score, pd.reason)
                step["approval_id"] = rec["id"]
                self.log("approval_created", user_id=user, tool=action.tool,
                         decision="APPROVAL", risk_score=pd.risk_score, reason=pd.reason,
                         approval_id=rec["id"], action_hash=rec["action_hash"],
                         expires_at=rec["expires_at"])
            elif pd.decision is Decision.ALLOW:
                res = self.gateway.execute(action.tool, action.arguments, user)
                step["executed"] = res.executed
                if not res.allowed:                     # gateway disagreed: it wins
                    step["decision"] = Decision.BLOCK.value
                    step["reason"] = f"Tool gateway denied: {res.reason}"
                    self.log("gateway_denied", user_id=user, tool=action.tool,
                             decision="BLOCK", reason=res.reason, code=res.code, task_id=task_id)
                elif res.code != "ok":
                    step["error"] = res.reason
                    self.log("tool_error", user_id=user, tool=action.tool, reason=res.reason,
                             task_id=task_id)
                else:
                    step["output"] = res.output
                    self.log("tool_executed", user_id=user, tool=action.tool, decision="ALLOW",
                             risk_score=pd.risk_score, task_id=task_id)
                    # Tool output is untrusted: scan it and taint the context.
                    out_scan = self.scanner.scan(collect_text(res.output))
                    step["output_risk_score"] = out_scan.risk_score
                    if not out_scan.ok or out_scan.risk_score > 0:
                        self.log("untrusted_content_flagged", user_id=user, tool=action.tool,
                                 risk_score=out_scan.risk_score, reason=out_scan.reason,
                                 matched_patterns=out_scan.matched_patterns, task_id=task_id)
                    if out_scan.risk_score > context.risk_score or not out_scan.ok:
                        context = out_scan
                    queue.extend(self.agent.next_actions(action, res.output))
            else:  # BLOCK
                self.log("action_blocked", user_id=user, tool=action.tool, decision="BLOCK",
                         risk_score=pd.risk_score, reason=pd.reason, task_id=task_id)
            steps.append(step)

        decisions = {s["decision"] for s in steps}
        status = ("blocked" if "BLOCK" in decisions
                  else "pending_approval" if "APPROVAL" in decisions else "completed")
        return self._task_response(task_id, user, status, context.risk_score,
                                   self.agent.summarize(req.task, steps), steps)

    @staticmethod
    def _task_response(task_id, user, status, risk, summary, steps) -> Dict[str, Any]:
        return {"task_id": task_id, "user_id": user, "status": status,
                "task_risk_score": risk, "summary": summary, "steps": steps}

    # ----------------------------------------------------------- approvals
    def list_approvals(self, status: Optional[str] = None) -> List[Dict[str, Any]]:
        return self.approvals.list(status)

    def decide_approval(self, approval_id: str, req: ApproveRequest) -> Dict[str, Any]:
        """Approve (and execute through the gateway) or reject. Raises ApprovalError."""
        if req.decision == "reject":
            rec = self.approvals.reject(approval_id, req.approver)
            self.log("approval_rejected", user_id=rec["user_id"], tool=rec["tool"],
                     decision="BLOCK", reason=f"rejected by {req.approver}",
                     approval_id=approval_id)
            return {"approval_id": approval_id, "status": "rejected", "executed": False,
                    "output": None, "error": None}

        rec = self.approvals.approve(approval_id, req.approver)
        try:
            self.log("approval_approved", user_id=rec["user_id"], tool=rec["tool"],
                     decision="ALLOW", reason=f"approved by {req.approver}",
                     approval_id=approval_id)
        except Exception:
            # Nothing has run yet: put it back so the reviewer can retry.
            self.storage.compare_and_update_approval(approval_id, "approved", {
                "status": "pending", "decided_by": None, "decided_at": None,
                "grant_signature": None})
            raise
        res = self.gateway.execute(rec["tool"], rec["arguments"], rec["user_id"], approval_id)
        try:
            current = self.approvals.get(approval_id)["status"]
        except Exception as exc:  # noqa: BLE001 - the action may already have run
            if not res.allowed:
                raise
            logger.error("could not read approval after execution: %s", exc)
            current = "used"
        if not res.allowed:
            self.log("gateway_denied", user_id=rec["user_id"], tool=rec["tool"],
                     decision="BLOCK", reason=res.reason, code=res.code, approval_id=approval_id)
            return {"approval_id": approval_id, "status": current, "executed": False,
                    "output": None, "error": f"Tool gateway denied: {res.reason}"}
        self.log_outcome("tool_executed" if res.code == "ok" else "tool_error",
                 user_id=rec["user_id"], tool=rec["tool"], decision="ALLOW",
                 reason=res.reason, approval_id=approval_id)
        return {"approval_id": approval_id, "status": current, "executed": True,
                "output": res.output, "error": None if res.code == "ok" else res.reason}

    # ----------------------------------------------------------- misc views
    def stats(self) -> Dict[str, int]:
        """Totals computed from the stored audit log and approvals."""
        rows = self.storage.count_logs()

        def total(*events: str, decision: Optional[str] = None) -> int:
            return sum(n for e, d, n in rows
                       if e in events and (decision is None or d == decision))

        approvals = self.approvals.list()
        by_status = {s: sum(1 for a in approvals if a["status"] == s)
                     for s in ("pending", "used", "rejected", "expired")}
        return {"text_scans": total("scan", "detector_failure"),
                "agent_tasks": total("task_received"),
                "blocked": (total("task_blocked", "action_blocked", "gateway_denied")
                            + total("scan", "detector_failure", decision="BLOCK")),
                "executed": total("tool_executed"),
                "pending_approvals": by_status["pending"],
                "approved": by_status["used"],
                "rejected": by_status["rejected"],
                "expired": by_status["expired"]}

    def list_logs(self, limit: int, offset: int) -> List[Dict[str, Any]]:
        return self.storage.list_logs(limit, offset)
