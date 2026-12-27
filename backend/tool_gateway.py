"""Tool gateway: the ONLY component that executes tools.

It re-validates everything itself and does not trust the policy engine or the
agent. A call executes only if ALL of these hold:

  1. the tool is registered (default deny for unknown tools)
  2. the user is permitted to use that tool
  3. the arguments are well-formed (exact keys, string types, length/format)
  4. the arguments contain no HIGH-risk content (detector re-scan; fails closed)
  5. for sensitive tools: a valid, unexpired, single-use approval bound to this
     exact tool + arguments + user (consumed atomically before execution)

Any failure returns a denial and nothing is executed.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional

from backend.approvals import ApprovalDenied, ApprovalManager
from backend.permissions import TOOL_SPECS, is_tool_permitted, validate_arguments
from backend.scanner import BLOCK_THRESHOLD, Scanner
from backend.tools.mock_tools import MockToolError


@dataclass(frozen=True)
class GatewayResult:
    allowed: bool
    executed: bool
    code: str                      # ok | unknown_tool | permission_denied | invalid_arguments |
    #                                suspicious_content | approval_required | approval_invalid |
    #                                tool_error | execution_error
    reason: str
    output: Optional[Any] = None


class ToolGateway:
    def __init__(self, tools: Dict[str, Callable[..., Any]], approvals: ApprovalManager,
                 scanner: Scanner) -> None:
        self._tools = dict(tools)
        self._approvals = approvals
        self._scanner = scanner

    @staticmethod
    def _deny(code: str, reason: str) -> GatewayResult:
        return GatewayResult(False, False, code, reason)

    def execute(self, tool: Any, arguments: Any, user_id: Any,
                approval_id: Optional[str] = None) -> GatewayResult:
        if not isinstance(tool, str) or tool not in TOOL_SPECS or tool not in self._tools:
            return self._deny("unknown_tool", f"tool '{tool}' is not registered")
        spec = TOOL_SPECS[tool]

        if not isinstance(user_id, str) or not is_tool_permitted(user_id, tool):
            return self._deny("permission_denied",
                              f"user '{user_id}' is not permitted to use '{tool}'")

        err = validate_arguments(tool, arguments)
        if err:
            return self._deny("invalid_arguments", err)

        scan = self._scanner.scan_arguments(arguments)
        if not scan.ok:
            return self._deny("suspicious_content", "detector failure - failing closed")
        if scan.risk_score >= BLOCK_THRESHOLD:
            return self._deny("suspicious_content", "high-risk content in arguments")

        if spec.requires_approval or scan.risk_score > 0:
            if not approval_id:
                return self._deny("approval_required", f"'{tool}' requires human approval")
            try:
                self._approvals.validate_and_consume(approval_id, tool, arguments, user_id)
            except ApprovalDenied as exc:
                return self._deny("approval_invalid", str(exc))

        try:
            output = self._tools[tool](**arguments)
        except MockToolError as exc:
            return GatewayResult(True, True, "tool_error", str(exc))
        except Exception as exc:  # noqa: BLE001
            return GatewayResult(True, True, "execution_error", type(exc).__name__)
        return GatewayResult(True, True, "ok", "executed", output)
