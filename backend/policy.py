"""Policy engine: decides ALLOW, BLOCK or APPROVAL. It never executes anything.

Inputs are already-computed scan outcomes (the detector's findings) plus the
proposed action. Rules, evaluated in order (first match wins):

 1. Any detector failure                        -> BLOCK   (fail closed)
 2. Tool not in the registry                    -> BLOCK
 3. User not permitted to use the tool          -> BLOCK
 4. Arguments fail validation                   -> BLOCK
 5. Risk (args OR surrounding context) >= 60    -> BLOCK   (detector HIGH)
 6. Any detector match at all (0 < risk < 60)   -> APPROVAL
 7. Tool is sensitive/external (send email)     -> APPROVAL
 8. Otherwise (clean, low-sensitivity tool)     -> ALLOW

"Low risk" is never authorization by itself: ALLOW is only reachable for
registered, permitted, valid, clean calls to non-sensitive tools. The tool
gateway re-checks everything independently.

"Context" is the scan of the user task and of any untrusted tool output the
agent has already seen: an action planned after reading a malicious email is
blocked even if its own arguments look clean (taint tracking).
"""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Dict, Optional

from backend.permissions import TOOL_SPECS, is_tool_permitted, validate_arguments
from backend.scanner import BLOCK_THRESHOLD, ScanOutcome


class Decision(str, Enum):
    ALLOW = "ALLOW"
    BLOCK = "BLOCK"
    APPROVAL = "APPROVAL"


@dataclass(frozen=True)
class PolicyDecision:
    decision: Decision
    reason: str
    risk_score: int


class PolicyEngine:
    def decide(self, tool: str, arguments: Dict[str, Any], user_id: str,
               args_scan: ScanOutcome,
               context_scan: Optional[ScanOutcome] = None) -> PolicyDecision:
        scans = [args_scan] + ([context_scan] if context_scan else [])
        risk = max(s.risk_score for s in scans)

        if any(not s.ok for s in scans):
            return PolicyDecision(Decision.BLOCK,
                                  "Detector failure - failing closed", 100)

        spec = TOOL_SPECS.get(tool)
        if spec is None:
            return PolicyDecision(Decision.BLOCK, f"Unknown tool '{tool}' is not allowed", risk)

        if not is_tool_permitted(user_id, tool):
            return PolicyDecision(Decision.BLOCK,
                                  f"User '{user_id}' is not permitted to use '{tool}'", risk)

        err = validate_arguments(tool, arguments)
        if err:
            return PolicyDecision(Decision.BLOCK, f"Invalid arguments: {err}", risk)

        if risk >= BLOCK_THRESHOLD:
            source = "tool arguments" if args_scan.risk_score >= BLOCK_THRESHOLD \
                else "content the agent was exposed to"
            return PolicyDecision(Decision.BLOCK,
                                  f"High-risk suspicious instructions detected in {source}", risk)

        if risk > 0:
            return PolicyDecision(Decision.APPROVAL,
                                  "Suspicious content detected - human approval required", risk)

        if spec.requires_approval:
            return PolicyDecision(Decision.APPROVAL,
                                  f"'{tool}' is a sensitive external action - human approval required",
                                  risk)

        return PolicyDecision(Decision.ALLOW,
                              "Clean content and low-sensitivity registered tool", risk)
