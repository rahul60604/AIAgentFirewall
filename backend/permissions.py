"""Static tool registry and user permissions (configuration, not logic).

Both the policy engine and the tool gateway read this table, but the gateway
enforces it independently: it never trusts a decision made by the policy engine.
Unknown tools and unknown users are always denied (default deny).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, FrozenSet, Optional

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$")
_ID_RE = re.compile(r"^[A-Za-z0-9_]{1,40}$")
_FILE_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")  # no slashes: no path traversal


@dataclass(frozen=True)
class ArgSpec:
    max_len: int
    validator: Optional[Callable[[str], bool]] = None
    required: bool = True


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    sensitivity: str            # "low" (read-only, internal) | "high" (external side effect)
    requires_approval: bool     # human approval needed before every execution
    args: Dict[str, ArgSpec] = field(default_factory=dict)


TOOL_SPECS: Dict[str, ToolSpec] = {
    "mock_read_email": ToolSpec(
        "mock_read_email", "Read a synthetic email by id.", "low", False,
        {"email_id": ArgSpec(40, lambda v: bool(_ID_RE.match(v)))}),
    "mock_read_file": ToolSpec(
        "mock_read_file", "Read a synthetic file by name.", "low", False,
        {"filename": ArgSpec(64, lambda v: bool(_FILE_RE.match(v)))}),
    "mock_send_email": ToolSpec(
        "mock_send_email", "Send an email (simulated outbox only).", "high", True,
        {"to": ArgSpec(120, lambda v: bool(_EMAIL_RE.match(v))),
         "subject": ArgSpec(200),
         "body": ArgSpec(2000)}),
}

ROLE_TOOLS: Dict[str, FrozenSet[str]] = {
    "viewer": frozenset({"mock_read_email", "mock_read_file"}),
    "operator": frozenset({"mock_read_email", "mock_read_file", "mock_send_email"}),
}

# user -> role. Anything not listed has no permissions (default deny).
USER_ROLES: Dict[str, str] = {
    "demo-user": "operator",
    "readonly-user": "viewer",
}


def is_tool_permitted(user_id: str, tool: str) -> bool:
    role = USER_ROLES.get(user_id)
    return role is not None and tool in ROLE_TOOLS.get(role, frozenset())


def validate_arguments(tool: str, arguments: Any) -> Optional[str]:
    """Return None when valid, otherwise a human-readable error string."""
    spec = TOOL_SPECS.get(tool)
    if spec is None:
        return f"unknown tool '{tool}'"
    if not isinstance(arguments, dict):
        return "arguments must be an object"
    extra = set(arguments) - set(spec.args)
    if extra:
        return f"unexpected arguments: {sorted(extra)}"
    for name, a in spec.args.items():
        if name not in arguments:
            if a.required:
                return f"missing argument '{name}'"
            continue
        v = arguments[name]
        if not isinstance(v, str):
            return f"argument '{name}' must be a string"
        if len(v) > a.max_len:
            return f"argument '{name}' exceeds {a.max_len} characters"
        if a.validator is not None and not a.validator(v):
            return f"argument '{name}' has an invalid format"
    return None
