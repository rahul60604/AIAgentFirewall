"""Small shared helpers."""
from __future__ import annotations

from typing import Any, List


def collect_text(obj: Any, _depth: int = 0) -> str:
    """Join every string found in a (nested) dict/list into one newline-separated text.

    Used so that tool *outputs* are scanned as text rather than as escaped JSON.
    """
    parts: List[str] = []

    def walk(o: Any, depth: int) -> None:
        if depth > 6:
            return
        if isinstance(o, str):
            parts.append(o)
        elif isinstance(o, dict):
            for v in o.values():
                walk(v, depth + 1)
        elif isinstance(o, (list, tuple)):
            for v in o:
                walk(v, depth + 1)

    walk(obj, _depth)
    return "\n".join(parts)
