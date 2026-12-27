"""Thin, fail-closed adapter around Rahul's detector (``backend/detector.py``).

The detector itself is untouched. It returns ``score`` (not ``risk_score``);
this adapter maps ``risk_score = result["score"]``.

Fail closed: if the detector raises, returns something malformed, or is given a
non-string, the outcome is risk 100 / HIGH with ``ok=False``.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List

from backend.detector import detect_prompt_injection  # Rahul's implementation

log = logging.getLogger("nexus.scanner")

BLOCK_THRESHOLD = 60  # a single detector pattern match scores 60 => HIGH


@dataclass(frozen=True)
class ScanOutcome:
    risk_score: int
    risk_level: str
    matched_patterns: List[Dict[str, str]] = field(default_factory=list)
    reason: str = ""
    ok: bool = True


def _failed(reason: str) -> ScanOutcome:
    return ScanOutcome(100, "HIGH", [], f"Detector failure - failing closed ({reason})", False)


class Scanner:
    def __init__(self, detector: Callable[[str], Dict[str, Any]] = detect_prompt_injection):
        self._detector = detector

    def scan(self, text: Any) -> ScanOutcome:
        if not isinstance(text, str):
            return _failed("input is not text")
        try:
            result = self._detector(text)
            score = int(result["score"])          # detector key is "score"
            level = str(result["risk_level"])
            patterns = [{"category": str(p["category"]), "pattern": str(p["pattern"])}
                        for p in result.get("matched_patterns", [])]
            reason = str(result.get("reason", ""))
            if not 0 <= score <= 100:
                return _failed("score out of range")
            return ScanOutcome(score, level, patterns, reason, True)
        except Exception as exc:  # noqa: BLE001 - any failure must fail closed
            log.error("detector failed: %s", type(exc).__name__)
            return _failed(type(exc).__name__)

    def scan_arguments(self, arguments: Dict[str, Any]) -> ScanOutcome:
        """Scan every string value of a tool-argument dict; return the worst result."""
        worst = ScanOutcome(0, "LOW", [], "No suspicious patterns detected", True)
        if not isinstance(arguments, dict):
            return _failed("arguments not an object")
        for value in arguments.values():
            if not isinstance(value, str):
                return _failed("non-string argument")
            out = self.scan(value)
            if not out.ok:
                return out
            if out.risk_score > worst.risk_score:
                worst = out
        return worst
