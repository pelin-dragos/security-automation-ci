"""The recorded triage decisions, and the numbers that follow from them."""

from __future__ import annotations

import tomllib
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

# "fixed" keeps a finding that was real in the numbers after the scan stops reporting it.
VERDICTS = ("real-fix-planned", "fixed", "accepted-risk", "false-positive-in-context")
NEEDS_SUPPRESSION = frozenset({"accepted-risk", "false-positive-in-context"})


@dataclass(frozen=True)
class Decision:
    fingerprint: str
    verdict: str
    note: str


def load_triage(path: Path) -> list[Decision]:
    decisions = [
        Decision(raw["fingerprint"], raw["verdict"], raw["note"])
        for raw in tomllib.loads(path.read_text("utf-8")).get("triage", [])
    ]
    for decision in decisions:
        if decision.verdict not in VERDICTS:
            raise ValueError(f"{decision.fingerprint}: unknown verdict '{decision.verdict}'")
    duplicates = [f for f, n in Counter(d.fingerprint for d in decisions).items() if n > 1]
    if duplicates:
        raise ValueError(f"triaged twice: {duplicates}")
    return decisions


def missing_suppressions(decisions: list[Decision], suppressed: set[str]) -> list[str]:
    """Fingerprints whose verdict says 'accepted' but that the gate would still count."""
    return [
        d.fingerprint
        for d in decisions
        if d.verdict in NEEDS_SUPPRESSION and d.fingerprint not in suppressed
    ]


def false_positive_share(decisions: list[Decision]) -> float:
    """Share of triaged findings judged false positives; 0.0 when nothing was triaged."""
    if not decisions:
        return 0.0
    return sum(d.verdict == "false-positive-in-context" for d in decisions) / len(decisions)
