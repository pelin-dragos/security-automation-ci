"""The policy file and the suppressions file."""

from __future__ import annotations

import tomllib
from dataclasses import dataclass
from datetime import date, timedelta
from pathlib import Path

from security_automation_ci.model import Severity


@dataclass(frozen=True)
class Policy:
    sut_ignore_below: Severity
    own_block_at: Severity
    own_warn_at: Severity
    dependency_block_needs_fix: bool
    suppression_max_days: int

    @classmethod
    def load(cls, path: Path) -> Policy:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
        return cls(
            sut_ignore_below=Severity[data["sut"]["ignore_below"].upper()],
            own_block_at=Severity[data["own"]["block_at"].upper()],
            own_warn_at=Severity[data["own"]["warn_at"].upper()],
            dependency_block_needs_fix=bool(data["own"]["dependency_block_needs_fix"]),
            suppression_max_days=int(data["suppressions"]["max_days"]),
        )


@dataclass(frozen=True)
class Suppression:
    fingerprint: str
    owner: str
    reason: str
    expires: date


def load_suppressions(
    path: Path, *, today: date, max_days: int
) -> tuple[list[Suppression], list[str]]:
    """The valid suppressions, and a message for every entry that is refused.

    An entry is refused when it has no owner or no reason, repeats a fingerprint, or expires
    further ahead than the policy allows. (An entry that has already expired is valid here;
    the gate reports it, because that is a different failure.)
    """
    if not path.exists():
        return [], []
    data = tomllib.loads(path.read_text(encoding="utf-8"))
    accepted: list[Suppression] = []
    problems: list[str] = []
    seen: set[str] = set()
    horizon = today + timedelta(days=max_days)
    for raw in data.get("suppression", []):
        fingerprint = str(raw.get("fingerprint", "")).strip()
        label = fingerprint or "<no fingerprint>"
        owner = str(raw.get("owner", "")).strip()
        reason = str(raw.get("reason", "")).strip()
        expires = raw.get("expires")
        if not fingerprint or not owner or not reason or not isinstance(expires, date):
            problems.append(
                f"suppression {label}: fingerprint, owner, reason and expires are required"
            )
        elif fingerprint in seen:
            problems.append(f"suppression {label}: listed twice")
        elif expires > horizon:
            problems.append(
                f"suppression {label}: expires {expires}, past the {max_days}-day limit ({horizon})"
            )
        else:
            seen.add(fingerprint)
            accepted.append(Suppression(fingerprint, owner, reason, expires))
    return accepted, problems
