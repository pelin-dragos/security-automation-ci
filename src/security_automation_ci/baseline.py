"""The committed list of known findings of the application under test."""

from __future__ import annotations

import json
from pathlib import Path

from pydantic import BaseModel

from security_automation_ci.model import Finding, Severity

#: A scan whose output is not reproducible run to run cannot prove that a finding is gone, and
#: two runs can report different alert types. Its baseline therefore only ever grows on update.
NON_DETERMINISTIC_TOOLS = frozenset({"zap"})


class BaselineEntry(BaseModel):
    fingerprint: str
    target: str
    tool: str
    rule_id: str
    severity: Severity
    path: str  # for the reviewer; no line number, so edits do not churn the file


def entry_of(finding: Finding) -> BaselineEntry:
    return BaselineEntry(
        fingerprint=finding.fingerprint,
        target=finding.target,
        tool=finding.tool,
        rule_id=finding.rule_id,
        severity=finding.severity,
        path=finding.path,
    )


def load_baseline(path: Path) -> list[BaselineEntry]:
    if not path.exists():
        return []
    return [BaselineEntry.model_validate(item) for item in json.loads(path.read_text("utf-8"))]


def save_baseline(path: Path, entries: list[BaselineEntry]) -> None:
    """Sorted, so a change shows up in review as added and removed lines only."""
    ordered = sorted(entries, key=lambda e: (e.target, e.tool, e.rule_id, e.path, e.fingerprint))
    path.parent.mkdir(parents=True, exist_ok=True)
    text = json.dumps([e.model_dump(mode="json") for e in ordered], indent=1)
    path.write_text(text + "\n", encoding="utf-8")


def updated_baseline(
    current: list[BaselineEntry],
    findings: list[Finding],
    runs: list[tuple[str, str]],
    *,
    keep: set[str],
    ignore_below: Severity,
) -> list[BaselineEntry]:
    """Replace the entries of every (target, tool) that was scanned in this session.

    Entries of scans that did not run are kept untouched, so updating after a partial run
    cannot silently delete the rest; entries of a non-reproducible tool are never dropped.
    Targets named in `keep` (our own code) are never baselined.
    """
    scanned = {(t, tool) for t, tool in runs if t not in keep}
    kept = [
        e for e in current if (e.target, e.tool) not in scanned or e.tool in NON_DETERMINISTIC_TOOLS
    ]
    fresh = [
        entry_of(f)
        for f in findings
        if (f.target, f.tool) in scanned and f.severity >= ignore_below
    ]
    return list({e.fingerprint: e for e in [*kept, *fresh]}.values())
