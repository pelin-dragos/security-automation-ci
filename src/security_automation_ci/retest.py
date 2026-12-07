"""Retest the six lab findings (F-01 to F-06) against the pinned application.

The GRC lab closed these findings on its own modified copy of Toolshop. Here they are re-checked
on upstream 2.0, by whichever tool can decide each one:
  * findings visible in the source or the configuration: the scanners and our own rules;
  * findings that are behaviour: the strict expected-failure tests of project 1, where
    "still failing as expected" means the weakness is still there, and a pass means it is fixed.
A result of "not automatable here" is an answer, with its reason, not a gap to hide.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass
from enum import StrEnum

from security_automation_ci.model import Finding
from security_automation_ci.tracked_env import secret_names


class Status(StrEnum):
    PRESENT = "still present"
    NOT_REPRODUCED = "not reproduced"
    NOT_AUTOMATABLE = "not automatable here"
    ERROR = "could not be checked"


@dataclass(frozen=True)
class Retest:
    finding_id: str
    title: str
    method: str
    status: Status
    evidence: str


def junit_outcomes(xml_text: str) -> dict[str, int]:
    """Count a JUnit report by what happened: xfailed (the weakness is there), passed, failed."""
    counts = {"xfailed": 0, "passed": 0, "failed": 0, "skipped": 0}
    for case in ET.fromstring(xml_text).iter("testcase"):
        marker = next(iter(case), None)
        if marker is None:
            counts["passed"] += 1
        elif marker.tag in ("failure", "error"):
            counts["failed"] += 1
        elif marker.get("type") == "pytest.xfail":
            counts["xfailed"] += 1
        else:
            counts["skipped"] += 1
    return counts


def status_from_defect_runs(runs: dict[str, dict[str, int]]) -> tuple[Status, str]:
    """`runs` maps a defect ID to the outcome counts of its tests."""
    evidence = "; ".join(
        f"{defect}: {c['xfailed']} still failing as expected, "
        f"{c['passed']} passed, {c['failed']} failed"
        for defect, c in runs.items()
    )
    if any(sum(c.values()) == 0 for c in runs.values()):
        return Status.ERROR, evidence + " (a defect selected no test)"
    if any(c["failed"] for c in runs.values()):
        return Status.ERROR, evidence
    if all(c["xfailed"] and not c["passed"] for c in runs.values()):
        return Status.PRESENT, evidence
    return Status.NOT_REPRODUCED, evidence


def static_retest(
    finding_id: str,
    title: str,
    method: str,
    findings: list[Finding],
    *,
    rule_ids: set[str],
    target: str,
) -> Retest:
    hits = [f for f in findings if f.target == target and f.rule_id in rule_ids]
    if hits:
        places = sorted({f"{f.path}:{f.line}" for f in hits})
        return Retest(
            finding_id, title, method, Status.PRESENT, f"{len(hits)} hit(s): " + ", ".join(places)
        )
    return Retest(finding_id, title, method, Status.NOT_REPRODUCED, "the rule no longer matches")


def secret_variable_names(env_text: str) -> str:
    """Names (never values) of the secret-looking variables in an environment file."""
    return ", ".join(name for _, name in secret_names(env_text))
