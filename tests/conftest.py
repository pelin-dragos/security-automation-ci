from datetime import date

import pytest

from security_automation_ci.model import Finding, Kind, Severity
from security_automation_ci.policy import Policy

TODAY = date(2026, 12, 6)


@pytest.fixture
def policy() -> Policy:
    return Policy(
        sut_ignore_below=Severity.LOW,
        own_block_at=Severity.HIGH,
        own_warn_at=Severity.MEDIUM,
        dependency_block_needs_fix=True,
        suppression_max_days=180,
    )


def make_finding(
    *,
    target: str = "sut-api",
    tool: str = "trivy",
    rule_id: str = "CVE-1",
    severity: Severity = Severity.HIGH,
    kind: Kind = Kind.SAST,
    fix_available: bool | None = None,
    path: str = "composer.lock",
    fingerprint: str = "aaaa",
) -> Finding:
    return Finding(
        tool=tool,
        rule_id=rule_id,
        title=rule_id,
        severity=severity,
        target=target,
        path=path,
        line=1,
        fingerprint=fingerprint,
        kind=kind,
        fix_available=fix_available,
    )
