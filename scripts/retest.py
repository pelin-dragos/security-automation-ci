"""Retest the six lab findings against the pinned Toolshop 2.0.

Usage: python scripts/retest.py

Needs the stack running and the latest static scan (scripts/scan.py). Writes
reports/retest/result.json. The behaviour findings are decided by project 1's strict
expected-failure tests, run one defect at a time.
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from pathlib import Path

from security_automation_ci.results import load_session
from security_automation_ci.retest import (
    Retest,
    Status,
    junit_outcomes,
    secret_variable_names,
    static_retest,
    status_from_defect_runs,
)
from security_automation_ci.targets import AUTOMATION, ROOT, TARGETS

PROJECT_1 = AUTOMATION / "api-test-automation-pytest"


def defect_outcomes(defect: str) -> dict[str, int]:
    with tempfile.TemporaryDirectory() as folder:
        report = Path(folder) / "junit.xml"
        subprocess.run(
            ["uv", "run", "pytest", "tests/api", "--defect", defect, "-q", "-p", "no:cacheprovider",
             f"--junitxml={report}"],
            cwd=PROJECT_1, capture_output=True, check=False,
        )  # fmt: skip
        return junit_outcomes(report.read_text(encoding="utf-8")) if report.exists() else {}


def behaviour_retest(finding_id: str, title: str, defects: list[str]) -> Retest:
    method = "project 1 strict expected-failure tests for " + ", ".join(defects)
    runs = {
        defect: defect_outcomes(defect) or {"xfailed": 0, "passed": 0, "failed": 0, "skipped": 0}
        for defect in defects
    }
    status, evidence = status_from_defect_runs(runs)
    return Retest(finding_id, title, method, status, evidence)


def main() -> int:
    results = load_session(ROOT / "reports")
    findings = results.findings
    env_file = TARGETS["sut-api"].path / ".env"
    names = (
        secret_variable_names(env_file.read_text(encoding="utf-8")) if env_file.exists() else "?"
    )

    outcomes = [
        Retest(
            "F-01",
            "Another customer's invoice PDF can be downloaded",
            "none",
            Status.NOT_AUTOMATABLE,
            "the PDF is made by a background job that this stack does not run "
            "(same limit as DEF-013 and DEF-014 in project 1)",
        ),
        behaviour_retest(
            "F-02",
            "Catalogue write route passes the request on without a token",
            ["DEF-017", "DEF-018"],
        ),
        static_retest(
            "F-03",
            "Database accepts the default root password from the host",
            "our two Semgrep rules on the upstream compose files",
            findings,
            rule_ids={"database-port-published", "database-default-root-password"},
            target="sut-compose",
        ),
        static_retest(
            "F-04",
            "Card security codes are stored after payment",
            "our Semgrep rule on the migrations",
            findings,
            rule_ids={"card-security-code-column"},
            target="sut-api",
        ),
        static_retest(
            "F-05",
            "Signing secret for access tokens is committed to the repository",
            f"our Git-based check (variables with a value: {names})",
            findings,
            rule_ids={"tracked-env-secret"},
            target="sut-api",
        ),
        behaviour_retest(
            "F-06",
            "Password reset sets a fixed password and e-mails it; replies reveal accounts",
            ["DEF-037", "DEF-005"],
        ),
    ]
    out = ROOT / "reports" / "retest"
    out.mkdir(parents=True, exist_ok=True)
    (out / "result.json").write_text(
        json.dumps([{**r.__dict__, "status": r.status.value} for r in outcomes], indent=2),
        encoding="utf-8",
    )
    for r in outcomes:
        print(f"{r.finding_id}  {r.status.value:22}  {r.evidence[:110]}")
    return 0 if all(r.status in (Status.PRESENT, Status.NOT_AUTOMATABLE) for r in outcomes) else 1


if __name__ == "__main__":
    sys.exit(main())
