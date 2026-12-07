"""Prove that the gate blocks what it should, by planting known weaknesses.

Usage: python scripts/prove_gate.py

Builds a small throwaway project under reports/proof/ with one folder per case: a clean one and
four with a weakness planted on purpose. Every folder is scanned with the real scanners, the
findings go through the real gate as "our own code", and each case must end as expected. A gate
that has never been shown to say no is not evidence of anything.

Nothing planted is ever committed: the fake secrets are assembled at run time and live only in
the ignored reports/ folder.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from dataclasses import dataclass
from datetime import date
from pathlib import Path

from security_automation_ci.gate import Outcome, Verdict, evaluate
from security_automation_ci.policy import Policy
from security_automation_ci.results import Results
from security_automation_ci.runners import run_tool
from security_automation_ci.sarif import load_sarif
from security_automation_ci.targets import ROOT, Target
from security_automation_ci.tracked_env import scan_tracked_env

PROOF = ROOT / "reports" / "proof"
CLEAN_APP = '''"""A harmless handler: the query is parameterised."""

import sqlite3


def find_user(connection: sqlite3.Connection, name: str) -> list[tuple[str]]:
    cursor = connection.execute("SELECT name FROM users WHERE name = ?", (name,))
    return cursor.fetchall()
'''
CLEAN_WORKFLOW = """name: ci
on: pull_request
permissions:
  contents: read
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
      - run: echo "tests would run here"
"""
PLANTED_WORKFLOW = """name: ci
on: pull_request_target
jobs:
  greet:
    runs-on: ubuntu-latest
    steps:
      - name: greet
        run: |
          echo "Title: ${{ github.event.pull_request.title }}"
"""
INJECTABLE_APP = '''"""A Flask handler that puts request data straight into its query."""

import sqlite3

from flask import request


def find_user(connection: sqlite3.Connection) -> list[tuple[str]]:
    name = request.args.get("name")
    cursor = connection.cursor()
    cursor.execute("SELECT name FROM users WHERE name = '%s'" % name)
    return cursor.fetchall()
'''


@dataclass(frozen=True)
class Case:
    name: str
    files: dict[str, str]
    #: None = the gate must pass; otherwise a word that must appear in a blocking rule or reason
    expect_block: str | None


def cases() -> list[Case]:
    token = "ghp_" + "aB3dE5fG7h" * 3 + "iJ9kL1"  # looks like a GitHub token; assembled here
    clean = {"app.py": CLEAN_APP, ".github/workflows/ci.yml": CLEAN_WORKFLOW}
    return [
        Case("clean", clean, None),
        Case(
            "tracked-env-secret",
            {**clean, ".env": "JWT_SECRET=planted-not-a-real-secret\n"},
            "tracked-env-secret",
        ),
        Case("hardcoded-token", {**clean, "settings.py": f'GITHUB_TOKEN = "{token}"\n'}, "github"),
        Case(
            "vulnerable-dependency",
            {**clean, "requirements.txt": "urllib3==1.24.1\n"},
            "CVE",
        ),
        Case("injectable-query", {**clean, "app.py": INJECTABLE_APP}, "sql"),
        Case(
            "risky-workflow",
            {**clean, ".github/workflows/ci.yml": PLANTED_WORKFLOW},
            "github-actions",
        ),
    ]


def build(case: Case) -> Path:
    folder = PROOF / case.name
    for relative, text in case.files.items():
        path = folder / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return folder


def blocking_matches(verdicts: list[Verdict], word: str) -> bool:
    return any(
        v.outcome is Outcome.BLOCK and word.lower() in f"{v.rule_id} {v.reason}".lower()
        for v in verdicts
    )


def main() -> int:
    shutil.rmtree(PROOF, ignore_errors=True)
    plan = cases()
    for case in plan:
        build(case)
    subprocess.run(["git", "init", "-q"], cwd=PROOF, check=True)
    subprocess.run(["git", "add", "-A", "-f"], cwd=PROOF, check=True)

    target = Target(
        "proof",
        PROOF,
        ("p/owasp-top-ten", "p/secrets", "p/github-actions", "p/python", "p/sql-injection"),
        (),
        own_code=True,
    )
    findings = []
    for tool in ("semgrep", "trivy"):
        findings += load_sarif(run_tool(tool, target), target="proof")
    findings += scan_tracked_env(PROOF, "proof")

    policy = Policy.load(ROOT / "policy" / "policy.toml")
    failures = 0
    for case in plan:
        mine = [
            f.model_copy(update={"target": case.name})
            for f in findings
            if f.path.startswith(f"{case.name}/") or f.path == case.name
        ]
        runs = [(case.name, "semgrep"), (case.name, "trivy"), (case.name, "custom")]
        result = evaluate(
            Results(runs=runs, findings=mine),
            policy,
            [],
            [],
            today=date.today(),
            own_targets=frozenset({case.name}),
        )
        blocked = [v for v in result.verdicts if v.outcome is Outcome.BLOCK]
        if case.expect_block is None:
            ok = not blocked
            expectation = "passes"
        else:
            ok = blocking_matches(result.verdicts, case.expect_block)
            expectation = f"blocks on '{case.expect_block}'"
        failures += 0 if ok else 1
        detail = (
            ", ".join(sorted({v.rule_id.split(".")[-1][:40] for v in blocked})) or "nothing blocks"
        )
        print(f"[{'ok' if ok else 'FAIL'}] {case.name:22} expected: {expectation:34} got: {detail}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
