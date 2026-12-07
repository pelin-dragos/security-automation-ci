"""Write docs/findings.md and docs/metrics.md from the latest scan session.

Usage: python scripts/build_register.py

Fails (exit 1) when a finding of severity low or above matches no rule in register/rules.toml, when
a triage verdict says "accepted" but no suppression exists, or when the retest result is missing.
"""

from __future__ import annotations

import json
import sys
from datetime import date

from security_automation_ci.baseline import load_baseline
from security_automation_ci.gate import evaluate
from security_automation_ci.policy import Policy, load_suppressions
from security_automation_ci.register import Register
from security_automation_ci.register_doc import findings_register, metrics_doc
from security_automation_ci.results import load_session
from security_automation_ci.retest import Retest, Status
from security_automation_ci.targets import OWN_TARGETS, ROOT
from security_automation_ci.triage import load_triage, missing_suppressions

REPORTS = ROOT / "reports"


def main() -> int:
    results = load_session(REPORTS)
    register = Register.load(ROOT / "register")
    policy = Policy.load(ROOT / "policy" / "policy.toml")
    baseline = load_baseline(ROOT / "policy" / "baseline.json")
    suppressions, problems = load_suppressions(
        ROOT / "policy" / "suppressions.toml",
        today=date.today(),
        max_days=policy.suppression_max_days,
    )
    decisions = load_triage(ROOT / "register" / "triage.toml")

    unmapped = register.unmapped(results.findings)
    unsuppressed = missing_suppressions(decisions, {s.fingerprint for s in suppressions})
    retest_file = REPORTS / "retest" / "result.json"
    if unmapped or unsuppressed or problems or not retest_file.exists():
        for f in unmapped:
            print(f"no rule maps {f.tool} {f.rule_id} ({f.target}); add one to register/rules.toml")
        for fingerprint in unsuppressed:
            print(f"triage says accepted but no suppression for {fingerprint}")
        for problem in problems:
            print(problem)
        if not retest_file.exists():
            print("run scripts/retest.py first")
        return 1

    retests = [
        Retest(r["finding_id"], r["title"], r["method"], Status(r["status"]), r["evidence"])
        for r in json.loads(retest_file.read_text(encoding="utf-8"))
    ]
    gate = evaluate(
        results, policy, baseline, suppressions, today=date.today(), own_targets=OWN_TARGETS
    )
    docs = ROOT / "docs"
    (docs / "findings.md").write_text(
        findings_register(
            register, results, baseline, suppressions, decisions, retests, OWN_TARGETS, gate
        ),
        encoding="utf-8",
    )
    (docs / "metrics.md").write_text(
        metrics_doc(results, OWN_TARGETS, decisions, gate, len(baseline)), encoding="utf-8"
    )
    print("wrote docs/findings.md and docs/metrics.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
