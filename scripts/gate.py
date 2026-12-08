"""Apply the security policy to the latest scan results.

Usage: python scripts/gate.py [--update-baseline] [--incomplete] [--today YYYY-MM-DD]

Reads reports/static/findings.json and reports/dynamic/*.findings.json (whichever exist), the
policy in policy/, and prints a summary. Exit code 1 when something blocks.

  --update-baseline   rewrite policy/baseline.json from this session's findings of the
                      application under test; review the diff before committing it
  --incomplete        a scan did not finish successfully: never report PASSED (CI passes this)
"""

from __future__ import annotations

import argparse
import sys
from datetime import date

from security_automation_ci.baseline import load_baseline, save_baseline, updated_baseline
from security_automation_ci.gate import evaluate
from security_automation_ci.policy import Policy, load_suppressions
from security_automation_ci.report import summary
from security_automation_ci.results import load_session
from security_automation_ci.targets import OWN_TARGETS, ROOT

POLICY = ROOT / "policy"
REPORTS = ROOT / "reports"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--update-baseline", action="store_true")
    parser.add_argument("--incomplete", action="store_true")
    parser.add_argument("--today", type=date.fromisoformat, default=date.today())
    args = parser.parse_args()

    results = load_session(REPORTS)
    if not results.runs:
        print("No scan results found: run scripts/scan.py and scripts/dast.py first.")
        return 2
    policy = Policy.load(POLICY / "policy.toml")
    baseline = load_baseline(POLICY / "baseline.json")

    if args.update_baseline:
        new = updated_baseline(
            baseline,
            results.findings,
            results.runs,
            keep=set(OWN_TARGETS),
            ignore_below=policy.sut_ignore_below,
        )
        save_baseline(POLICY / "baseline.json", new)
        print(f"Baseline: {len(baseline)} -> {len(new)} entries ({len(new) - len(baseline):+d}).")
        return 0

    suppressions, problems = load_suppressions(
        POLICY / "suppressions.toml", today=args.today, max_days=policy.suppression_max_days
    )
    result = evaluate(
        results, policy, baseline, suppressions, today=args.today, own_targets=OWN_TARGETS
    )
    text = summary(result, problems, incomplete=args.incomplete)
    (REPORTS / "gate").mkdir(parents=True, exist_ok=True)
    (REPORTS / "gate" / "summary.md").write_text(text, encoding="utf-8")
    print(text)
    return 0 if result.passed and not problems and not args.incomplete else 1


if __name__ == "__main__":
    sys.exit(main())
