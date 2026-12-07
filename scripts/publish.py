"""Prepare what is uploaded or published: redacted SARIF, versions and an HTML summary.

Usage: python scripts/publish.py [--code-scanning TARGET]

Reads the raw reports under reports/ and writes reports/public/:
  all/*.sarif            redacted SARIF of every scan (kept as a workflow artifact)
  code-scanning/*.sarif  only TARGET's SARIF, for GitHub code scanning
  index.html             the gate summary, tool versions and scan table
"""

from __future__ import annotations

import argparse

from security_automation_ci.publish import (
    publish_sarif,
    recorded_trivy_database,
    summary_page,
    versions_markdown,
)
from security_automation_ci.results import load_session
from security_automation_ci.targets import ROOT

REPORTS = ROOT / "reports"
PUBLIC = REPORTS / "public"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--code-scanning", metavar="TARGET")
    args = parser.parse_args()

    infos = publish_sarif(REPORTS, PUBLIC, args.code_scanning)
    gate = REPORTS / "gate" / "summary.md"
    gate_text = gate.read_text(encoding="utf-8") if gate.exists() else "# Security gate: not run\n"
    page = summary_page(
        gate_text, versions_markdown(infos, recorded_trivy_database(REPORTS), load_session(REPORTS))
    )
    (PUBLIC / "index.html").write_text(page, encoding="utf-8")
    print(
        f"{len(infos)} SARIF files redacted; summary in {(PUBLIC / 'index.html').relative_to(ROOT)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
