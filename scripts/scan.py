"""Run the static and supply-chain scanners and write one findings file.

Usage: python scripts/scan.py [--tool semgrep|trivy|custom] [--path DIR] [target ...]

Raw SARIF goes to reports/static/<target>.<tool>.sarif; the normalised findings to
reports/static/findings.json. Without arguments every tool runs on every target.
"""

from __future__ import annotations

import argparse
import time
from dataclasses import replace
from pathlib import Path

from security_automation_ci.publish import trivy_database_version
from security_automation_ci.results import Results
from security_automation_ci.runners import REPORTS, run_tool
from security_automation_ci.sarif import load_sarif
from security_automation_ci.targets import TARGETS
from security_automation_ci.tracked_env import scan_tracked_env


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("targets", nargs="*", help=f"any of: {', '.join(TARGETS)}")
    parser.add_argument("--tool", choices=["semgrep", "trivy", "custom"], action="append")
    parser.add_argument(
        "--path",
        type=Path,
        help="scan this folder instead of the target's usual one (one target only; used by the "
        "reusable workflow, where the repository to scan is the caller's checkout)",
    )
    parser.add_argument(
        "--reuse", action="store_true", help="read existing SARIF files instead of scanning again"
    )
    args = parser.parse_args()

    names = args.targets or list(TARGETS)
    unknown = [name for name in names if name not in TARGETS]
    if unknown:
        parser.error(f"unknown target(s): {', '.join(unknown)}")
    if args.path and len(names) != 1:
        parser.error("--path needs exactly one target")
    results = Results()
    for name in names:
        target = replace(TARGETS[name], path=args.path.resolve()) if args.path else TARGETS[name]
        for tool in args.tool or target.tools:
            if args.tool and tool not in target.tools:
                continue
            started = time.monotonic()
            if tool == "custom":
                found = scan_tracked_env(target.path, name)
            else:
                sarif = REPORTS / f"{name}.{tool}.sarif"
                if not (args.reuse and sarif.exists()):
                    sarif = run_tool(tool, target)
                    results.seconds[f"{name}/{tool}"] = round(time.monotonic() - started, 1)
                found = load_sarif(sarif, target=name)
            results.runs.append((name, tool))
            results.findings += found
            print(
                f"{name:10} {tool:8} {len(found):4} findings  {time.monotonic() - started:5.0f} s"
            )
    results.save(REPORTS / "findings.json")
    if any(tool == "trivy" for _, tool in results.runs):  # recorded where Trivy really ran
        (REPORTS / "trivy-db.txt").write_text(trivy_database_version(), encoding="utf-8")


if __name__ == "__main__":
    main()
