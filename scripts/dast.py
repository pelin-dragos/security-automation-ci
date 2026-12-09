"""Run a dynamic (ZAP) scan against the local Toolshop stack and check that it was honest.

Usage: python scripts/dast.py {api|ui} [--reuse] [--full]

  api  authenticated active scan of the API from its OpenAPI document (about 13 minutes)
  ui   passive baseline of the UI (about 1 minute)

--full lets the API active scan run to its end (12 to 45 minutes, by machine) instead of stopping
at the 12-minute cap of the plan. The nightly job uses it: the capped scan misses alert types.

The stack must be running (`python scripts/toolshop.py up`). The API scan starts from freshly
seeded data and attacks a copy nobody cares about. Exit code 0 only when ZAP's own plan
succeeded, every honesty check passed and the stack still answers afterwards.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
import urllib.request

from security_automation_ci.dast_checks import Check, run_checks
from security_automation_ci.results import Results
from security_automation_ci.runners import run_zap, uncapped
from security_automation_ci.sarif import load_sarif
from security_automation_ci.targets import ROOT

REPORTS = ROOT / "reports" / "dynamic"
NETWORK = "toolshop-security-under-test_default"  # compose project name + "_default"
API_URL = "http://localhost:8091"

# The seeded administrator of the local, throwaway stack; the values are public in the upstream
# documentation. Override through the environment if the stack was seeded differently.
CREDENTIALS = {
    "TOOLSHOP_ADMIN_EMAIL": os.environ.get(
        "TOOLSHOP_ADMIN_EMAIL", "admin@practicesoftwaretesting.com"
    ),
    "TOOLSHOP_ADMIN_PASSWORD": os.environ.get("TOOLSHOP_ADMIN_PASSWORD", "welcome01"),
}

SCANS = {
    "api": {
        "plan": "api-scan",
        "target": "sut-api-dast",
        "hosts": {"web"},
        "environment": CREDENTIALS,
    },
    "ui": {"plan": "ui-baseline", "target": "sut-ui-dast", "hosts": {"ui"}, "environment": {}},
}


def stack_answers() -> bool:
    try:
        with urllib.request.urlopen(f"{API_URL}/products", timeout=10) as response:
            return bool(response.status == 200)
    except OSError:
        return False


def prepare_api() -> None:
    """Fresh data, and the OpenAPI document as a local file (the scan must not fetch it itself:
    the session header would be sent with the download and break it)."""
    subprocess.run([sys.executable, str(ROOT / "scripts" / "toolshop.py"), "reset"], check=True)
    REPORTS.mkdir(parents=True, exist_ok=True)
    with urllib.request.urlopen(f"{API_URL}/docs", timeout=30) as response:
        (REPORTS / "openapi.json").write_bytes(response.read())


def report_checks(name: str, report: dict[str, object], hosts: set[str]) -> list[Check]:
    checks = run_checks(report, hosts)
    return checks if name == "api" else checks[:1]  # the UI baseline sends no session or attack


def main() -> int:
    reuse = "--reuse" in sys.argv
    if reuse:
        sys.argv.remove("--reuse")
    full = "--full" in sys.argv
    if full:
        sys.argv.remove("--full")
    if len(sys.argv) != 2 or sys.argv[1] not in SCANS:
        print(__doc__)
        return 2
    name = sys.argv[1]
    scan = SCANS[name]
    plan = ROOT / "zap" / f"{scan['plan']}.yaml"
    seconds: dict[str, float] = {}
    previous = REPORTS / f"{plan.stem}.findings.json"
    if reuse and previous.exists():  # keep the timing of the run whose reports are read again
        seconds = Results.load(previous).seconds
    if reuse:  # read the reports of an earlier run, without scanning
        code = 0
    else:
        if not stack_answers():
            print(
                "The Toolshop stack does not answer; start it with `python scripts/toolshop.py up`."
            )
            return 2
        if name == "api":
            prepare_api()
        run_plan = plan
        if full and name == "api":  # a copy under reports/, the committed plan stays as it is
            run_plan = REPORTS / plan.name
            run_plan.write_text(uncapped(plan.read_text(encoding="utf-8")), encoding="utf-8")
        started = time.monotonic()
        code = run_zap(run_plan, REPORTS, dict(scan["environment"]), NETWORK)  # type: ignore[arg-type]
        seconds[f"{scan['target']}/zap"] = round(time.monotonic() - started, 1)
        print(f"ZAP plan {plan.name}: exit code {code} (log: reports/dynamic/{plan.stem}.log)")

    report = json.loads((REPORTS / f"{plan.stem}.json").read_text(encoding="utf-8"))
    checks = report_checks(name, report, scan["hosts"])  # type: ignore[arg-type]
    for check in checks:
        print(f"  [{'ok' if check.passed else 'FAIL'}] {check.name}: {check.detail}")
    healthy = stack_answers()
    print(f"  [{'ok' if healthy else 'FAIL'}] the stack still answers after the scan")

    findings = load_sarif(
        REPORTS / f"{plan.stem}.sarif.json", target=str(scan["target"]), root_prefixes=()
    )
    out = REPORTS / f"{plan.stem}.findings.json"
    Results(runs=[(str(scan["target"]), "zap")], findings=findings, seconds=seconds).save(out)
    print(f"  {len(findings)} findings written to {out.relative_to(ROOT)}")
    return 0 if code == 0 and healthy and all(c.passed for c in checks) else 1


if __name__ == "__main__":
    sys.exit(main())
