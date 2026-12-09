"""Run the scanners as pinned container images, read-only on the scanned folder.

The image references come from `tool-versions.txt`, so there is one place to update them.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
from pathlib import Path

from security_automation_ci.hygiene import health
from security_automation_ci.targets import ROOT, Target

REPORTS = ROOT / "reports" / "static"
#: Where Trivy keeps its vulnerability database: a named volume locally, a folder on a CI runner
#: (so the runner can cache it between runs).
TRIVY_CACHE = os.environ.get("TRIVY_CACHE_DIR", "security-automation-ci-trivy-cache")


def image(name: str) -> str:
    """Return the pinned reference (`repo:version@digest`) of a tool from tool-versions.txt."""
    for line in (ROOT / "tool-versions.txt").read_text(encoding="utf-8").splitlines():
        if line and not line.startswith("#") and name in line.split(":")[0]:
            return line.strip()
    raise KeyError(name)


def _docker(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", "run", "--rm", *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def semgrep_command(target: Target, output_name: str) -> list[str]:
    command = [
        "-v", f"{target.path}:/src:ro",
        "-v", f"{REPORTS}:/out",
        "-v", f"{ROOT / 'rules'}:/rules:ro",
        image("semgrep"),
        "semgrep", "scan", "--metrics=off", "--sarif", "--output", f"/out/{output_name}",
        "--config", "/rules",
    ]  # fmt: skip
    for pack in target.semgrep_packs:
        command += ["--config", pack]
    for folder in target.excludes:
        command += ["--exclude", folder]
    for pattern in target.includes:
        command += ["--include", pattern]
    return [*command, "/src"]


def trivy_command(target: Target, output_name: str) -> list[str]:
    command = [
        "-v", f"{target.path}:/src:ro",
        "-v", f"{REPORTS}:/out",
        "-v", f"{TRIVY_CACHE}:/root/.cache",
        image("trivy"),
        "fs", "--scanners", "vuln,misconfig,secret", "--format", "sarif",
        "--output", f"/out/{output_name}",
    ]  # fmt: skip
    for folder in target.excludes:
        command += ["--skip-dirs", f"/src/{folder}"]
    return [*command, "/src"]


def run_tool(tool: str, target: Target) -> Path:
    """Run one tool on one target; return the SARIF path. Exit codes 0 and 1 mean 'ran'."""
    REPORTS.mkdir(parents=True, exist_ok=True)
    output_name = f"{target.name}.{tool}.sarif"
    build = {"semgrep": semgrep_command, "trivy": trivy_command}[tool]
    result = _docker(*build(target, output_name))
    output = REPORTS / output_name
    if not output.exists():
        raise RuntimeError(f"{tool} on {target.name} produced no report:\n{result.stderr[-2000:]}")
    verdict = health(json.loads(output.read_text(encoding="utf-8")), target.unparsed)
    if verdict.reasons:
        shown = "; ".join(verdict.reasons[:5])
        raise RuntimeError(f"{tool} on {target.name} cannot be trusted: {shown}")
    return output


def uncapped(plan_text: str, minutes: int = 90) -> str:
    """The same plan with the active scan's cap raised so far that it ends by itself.

    Measured: it completes in about 45 minutes on a developer machine, 12 on a GitHub runner.
    The remaining cap is only a backstop against a scan that never ends.
    """
    text, changed = re.subn(r"maxScanDurationInMins: \d+", f"maxScanDurationInMins: {minutes}",
                            plan_text)  # fmt: skip
    if changed != 1:
        raise ValueError("the plan must have exactly one active scan cap")
    return text


def zap_command(
    plan: Path, report_dir: Path, environment: dict[str, str], network: str
) -> list[str]:
    """`docker run` arguments for a ZAP automation plan inside the stack's own network.

    On that network the scan can only name the stack's services; credentials travel as
    environment variables and are never written into the plan file.
    """
    command = ["--network", network]
    for name, value in environment.items():
        command += ["-e", f"{name}={value}"]
    return [
        *command,
        "-v", f"{report_dir}:/zap/wrk:rw",
        "-v", f"{plan}:/zap/plan.yaml:ro",
        image("zaproxy"),
        "zap.sh", "-cmd", "-autorun", "/zap/plan.yaml",
    ]  # fmt: skip


def run_zap(plan: Path, report_dir: Path, environment: dict[str, str], network: str) -> int:
    """Run a plan; returns ZAP's exit code (0 = the plan, including its own checks, succeeded)."""
    report_dir.mkdir(parents=True, exist_ok=True)
    result = _docker(*zap_command(plan, report_dir, environment, network))
    (report_dir / f"{plan.stem}.log").write_text(result.stdout + result.stderr, encoding="utf-8")
    return result.returncode
