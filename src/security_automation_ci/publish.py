"""What leaves the runner: redacted SARIF, the tool and rule versions, and an HTML summary."""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass
from pathlib import Path

from security_automation_ci.html_report import to_html
from security_automation_ci.hygiene import health, redact, rule_digest
from security_automation_ci.results import Results
from security_automation_ci.runners import TRIVY_CACHE, image
from security_automation_ci.targets import TARGETS


@dataclass(frozen=True)
class RunInfo:
    name: str  # "<target>/<tool>"
    rules: int
    rule_digest: str
    nested_gaps: int
    unparsed_files: int


def publish_sarif(reports: Path, out: Path, code_scanning_target: str | None) -> list[RunInfo]:
    """Write a redacted copy of every raw SARIF file under `reports` into `out`.

    `out/all` holds everything (kept as an artifact). `out/code-scanning` holds only the target
    whose files live in the repository that uploads it: for any other target the paths would
    point at files that do not exist there.
    """
    infos: list[RunInfo] = []
    for sarif in sorted(reports.rglob("*.sarif")):
        if out in sarif.parents:
            continue
        target, tool = sarif.name.removesuffix(".sarif").rsplit(".", 1)
        if target == "proof":
            continue
        doc = json.loads(sarif.read_text(encoding="utf-8"))
        verdict = health(doc, TARGETS[target].unparsed if target in TARGETS else ())
        count, digest = rule_digest(doc)
        infos.append(RunInfo(f"{target}/{tool}", count, digest, verdict.nested, verdict.unparsed))
        clean = json.dumps(redact(doc, f"{target}/{tool}"), indent=1)
        for folder in ("all", "code-scanning") if target == code_scanning_target else ("all",):
            (out / folder).mkdir(parents=True, exist_ok=True)
            (out / folder / sarif.name).write_text(clean, encoding="utf-8")
    return infos


def trivy_database_version() -> str:
    """Build date of the vulnerability database in the cache; 'unknown' if it cannot be read."""
    cache = TRIVY_CACHE
    result = subprocess.run(
        ["docker", "run", "--rm", "-v", f"{cache}:/c:ro", "--entrypoint", "cat", image("trivy"),
         "/c/trivy/db/metadata.json"],
        capture_output=True, text=True, check=False,
    )  # fmt: skip
    try:
        return str(json.loads(result.stdout).get("UpdatedAt", "unknown"))
    except ValueError:
        return "unknown"


def recorded_trivy_database(reports: Path) -> str:
    """The database date recorded by the scan jobs (one file per job; they may differ)."""
    found = {p.read_text(encoding="utf-8") for p in reports.rglob("trivy-db.txt")}
    return ", ".join(sorted(found)) or "unknown"


def versions_markdown(infos: list[RunInfo], trivy_db: str, results: Results) -> str:
    lines = ["## Tool versions", ""]
    lines += [f"- `{image(tool)}`" for tool in ("semgrep", "trivy", "zaproxy")]
    lines += [f"- Trivy vulnerability database updated: {trivy_db}", ""]
    lines += [
        "## Scans",
        "",
        "| Scan | Seconds | Rules | Rule-set digest | Rule-level gaps | Unparsed files |",
        "|---|---|---|---|---|---|",
    ]
    for info in infos:
        seconds = results.seconds.get(info.name, "-")
        lines.append(
            f"| {info.name} | {seconds} | {info.rules} | `{info.rule_digest}` "
            f"| {info.nested_gaps} | {info.unparsed_files} |"
        )
    lines += [
        "",
        "Semgrep rule packs are fetched from the registry at run time; the digest changes when "
        "the set of rules changes, so a surprising new finding can be traced to a rule update.",
    ]
    return "\n".join(lines) + "\n"


def summary_page(gate_markdown: str, versions: str) -> str:
    return to_html(gate_markdown + "\n" + versions, "Security gate")
