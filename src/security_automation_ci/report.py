"""A short Markdown summary of a gate result, for the job summary and the Pages report."""

from __future__ import annotations

from security_automation_ci.gate import GateResult, Outcome, Verdict

_ROWS = 40


def _table(verdicts: list[Verdict]) -> list[str]:
    header = "| Target | Tool | Rule | Path | Severity | Why | Fingerprint |"
    lines = [header, "|---|---|---|---|---|---|---|"]
    for v in verdicts[:_ROWS]:
        severity = v.severity.name.lower() if v.severity is not None else "-"
        cells = [
            v.target,
            v.tool,
            v.rule_id[-50:],
            v.path[:50],
            severity,
            v.reason,
            f"`{v.fingerprint}`",
        ]
        lines.append("| " + " | ".join(cells) + " |")
    if len(verdicts) > _ROWS:
        lines.append(f"| … {len(verdicts) - _ROWS} more | | | | | | |")
    return lines


def summary(result: GateResult, problems: list[str], *, incomplete: bool = False) -> str:
    """`incomplete`: a scan did not finish successfully, so a clean result proves nothing."""
    counts = {outcome: len(result.of(outcome)) for outcome in Outcome}
    status = "INCOMPLETE" if incomplete else "PASSED"
    if not result.passed or problems:
        status = "FAILED"
    lines = [f"# Security gate: {status}", ""]
    if incomplete:
        lines += ["A scan did not finish successfully, so this does not cover everything.", ""]
    lines.append(" · ".join(f"{outcome.value}: {count}" for outcome, count in counts.items()))
    if problems:
        lines += ["", "## Configuration problems", *[f"- {p}" for p in problems]]
    for outcome, title in (
        (Outcome.BLOCK, "Blocking"),
        (Outcome.WARN, "Warnings"),
        (Outcome.SUPPRESSED, "Suppressed"),
    ):
        found = result.of(outcome)
        if found:
            lines += ["", f"## {title} ({len(found)})", "", *_table(found)]
    return "\n".join(lines) + "\n"
