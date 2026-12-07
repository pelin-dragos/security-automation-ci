"""The gate: decide, finding by finding, what blocks, what warns and what is already known.

Order of the decision for one finding (the first rule that applies wins):
  1. below the tracked severity            -> IGNORED
  2. covered by a valid suppression         -> SUPPRESSED (and the suppression is listed)
  3. application under test                 -> BASELINED if known, otherwise BLOCK
  4. our own code                           -> BLOCK / WARN / ALLOWED by severity (and, for
                                               dependencies, by whether a fix exists)

Two further failures are not about a finding: an expired suppression, and a baselined finding that
the scan that could see it no longer reports (the application or a rule changed, so the baseline
must be reviewed; the same idea as a strict expected failure that starts to pass).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from enum import StrEnum

from security_automation_ci.baseline import NON_DETERMINISTIC_TOOLS, BaselineEntry
from security_automation_ci.model import Finding, Kind, Severity
from security_automation_ci.policy import Policy, Suppression
from security_automation_ci.results import Results


class Outcome(StrEnum):
    BLOCK = "block"
    WARN = "warn"
    ALLOWED = "allowed"
    BASELINED = "baselined"
    SUPPRESSED = "suppressed"
    IGNORED = "ignored"


@dataclass(frozen=True)
class Verdict:
    outcome: Outcome
    reason: str
    target: str
    tool: str
    rule_id: str
    path: str
    severity: Severity | None
    fingerprint: str


@dataclass(frozen=True)
class GateResult:
    verdicts: list[Verdict]

    def of(self, outcome: Outcome) -> list[Verdict]:
        return [v for v in self.verdicts if v.outcome is outcome]

    @property
    def passed(self) -> bool:
        return not self.of(Outcome.BLOCK)


def _verdict(finding: Finding, outcome: Outcome, reason: str) -> Verdict:
    return Verdict(
        outcome,
        reason,
        finding.target,
        finding.tool,
        finding.rule_id,
        finding.path,
        finding.severity,
        finding.fingerprint,
    )


def _own_code_outcome(finding: Finding, policy: Policy) -> tuple[Outcome, str]:
    severity = finding.severity
    if severity >= policy.own_block_at:
        if (
            policy.dependency_block_needs_fix
            and finding.kind is Kind.DEPENDENCY
            and finding.fix_available is False
        ):
            return Outcome.WARN, f"{severity.name.lower()} dependency finding with no fixed version"
        return Outcome.BLOCK, f"new {severity.name.lower()} finding in our own code"
    if severity >= policy.own_warn_at:
        return Outcome.WARN, f"{severity.name.lower()} finding in our own code"
    return Outcome.ALLOWED, "below the warning level"


def evaluate(
    results: Results,
    policy: Policy,
    baseline: list[BaselineEntry],
    suppressions: list[Suppression],
    *,
    today: date,
    own_targets: frozenset[str],
) -> GateResult:
    verdicts: list[Verdict] = []
    suppressed = {s.fingerprint: s for s in suppressions if s.expires >= today}
    known = {e.fingerprint for e in baseline}
    seen: set[str] = set()

    for finding in results.findings:
        if finding.fingerprint in seen:
            continue
        seen.add(finding.fingerprint)
        own = finding.target in own_targets
        floor = Severity.LOW if own else policy.sut_ignore_below
        if finding.severity < floor:
            verdicts.append(_verdict(finding, Outcome.IGNORED, "below the tracked severity"))
            continue
        if (s := suppressed.get(finding.fingerprint)) is not None:
            reason = f"suppressed by {s.owner} until {s.expires}: {s.reason}"
            verdicts.append(_verdict(finding, Outcome.SUPPRESSED, reason))
        elif not own:
            if finding.fingerprint in known:
                verdicts.append(
                    _verdict(finding, Outcome.BASELINED, "known finding of the application")
                )
            else:
                verdicts.append(
                    _verdict(finding, Outcome.BLOCK, "new finding, not in the baseline")
                )
        else:
            outcome, reason = _own_code_outcome(finding, policy)
            verdicts.append(_verdict(finding, outcome, reason))

    ran = set(results.runs)
    for entry in baseline:
        if entry.fingerprint in seen or (entry.target, entry.tool) not in ran:
            continue
        outcome = Outcome.WARN if entry.tool in NON_DETERMINISTIC_TOOLS else Outcome.BLOCK
        verdicts.append(
            Verdict(
                outcome,
                "baselined finding is no longer reported: review and remove it from the baseline",
                entry.target,
                entry.tool,
                entry.rule_id,
                entry.path,
                entry.severity,
                entry.fingerprint,
            )
        )

    for suppression in suppressions:
        if suppression.expires < today:
            verdicts.append(
                Verdict(
                    Outcome.BLOCK,
                    f"suppression by {suppression.owner} expired on {suppression.expires}",
                    "-",
                    "-",
                    "-",
                    "-",
                    None,
                    suppression.fingerprint,
                )
            )
        elif suppression.fingerprint not in seen:
            verdicts.append(
                Verdict(
                    Outcome.WARN,
                    "suppression matches no finding in this run: remove it if the finding is gone",
                    "-",
                    "-",
                    "-",
                    "-",
                    None,
                    suppression.fingerprint,
                )
            )
    return GateResult(verdicts)
