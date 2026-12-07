from collections.abc import Iterable, Sequence
from datetime import timedelta

from security_automation_ci.baseline import entry_of
from security_automation_ci.gate import GateResult, Outcome, evaluate
from security_automation_ci.model import Finding, Kind, Severity
from security_automation_ci.policy import Policy, Suppression
from security_automation_ci.results import Results
from tests.conftest import TODAY, make_finding

OWN = frozenset({"project-1"})


def _run(
    findings: Iterable[Finding],
    policy: Policy,
    *,
    baseline: Sequence[Finding] = (),
    suppressions: Sequence[Suppression] = (),
    runs: list[tuple[str, str]] | None = None,
) -> GateResult:
    results = Results(runs=runs if runs is not None else [], findings=list(findings))
    return evaluate(
        results,
        policy,
        [entry_of(f) for f in baseline],
        list(suppressions),
        today=TODAY,
        own_targets=OWN,
    )


def _outcomes(result: GateResult) -> list[Outcome]:
    return [v.outcome for v in result.verdicts]


def test_a_new_sut_finding_blocks_and_a_known_one_does_not(policy: Policy) -> None:
    known = make_finding(fingerprint="known")
    new = make_finding(fingerprint="new")

    result = _run([known, new], policy, baseline=[known])

    assert {v.fingerprint: v.outcome for v in result.verdicts} == {
        "known": Outcome.BASELINED,
        "new": Outcome.BLOCK,
    }
    assert not result.passed


def test_info_findings_are_never_tracked(policy: Policy) -> None:
    result = _run([make_finding(severity=Severity.INFO)], policy)

    assert _outcomes(result) == [Outcome.IGNORED]
    assert result.passed


def test_low_sut_findings_are_tracked_so_they_need_a_baseline_entry(policy: Policy) -> None:
    result = _run([make_finding(severity=Severity.LOW)], policy)

    assert _outcomes(result) == [Outcome.BLOCK]


def test_own_code_blocks_at_high_warns_at_medium_allows_low(policy: Policy) -> None:
    findings = [
        make_finding(target="project-1", severity=Severity.CRITICAL, fingerprint="c"),
        make_finding(target="project-1", severity=Severity.HIGH, fingerprint="h"),
        make_finding(target="project-1", severity=Severity.MEDIUM, fingerprint="m"),
        make_finding(target="project-1", severity=Severity.LOW, fingerprint="l"),
        make_finding(target="project-1", severity=Severity.INFO, fingerprint="i"),
    ]

    result = _run(findings, policy)

    assert {v.fingerprint: v.outcome for v in result.verdicts} == {
        "c": Outcome.BLOCK,
        "h": Outcome.BLOCK,
        "m": Outcome.WARN,
        "l": Outcome.ALLOWED,
        "i": Outcome.IGNORED,
    }


def test_a_dependency_without_a_fix_warns_instead_of_blocking(policy: Policy) -> None:
    unfixable = make_finding(
        target="project-1", kind=Kind.DEPENDENCY, fix_available=False, fingerprint="u"
    )
    fixable = make_finding(
        target="project-1", kind=Kind.DEPENDENCY, fix_available=True, fingerprint="f"
    )

    result = _run([unfixable, fixable], policy)

    assert {v.fingerprint: v.outcome for v in result.verdicts} == {
        "u": Outcome.WARN,
        "f": Outcome.BLOCK,
    }


def test_the_baseline_does_not_excuse_our_own_code(policy: Policy) -> None:
    ours = make_finding(target="project-1", fingerprint="x")

    result = _run([ours], policy, baseline=[ours])

    assert _outcomes(result) == [Outcome.BLOCK]


def test_a_valid_suppression_excuses_a_finding_and_says_why(policy: Policy) -> None:
    finding = make_finding(target="project-1", fingerprint="x")
    suppression = Suppression("x", "pelin", "test harness only", TODAY + timedelta(days=30))

    result = _run([finding], policy, suppressions=[suppression])

    assert _outcomes(result) == [Outcome.SUPPRESSED]
    assert "test harness only" in result.verdicts[0].reason
    assert result.passed


def test_an_expired_suppression_blocks_and_the_finding_counts_again(policy: Policy) -> None:
    finding = make_finding(target="project-1", fingerprint="x")
    suppression = Suppression("x", "pelin", "old reason", TODAY - timedelta(days=1))

    result = _run([finding], policy, suppressions=[suppression])

    assert sorted(_outcomes(result), key=str) == [Outcome.BLOCK, Outcome.BLOCK]
    assert any("expired" in v.reason for v in result.verdicts)


def test_a_suppression_expiring_today_is_still_valid(policy: Policy) -> None:
    finding = make_finding(target="project-1", fingerprint="x")

    result = _run([finding], policy, suppressions=[Suppression("x", "p", "r", TODAY)])

    assert _outcomes(result) == [Outcome.SUPPRESSED]


def test_a_suppression_that_matches_nothing_warns(policy: Policy) -> None:
    result = _run([], policy, suppressions=[Suppression("gone", "p", "r", TODAY)])

    assert _outcomes(result) == [Outcome.WARN]
    assert result.passed


def test_a_baselined_finding_that_disappears_blocks_when_its_scan_ran(policy: Policy) -> None:
    gone = make_finding(fingerprint="gone")

    result = _run([], policy, baseline=[gone], runs=[("sut-api", "trivy")])

    assert _outcomes(result) == [Outcome.BLOCK]
    assert "no longer reported" in result.verdicts[0].reason


def test_a_baselined_finding_is_not_missing_if_its_scan_did_not_run(policy: Policy) -> None:
    gone = make_finding(fingerprint="gone")

    result = _run([], policy, baseline=[gone], runs=[("sut-ui", "trivy")])

    assert result.verdicts == []


def test_a_vanished_dynamic_finding_only_warns_because_dast_is_not_reproducible(
    policy: Policy,
) -> None:
    gone = make_finding(target="sut-api-dast", tool="zap", fingerprint="gone")

    result = _run([], policy, baseline=[gone], runs=[("sut-api-dast", "zap")])

    assert _outcomes(result) == [Outcome.WARN]


def test_the_same_fingerprint_is_judged_once(policy: Policy) -> None:
    twin = make_finding(fingerprint="same")

    assert len(_run([twin, twin], policy).verdicts) == 1
