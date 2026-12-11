from pathlib import Path

import pytest

from security_automation_ci.baseline import entry_of
from security_automation_ci.gate import evaluate
from security_automation_ci.model import Kind, Severity
from security_automation_ci.policy import Policy, Suppression
from security_automation_ci.register import Register
from security_automation_ci.register_doc import findings_register, metrics_doc
from security_automation_ci.results import Results, load_session
from security_automation_ci.retest import (
    Retest,
    Status,
    junit_outcomes,
    secret_variable_names,
    static_retest,
    status_from_defect_runs,
)
from security_automation_ci.triage import (
    Decision,
    false_positive_share,
    load_triage,
    missing_suppressions,
)
from tests.conftest import TODAY, make_finding

ROOT = Path(__file__).parents[1]


@pytest.fixture(scope="module")
def register() -> Register:
    return Register.load(ROOT / "register")


# --- the mapping ---------------------------------------------------------------------------------


def test_the_committed_mapping_loads_and_every_control_and_risk_it_names_exists(
    register: Register,
) -> None:
    assert register.rules
    assert "8.8" in register.controls
    assert "R-12" in register.risks


def test_a_rule_that_names_an_unknown_control_is_refused(tmp_path: Path) -> None:
    for name in ("controls.toml", "risks.toml"):
        (tmp_path / name).write_text(
            '["8.8"]\ntitle = "x"\n' if name == "controls.toml" else "", "utf-8"
        )
    (tmp_path / "rules.toml").write_text(
        '[[rule]]\nlabel = "x"\nkind = "dependency"\ncontrols = ["9.9"]\nrisk = "none"\n', "utf-8"
    )

    with pytest.raises(ValueError, match=r"unknown control 9.9"):
        Register.load(tmp_path)


def test_a_rule_that_names_an_unknown_risk_is_refused(tmp_path: Path) -> None:
    (tmp_path / "controls.toml").write_text('["8.8"]\ntitle = "x"\n', "utf-8")
    (tmp_path / "risks.toml").write_text("", "utf-8")
    (tmp_path / "rules.toml").write_text(
        '[[rule]]\nlabel = "x"\nkind = "dependency"\ncontrols = ["8.8"]\nrisk = "R-99"\n', "utf-8"
    )

    with pytest.raises(ValueError, match="unknown risk R-99"):
        Register.load(tmp_path)


def test_a_dependency_maps_to_vulnerability_management_and_its_risk(register: Register) -> None:
    c = register.classify(make_finding(kind=Kind.DEPENDENCY))

    assert c is not None
    assert (c.controls, c.risk, c.origin) == (("8.8",), "R-12", "application")


def test_the_first_matching_rule_wins_and_origin_can_be_harness(register: Register) -> None:
    ui_header = make_finding(target="sut-ui-dast", tool="zap", rule_id="10038", kind=Kind.DAST)
    api_header = make_finding(target="sut-api-dast", tool="zap", rule_id="10038", kind=Kind.DAST)

    assert register.classify(ui_header).origin == "harness"  # type: ignore[union-attr]
    assert register.classify(api_header).origin == "application"  # type: ignore[union-attr]


def test_the_lab_finding_rules_map_to_their_own_risks(register: Register) -> None:
    def risk(rule_id: str) -> str | None:
        c = register.classify(make_finding(rule_id=rule_id, tool="semgrep"))
        return c.risk if c else None

    assert risk("tracked-env-secret") == "R-01"
    assert risk("card-security-code-column") == "R-02"
    assert risk("database-port-published") == "R-03"


def test_unmapped_lists_only_tracked_findings_nobody_explains(register: Register) -> None:
    strange = make_finding(rule_id="never-seen", tool="semgrep", kind=Kind.SAST)
    quiet = make_finding(rule_id="never-seen-info", severity=Severity.INFO, kind=Kind.SAST)

    assert register.unmapped([strange, quiet]) == [strange]


# --- triage ---------------------------------------------------------------------------------------


def test_the_committed_triage_file_loads_and_every_acceptance_has_a_suppression() -> None:
    decisions = load_triage(ROOT / "register" / "triage.toml")
    from security_automation_ci.policy import load_suppressions

    suppressions, problems = load_suppressions(
        ROOT / "policy" / "suppressions.toml", today=TODAY, max_days=180
    )

    assert decisions
    assert problems == []
    assert missing_suppressions(decisions, {s.fingerprint for s in suppressions}) == []


def test_triage_refuses_unknown_verdicts_and_duplicates(tmp_path: Path) -> None:
    bad = tmp_path / "bad.toml"
    bad.write_text('[[triage]]\nfingerprint = "a"\nverdict = "meh"\nnote = "n"\n', "utf-8")
    twice = tmp_path / "twice.toml"
    twice.write_text(
        '[[triage]]\nfingerprint = "a"\nverdict = "accepted-risk"\nnote = "n"\n' * 2, "utf-8"
    )

    with pytest.raises(ValueError, match="unknown verdict"):
        load_triage(bad)
    with pytest.raises(ValueError, match="twice"):
        load_triage(twice)


def test_an_accepted_verdict_without_a_suppression_is_reported() -> None:
    decisions = [
        Decision("a", "accepted-risk", ""),
        Decision("b", "real-fix-planned", ""),
        Decision("c", "false-positive-in-context", ""),
    ]

    assert missing_suppressions(decisions, {"c"}) == ["a"]


def test_false_positive_share() -> None:
    assert false_positive_share([]) == 0.0
    decisions = [Decision("a", "false-positive-in-context", ""), Decision("b", "accepted-risk", "")]
    assert false_positive_share(decisions) == 0.5
    # A repaired finding was a real one: it stays in the denominator.
    assert (
        false_positive_share([*decisions, Decision("c", "fixed", ""), Decision("d", "fixed", "")])
        == 0.25
    )


# --- retest ---------------------------------------------------------------------------------------

_JUNIT = (
    '<testsuite><testcase name="a"><skipped type="pytest.xfail"/></testcase>'
    '<testcase name="b"/><testcase name="c"><failure/></testcase>'
    '<testcase name="d"><skipped type="pytest.skip"/></testcase></testsuite>'
)


def test_junit_outcomes_tell_apart_xfail_pass_fail_and_skip() -> None:
    assert junit_outcomes(_JUNIT) == {"xfailed": 1, "passed": 1, "failed": 1, "skipped": 1}


def _counts(xfailed: int = 0, passed: int = 0, failed: int = 0) -> dict[str, int]:
    return {"xfailed": xfailed, "passed": passed, "failed": failed, "skipped": 0}


def test_a_defect_that_still_fails_as_expected_means_the_weakness_is_present() -> None:
    status, evidence = status_from_defect_runs({"DEF-1": _counts(xfailed=4)})

    assert status is Status.PRESENT
    assert "DEF-1: 4 still failing as expected" in evidence


def test_a_defect_whose_test_passes_means_it_was_not_reproduced() -> None:
    assert (
        status_from_defect_runs({"DEF-1": _counts(xfailed=1, passed=1)})[0] is Status.NOT_REPRODUCED
    )


def test_a_failed_or_empty_run_is_an_error_not_a_verdict() -> None:
    assert status_from_defect_runs({"DEF-1": _counts(failed=1)})[0] is Status.ERROR
    assert status_from_defect_runs({"DEF-1": _counts()})[0] is Status.ERROR


def test_static_retest_reports_where_it_hit_or_that_the_rule_no_longer_matches() -> None:
    hit = make_finding(target="sut-api", rule_id="r1", path="a.php")
    present = static_retest("F-9", "t", "m", [hit], rule_ids={"r1"}, target="sut-api")
    gone = static_retest("F-9", "t", "m", [], rule_ids={"r1"}, target="sut-api")

    assert present.status is Status.PRESENT
    assert "a.php" in present.evidence
    assert gone.status is Status.NOT_REPRODUCED


def test_secret_variable_names_never_include_values() -> None:
    names = secret_variable_names("APP_NAME=x\nJWT_SECRET=hunter2\nDB_PASSWORD=pw\n")

    assert names == "JWT_SECRET, DB_PASSWORD"
    assert "hunter2" not in names


# --- documents -----------------------------------------------------------------------------------


def test_the_register_and_metrics_documents_render_from_a_small_session(register: Register) -> None:
    policy = Policy.load(ROOT / "policy" / "policy.toml")
    app = make_finding(kind=Kind.DEPENDENCY, fingerprint="app")
    ours = make_finding(
        target="project-1",
        severity=Severity.HIGH,
        fingerprint="ours",
        tool="semgrep",
        rule_id="use-defused-xml-parse",
    )
    results = Results(
        runs=[("sut-api", "trivy"), ("project-1", "semgrep")],
        findings=[app, ours],
        seconds={"sut-api/trivy": 15.0},
    )
    suppression = Suppression("ours", "pelin", "reason", TODAY)
    decisions = [Decision("ours", "accepted-risk", "n")]
    own = frozenset({"project-1"})
    gate = evaluate(results, policy, [entry_of(app)], [suppression], today=TODAY, own_targets=own)
    retests = [Retest(f"F-0{i}", "t", "m", Status.PRESENT, "e") for i in range(1, 7)]

    text = findings_register(
        register, results, [entry_of(app)], [suppression], decisions, retests, own, gate
    )
    metrics = metrics_doc(results, own, decisions, gate, 1)

    assert "## 1. The six lab findings" in text
    assert "accepted-risk: n" in text
    assert "Vulnerable dependency" in text
    assert "R-12" in text
    assert "| sut-api/trivy | 15 |" in metrics
    assert "baseline size: 1".lower() in metrics.lower()


def test_a_baselined_finding_the_run_did_not_report_is_listed_and_the_count_adds_up(
    register: Register,
) -> None:
    policy = Policy.load(ROOT / "policy" / "policy.toml")
    seen = make_finding(kind=Kind.DEPENDENCY, fingerprint="seen")
    # The same dynamic alert on two URLs: one baseline entry, counted once.
    alert = make_finding(
        target="sut-api-dast", tool="zap", rule_id="10038", kind=Kind.DAST, fingerprint="alert"
    )
    gone = make_finding(
        target="sut-api-dast", tool="zap", rule_id="40018", kind=Kind.DAST, fingerprint="gone"
    )
    results = Results(
        runs=[("sut-api", "trivy"), ("sut-api-dast", "zap")],
        findings=[seen, alert, alert.model_copy(update={"path": "other"})],
        seconds={},
    )
    baseline = [entry_of(seen), entry_of(alert), entry_of(gone)]
    own = frozenset({"project-1"})
    gate = evaluate(results, policy, baseline, [], today=TODAY, own_targets=own)
    retests = [Retest(f"F-0{i}", "t", "m", Status.PRESENT, "e") for i in range(1, 7)]

    text = findings_register(register, results, baseline, [], [], retests, own, gate)

    assert "3 findings are in the baseline. 2 were reported in this run" in text
    assert "1 was not reported and is listed after the table" in text
    assert "| 40018 | zap | sut-api-dast | high |" in text
    section = text.split("## 3.")[1].split("## 4.")[0]
    rows = [r for r in section.splitlines() if r.startswith("| ") and "| Origin |" not in r]
    counts = [int(r.split("|")[3]) for r in rows if r.split("|")[3].strip().isdigit()]
    assert sum(counts) == 2


def test_load_session_merges_the_static_and_dynamic_files(tmp_path: Path) -> None:
    (tmp_path / "static").mkdir()
    (tmp_path / "dynamic").mkdir()
    Results(runs=[("a", "trivy")], findings=[make_finding(fingerprint="1")]).save(
        tmp_path / "static" / "findings.json"
    )
    Results(runs=[("b", "zap")], findings=[make_finding(fingerprint="2")]).save(
        tmp_path / "dynamic" / "x.findings.json"
    )

    merged = load_session(tmp_path)

    assert merged.runs == [("a", "trivy"), ("b", "zap")]
    assert len(merged.findings) == 2
    assert Retest("F", "t", "m", Status.ERROR, "e").status is Status.ERROR
