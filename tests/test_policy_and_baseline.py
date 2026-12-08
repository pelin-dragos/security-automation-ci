from datetime import timedelta
from pathlib import Path

from security_automation_ci.baseline import (
    BaselineEntry,
    entry_of,
    load_baseline,
    save_baseline,
    updated_baseline,
)
from security_automation_ci.model import Severity
from security_automation_ci.policy import Policy, load_suppressions
from security_automation_ci.report import summary
from security_automation_ci.results import Results
from tests.conftest import TODAY, make_finding

POLICY_FILE = Path(__file__).parents[1] / "policy" / "policy.toml"


def test_the_committed_policy_file_loads_with_the_documented_values() -> None:
    policy = Policy.load(POLICY_FILE)

    assert policy.own_block_at is Severity.HIGH
    assert policy.own_warn_at is Severity.MEDIUM
    assert policy.sut_ignore_below is Severity.LOW
    assert policy.dependency_block_needs_fix is True
    assert policy.suppression_max_days == 180


def _write(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    return path


def test_valid_suppressions_are_accepted(tmp_path: Path) -> None:
    file = _write(
        tmp_path / "s.toml",
        '[[suppression]]\nfingerprint = "a"\nowner = "me"\nreason = "r"\nexpires = 2027-01-01\n',
    )

    accepted, problems = load_suppressions(file, today=TODAY, max_days=180)

    assert problems == []
    assert [(s.fingerprint, s.owner) for s in accepted] == [("a", "me")]


def test_suppressions_without_owner_or_reason_or_date_are_refused(tmp_path: Path) -> None:
    file = _write(
        tmp_path / "s.toml",
        '[[suppression]]\nfingerprint = "a"\nowner = "me"\nexpires = 2027-01-01\n'
        '[[suppression]]\nfingerprint = "b"\nreason = "r"\nexpires = 2027-01-01\n'
        '[[suppression]]\nfingerprint = "c"\nowner = "me"\nreason = "r"\n',
    )

    accepted, problems = load_suppressions(file, today=TODAY, max_days=180)

    assert accepted == []
    assert len(problems) == 3


def test_a_suppression_beyond_the_horizon_or_listed_twice_is_refused(tmp_path: Path) -> None:
    too_far = TODAY + timedelta(days=181)
    ok = TODAY + timedelta(days=180)
    file = _write(
        tmp_path / "s.toml",
        f'[[suppression]]\nfingerprint = "a"\nowner = "o"\nreason = "r"\nexpires = {too_far}\n'
        f'[[suppression]]\nfingerprint = "b"\nowner = "o"\nreason = "r"\nexpires = {ok}\n'
        f'[[suppression]]\nfingerprint = "b"\nowner = "o"\nreason = "r"\nexpires = {ok}\n',
    )

    accepted, problems = load_suppressions(file, today=TODAY, max_days=180)

    assert [s.fingerprint for s in accepted] == ["b"]
    assert len(problems) == 2
    assert "limit" in problems[0]
    assert "twice" in problems[1]


def test_a_missing_suppressions_file_means_none(tmp_path: Path) -> None:
    assert load_suppressions(tmp_path / "nope.toml", today=TODAY, max_days=180) == ([], [])


def test_baseline_round_trips_sorted_and_without_line_numbers(tmp_path: Path) -> None:
    path = tmp_path / "baseline.json"
    entries = [entry_of(make_finding(fingerprint="b")), entry_of(make_finding(fingerprint="a"))]

    save_baseline(path, entries)

    loaded = load_baseline(path)
    assert [e.fingerprint for e in loaded] == ["a", "b"]
    assert "line" not in path.read_text(encoding="utf-8")
    assert load_baseline(tmp_path / "missing.json") == []


def test_update_replaces_only_the_scans_that_ran_and_never_baselines_our_own_code() -> None:
    old_api = entry_of(make_finding(target="sut-api", fingerprint="old-api"))
    old_ui = entry_of(make_finding(target="sut-ui", fingerprint="old-ui"))
    findings = [
        make_finding(target="sut-api", fingerprint="new-api"),
        make_finding(target="sut-api", fingerprint="info", severity=Severity.INFO),
        make_finding(target="project-1", fingerprint="ours"),
    ]
    runs = [("sut-api", "trivy"), ("project-1", "trivy")]

    result = updated_baseline(
        [old_api, old_ui], findings, runs, keep={"project-1"}, ignore_below=Severity.LOW
    )

    assert sorted(e.fingerprint for e in result) == ["new-api", "old-ui"]


def test_results_merge_keeps_every_run_and_drops_duplicate_findings() -> None:
    one = Results(runs=[("a", "trivy")], findings=[make_finding(fingerprint="x")])
    two = Results(runs=[("a", "trivy"), ("b", "zap")], findings=[make_finding(fingerprint="x")])

    merged = one.merge(two)

    assert merged.runs == [("a", "trivy"), ("b", "zap")]
    assert len(merged.findings) == 1


def test_results_save_and_load(tmp_path: Path) -> None:
    results = Results(runs=[("a", "trivy")], findings=[make_finding()])

    results.save(tmp_path / "sub" / "r.json")

    assert Results.load(tmp_path / "sub" / "r.json") == results


def test_baseline_entry_is_a_plain_record() -> None:
    entry = entry_of(make_finding(rule_id="R", path="p"))

    assert isinstance(entry, BaselineEntry)
    assert (entry.rule_id, entry.path) == ("R", "p")


def test_the_summary_says_failed_and_names_what_blocks() -> None:
    from security_automation_ci.gate import evaluate

    policy = Policy.load(POLICY_FILE)
    results = Results(runs=[], findings=[make_finding(fingerprint="zzz")])
    result = evaluate(results, policy, [], [], today=TODAY, own_targets=frozenset())

    text = summary(result, ["a configuration problem"])

    assert text.startswith("# Security gate: FAILED")
    assert "zzz" in text
    assert "a configuration problem" in text


def test_the_summary_says_passed_when_nothing_blocks_and_truncates_long_tables() -> None:
    from security_automation_ci.gate import evaluate

    policy = Policy.load(POLICY_FILE)
    findings = [
        make_finding(target="project-1", severity=Severity.MEDIUM, fingerprint=f"w{i}")
        for i in range(45)
    ]
    result = evaluate(
        Results(runs=[], findings=findings),
        policy,
        [],
        [],
        today=TODAY,
        own_targets=frozenset({"project-1"}),
    )

    text = summary(result, [])

    assert text.startswith("# Security gate: PASSED")
    assert "… 5 more" in text


def test_an_incomplete_run_never_says_passed() -> None:
    from security_automation_ci.gate import evaluate

    policy = Policy.load(POLICY_FILE)
    clean = evaluate(Results(), policy, [], [], today=TODAY, own_targets=frozenset())
    blocked = evaluate(
        Results(findings=[make_finding(fingerprint="zzz")]),
        policy,
        [],
        [],
        today=TODAY,
        own_targets=frozenset(),
    )

    assert summary(clean, [], incomplete=True).startswith("# Security gate: INCOMPLETE")
    assert summary(blocked, [], incomplete=True).startswith("# Security gate: FAILED")


def test_a_dynamic_baseline_only_grows_on_update_because_absence_proves_nothing() -> None:
    old = entry_of(make_finding(target="sut-api-dast", tool="zap", fingerprint="old"))
    findings = [make_finding(target="sut-api-dast", tool="zap", fingerprint="new")]

    result = updated_baseline(
        [old], findings, [("sut-api-dast", "zap")], keep=set(), ignore_below=Severity.LOW
    )

    assert sorted(e.fingerprint for e in result) == ["new", "old"]
