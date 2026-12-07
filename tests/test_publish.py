"""Health checks, redaction, publishing and the HTML page."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from security_automation_ci import publish
from security_automation_ci.html_report import to_html
from security_automation_ci.hygiene import health, redact, rule_digest
from security_automation_ci.results import Results, load_session
from security_automation_ci.targets import TARGETS


def doc(*notes: tuple[str, str], success: bool = True, rules: int = 2) -> dict[str, Any]:
    return {
        "runs": [
            {
                "tool": {"driver": {"rules": [{"id": f"r{i}"} for i in range(rules)]}},
                "invocations": [
                    {
                        "executionSuccessful": success,
                        "toolExecutionNotifications": [
                            {"level": level, "message": {"text": text}} for level, text in notes
                        ],
                    }
                ],
                "results": [
                    {
                        "message": {"text": "Type: x\nMatch: ghp_secret\nSeverity: HIGH"},
                        "locations": [
                            {"physicalLocation": {"region": {"snippet": {"text": "token=abc"}}}}
                        ],
                    }
                ],
            }
        ]
    }


def test_clean_run_is_healthy() -> None:
    assert health(doc()).reasons == []


def test_failed_execution_and_error_level_are_reasons() -> None:
    assert health(doc(success=False)).reasons
    assert health(doc(("error", "boom\nmore"))).reasons == ["boom"]


def test_nested_snippet_gap_is_counted_not_failed() -> None:
    note = ("warning", "Syntax error at line /src/a.yml:3:\n When parsing a snippet as Bash for x")
    verdict = health(doc(note))
    assert (verdict.reasons, verdict.nested) == ([], 1)


def test_unparsed_file_fails_unless_accepted_in_advance() -> None:
    note = ("warning", "Syntax error at line /src/src/app/x.component.html:4:\n bad")
    assert health(doc(note)).reasons
    verdict = health(doc(note), ("src/app/*.component.html",))
    assert (verdict.reasons, verdict.unparsed) == ([], 1)


def test_sut_ui_accepts_only_its_angular_templates() -> None:
    assert TARGETS["sut-ui"].unparsed == ("src/app/*.component.html",)
    assert all(not t.unparsed for name, t in TARGETS.items() if name != "sut-ui")


def test_note_without_text_is_an_error_reason() -> None:
    assert health(doc(("error", ""))).reasons == ["unknown error"]


def test_redact_removes_snippets_and_matched_text_and_sets_the_category() -> None:
    clean = redact(doc(), "project-3/trivy")
    text = json.dumps(clean)
    assert "token=abc" not in text
    assert "ghp_secret" not in text
    assert clean["runs"][0]["automationDetails"]["id"] == "security-automation-ci/project-3/trivy/"
    assert "Severity: HIGH" in text


def test_rule_digest_changes_with_the_rule_set() -> None:
    assert rule_digest(doc(rules=2))[0] == 2
    assert rule_digest(doc(rules=2)) != rule_digest(doc(rules=3))
    assert rule_digest(doc(rules=2)) == rule_digest(doc(rules=2))


def write(path: Path, content: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(content), encoding="utf-8")


def test_publish_sarif_splits_code_scanning_and_skips_proof_and_its_own_output(
    tmp_path: Path,
) -> None:
    reports = tmp_path / "reports"
    write(reports / "static" / "a" / "project-3.semgrep.sarif", doc())
    write(reports / "static" / "b" / "sut-api.trivy.sarif", doc())
    write(reports / "static" / "proof.semgrep.sarif", doc())
    out = reports / "public"
    infos = publish.publish_sarif(reports, out, "project-3")
    again = publish.publish_sarif(reports, out, "project-3")  # its own output is not re-read
    assert (
        [i.name for i in infos] == ["project-3/semgrep", "sut-api/trivy"] == [i.name for i in again]
    )
    assert sorted(p.name for p in (out / "all").iterdir()) == [
        "project-3.semgrep.sarif",
        "sut-api.trivy.sarif",
    ]
    assert [p.name for p in (out / "code-scanning").iterdir()] == ["project-3.semgrep.sarif"]


def test_versions_markdown_lists_scans_and_images() -> None:
    infos = [publish.RunInfo("sut-api/trivy", 98, "abc", 0, 0)]
    results = Results(seconds={"sut-api/trivy": 2.0})
    text = publish.versions_markdown(infos, "2026-01-01", results)
    assert "| sut-api/trivy | 2.0 | 98 | `abc` | 0 | 0 |" in text
    assert "semgrep:" in text
    assert "2026-01-01" in text


def test_trivy_database_version(monkeypatch: pytest.MonkeyPatch) -> None:
    class Done:
        stdout = '{"UpdatedAt": "2026-12-06"}'

    monkeypatch.setattr(subprocess, "run", lambda *a, **k: Done())
    assert publish.trivy_database_version() == "2026-12-06"
    Done.stdout = "not json"
    assert publish.trivy_database_version() == "unknown"


def test_html_escapes_and_renders_tables_and_lists() -> None:
    page = to_html("# T <b>\n\n- one `x`\n\n| A | B |\n|---|---|\n| <i> | 2 |\ntext\n", "t")
    assert "<h1>T &lt;b&gt;</h1>" in page
    assert "<li>one <code>x</code></li>" in page
    assert "<th>A</th>" in page
    assert "<td>&lt;i&gt;</td>" in page
    assert "<p>text</p>" in page
    assert "<b>" not in page.replace("&lt;b&gt;", "")


def test_summary_page_joins_both_parts() -> None:
    assert "<h2>Tool versions</h2>" in publish.summary_page("# Gate\n", "## Tool versions\n")


def test_load_session_reads_one_findings_file_per_downloaded_artifact(tmp_path: Path) -> None:
    for name in ("static-a", "static-b"):
        Results(runs=[(name, "semgrep")]).save(tmp_path / "static" / name / "findings.json")
    assert load_session(tmp_path).runs == [("static-a", "semgrep"), ("static-b", "semgrep")]


def test_run_tool_refuses_a_report_that_cannot_be_trusted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from security_automation_ci import runners

    monkeypatch.setattr(runners, "REPORTS", tmp_path)
    sarif = tmp_path / "project-3.semgrep.sarif"
    bad = doc(("warning", "Syntax error at line /src/main.py:1:\n bad"))
    monkeypatch.setattr(runners, "_docker", lambda *a: write(sarif, bad))
    with pytest.raises(RuntimeError, match="cannot be trusted"):
        runners.run_tool("semgrep", TARGETS["project-3"])
    monkeypatch.setattr(runners, "_docker", lambda *a: write(sarif, doc()))
    assert runners.run_tool("semgrep", TARGETS["project-3"]).name == "project-3.semgrep.sarif"
    (tmp_path / "project-3.trivy.sarif").unlink(missing_ok=True)
    monkeypatch.setattr(runners, "_docker", lambda *a: type("R", (), {"stderr": ""})())
    with pytest.raises(RuntimeError, match="no report"):
        runners.run_tool("trivy", TARGETS["project-3"])


def test_recorded_trivy_database_lists_each_distinct_date(tmp_path: Path) -> None:
    assert publish.recorded_trivy_database(tmp_path) == "unknown"
    for name, day in (("a", "2026-12-06"), ("b", "2026-12-06"), ("c", "2026-12-05")):
        (tmp_path / name).mkdir()
        (tmp_path / name / "trivy-db.txt").write_text(day, encoding="utf-8")
    assert publish.recorded_trivy_database(tmp_path) == "2026-12-05, 2026-12-06"


def test_redact_makes_paths_relative_to_the_repository() -> None:
    raw = {"runs": [{"results": [{"uri": "/src/.github/ci.yml"}]}]}
    assert redact(raw, "t/x")["runs"][0]["results"][0]["uri"] == ".github/ci.yml"
