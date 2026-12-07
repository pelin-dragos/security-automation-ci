from typing import Any

from security_automation_ci.model import Kind, Severity
from security_automation_ci.sarif import fingerprint, normalise_path, parse_sarif, severity_of


def _document(*, rule: dict[str, Any], result: dict[str, Any]) -> dict[str, Any]:
    return {"runs": [{"tool": {"driver": {"name": "Demo", "rules": [rule]}}, "results": [result]}]}


def _result(line: int = 10, snippet: str = "eval($x)", level: str = "warning") -> dict[str, Any]:
    return {
        "ruleId": "demo.rule",
        "level": level,
        "message": {"text": "message"},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": "/src/app/a.php"},
                    "region": {"startLine": line, "snippet": {"text": snippet}},
                }
            }
        ],
    }


def test_parse_maps_the_fields_and_strips_the_mount_prefix() -> None:
    document = _document(
        rule={"id": "demo.rule", "shortDescription": {"text": "Use of eval"}},
        result=_result(),
    )

    [finding] = parse_sarif(document, target="sut-api")

    assert (finding.tool, finding.rule_id, finding.title) == ("demo", "demo.rule", "Use of eval")
    assert (finding.target, finding.path, finding.line) == ("sut-api", "app/a.php", 10)
    assert finding.severity is Severity.MEDIUM


def test_fingerprint_ignores_line_number_and_whitespace_but_not_the_code() -> None:
    rule = {"id": "demo.rule"}
    first = parse_sarif(_document(rule=rule, result=_result(line=10)), target="t")[0]
    indented = _result(line=99, snippet="    eval($x)\n")
    moved = parse_sarif(_document(rule=rule, result=indented), target="t")[0]
    changed = parse_sarif(_document(rule=rule, result=_result(snippet="eval($y)")), target="t")[0]

    assert first.fingerprint == moved.fingerprint
    assert first.fingerprint != changed.fingerprint


def test_fingerprint_depends_on_target_and_path() -> None:
    base = fingerprint("demo", "r", "a", "x.php", "code")
    assert base != fingerprint("demo", "r", "b", "x.php", "code")
    assert base != fingerprint("demo", "r", "a", "y.php", "code")


def test_severity_prefers_the_numeric_score_over_the_level() -> None:
    assert severity_of({"properties": {"security-severity": "9.8"}}, "note") is Severity.CRITICAL
    assert severity_of({"properties": {"security-severity": "7.0"}}, "note") is Severity.HIGH
    assert severity_of({"properties": {"security-severity": "4.3"}}, "error") is Severity.MEDIUM
    assert severity_of({"properties": {"security-severity": "2"}}, "error") is Severity.LOW
    assert severity_of({"properties": {"security-severity": "0"}}, "error") is Severity.INFO
    assert severity_of({"properties": {"security-severity": "n/a"}}, "error") is Severity.INFO


def test_severity_falls_back_to_the_level() -> None:
    assert severity_of({}, "error") is Severity.HIGH
    assert severity_of({}, "warning") is Severity.MEDIUM
    assert severity_of({}, "note") is Severity.LOW
    assert severity_of({}, None) is Severity.MEDIUM


def test_normalise_path_handles_windows_separators() -> None:
    assert normalise_path("\\src\\app\\a.php", ("/src",)) == "app/a.php"
    assert normalise_path("app/a.php", ("/src",)) == "app/a.php"


def test_level_is_read_from_the_rule_when_the_result_has_none() -> None:
    """Semgrep keeps the level in the rule's default configuration, not on each result."""
    result = _result()
    del result["level"]
    rule = {"id": "demo.rule", "defaultConfiguration": {"level": "error"}}

    [finding] = parse_sarif(_document(rule=rule, result=result), target="t")

    assert finding.severity is Severity.HIGH


def test_the_mount_prefix_of_our_own_rules_is_removed_from_the_rule_id() -> None:
    result = _result()
    result["ruleId"] = "rules.card-security-code-column"
    rule = {"id": "rules.card-security-code-column"}

    [finding] = parse_sarif(_document(rule=rule, result=result), target="t")

    assert finding.rule_id == "card-security-code-column"


def test_a_url_becomes_a_path_without_host_or_query() -> None:
    assert normalise_path("http://web/products/1?sort=name", ("/src",)) == "products/1"
    assert normalise_path("http://web", ("/src",)) == "/"


def test_the_title_falls_back_to_the_rule_name_as_zap_writes_it() -> None:
    rule = {"id": "10021", "name": "X-Content-Type-Options Header Missing"}
    result = _result()
    result["ruleId"] = "10021"

    [finding] = parse_sarif(_document(rule=rule, result=result), target="t")

    assert finding.title == "X-Content-Type-Options Header Missing"


def _trivy(message: str, rule_id: str = "CVE-1") -> dict[str, Any]:
    result = _result()
    result["ruleId"] = rule_id
    result["message"] = {"text": message}
    document = _document(rule={"id": rule_id}, result=result)
    document["runs"][0]["tool"]["driver"]["name"] = "Trivy"
    return document


def test_a_trivy_vulnerability_is_a_dependency_and_knows_whether_a_fix_exists() -> None:
    fixed = "Package: a\nInstalled Version: 1\nSeverity: HIGH\nFixed Version: 2.0\nLink: x"
    unfixed = "Package: a\nInstalled Version: 1\nSeverity: HIGH\nFixed Version: \nLink: x"

    [with_fix] = parse_sarif(_trivy(fixed), target="t")
    [without_fix] = parse_sarif(_trivy(unfixed), target="t")

    assert with_fix.kind is Kind.DEPENDENCY
    assert with_fix.fix_available is True
    assert without_fix.fix_available is False


def test_trivy_configuration_and_secret_findings_are_told_apart() -> None:
    config = _trivy("Artifact: Dockerfile\nType: dockerfile\nSeverity: HIGH", "DS-0002")
    secret = _trivy("Secret found: GitHub token", "github-pat")

    assert parse_sarif(config, target="t")[0].kind is Kind.CONFIG
    assert parse_sarif(secret, target="t")[0].kind is Kind.SECRET
    assert parse_sarif(config, target="t")[0].fix_available is None


def test_semgrep_and_zap_kinds_and_tool_names() -> None:
    semgrep = _document(rule={"id": "x"}, result=_result())
    semgrep["runs"][0]["tool"]["driver"]["name"] = "Semgrep OSS"
    secrets = _document(rule={"id": "generic.secrets.gitleaks.x"}, result=_result())
    secrets["runs"][0]["tool"]["driver"]["name"] = "Semgrep OSS"
    secrets["runs"][0]["results"][0]["ruleId"] = "generic.secrets.gitleaks.x"
    zap = _document(rule={"id": "10021"}, result=_result())
    zap["runs"][0]["tool"]["driver"]["name"] = "ZAP"
    zap["runs"][0]["results"][0]["ruleId"] = "10021"

    assert (parse_sarif(semgrep, target="t")[0].tool, parse_sarif(semgrep, target="t")[0].kind) == (
        "semgrep",
        Kind.SAST,
    )
    assert parse_sarif(secrets, target="t")[0].kind is Kind.SECRET
    assert parse_sarif(zap, target="t")[0].kind is Kind.DAST


def test_a_dynamic_alert_is_one_finding_per_rule_however_many_urls_it_was_seen_on() -> None:
    def zap_result(uri: str) -> dict[str, Any]:
        result = _result()
        result["ruleId"] = "10021"
        result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] = uri
        return result

    document = _document(rule={"id": "10021"}, result=zap_result("http://web/a"))
    document["runs"][0]["tool"]["driver"]["name"] = "ZAP"
    document["runs"][0]["results"].append(zap_result("http://web/b"))
    other = _document(rule={"id": "10021"}, result=zap_result("http://web/zzz"))
    other["runs"][0]["tool"]["driver"]["name"] = "ZAP"

    first = parse_sarif(document, target="api")
    again = parse_sarif(other, target="api")

    assert len(first) == 1
    assert first[0].fingerprint == again[0].fingerprint
    assert first[0].fingerprint != parse_sarif(other, target="ui")[0].fingerprint


def test_dependency_identity_ignores_the_order_of_fixed_versions() -> None:
    def fingerprint_of(package: str, fixed: str) -> str:
        message = f"Package: {package}\nInstalled Version: 1.0\nFixed Version: {fixed}"
        document = {
            "runs": [
                {
                    "tool": {"driver": {"name": "Trivy"}},
                    "results": [
                        {
                            "ruleId": "CVE-1",
                            "message": {"text": message},
                            "locations": [
                                {"physicalLocation": {"artifactLocation": {"uri": "a.lock"}}}
                            ],
                        }
                    ],
                }
            ]
        }
        return parse_sarif(document, target="t")[0].fingerprint

    assert fingerprint_of("a", "1.1, 2.0") == fingerprint_of("a", "2.0, 1.1")
    assert fingerprint_of("a", "1.1") != fingerprint_of("b", "1.1")
