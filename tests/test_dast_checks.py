from typing import Any

from security_automation_ci.dast_checks import (
    check_authenticated,
    check_coverage,
    check_only_allowed_hosts,
    run_checks,
)


def _report(
    *, hosts: tuple[str, ...] = ("web",), ok: str = "62", endpoints: str = "68"
) -> dict[str, Any]:
    return {
        "site": [{"@host": host} for host in hosts],
        "insights": [
            {"key": "insight.code.2xx", "statistic": ok},
            {"key": "insight.endpoint.total", "statistic": endpoints},
        ],
    }


def test_a_report_for_the_local_host_only_passes() -> None:
    assert check_only_allowed_hosts(_report(), {"web"}).passed


def test_a_second_host_fails_and_is_named() -> None:
    check = check_only_allowed_hosts(
        _report(hosts=("web", "api.practicesoftwaretesting.com")), {"web"}
    )

    assert not check.passed
    assert "api.practicesoftwaretesting.com" in check.detail


def test_a_scan_that_mostly_saw_401_is_not_authenticated() -> None:
    assert not check_authenticated(_report(ok="12")).passed


def test_the_authentication_threshold_is_inclusive() -> None:
    assert check_authenticated(_report(ok="40")).passed
    assert not check_authenticated(_report(ok="39")).passed


def test_missing_insights_fail_instead_of_passing_silently() -> None:
    empty: dict[str, Any] = {"site": [{"@host": "web"}], "insights": []}

    assert not check_authenticated(empty).passed
    assert not check_coverage(empty).passed


def test_too_few_endpoints_fail() -> None:
    assert not check_coverage(_report(endpoints="30")).passed
    assert check_coverage(_report(endpoints="68")).passed


def test_run_checks_returns_all_three() -> None:
    assert [c.passed for c in run_checks(_report(), {"web"})] == [True, True, True]
