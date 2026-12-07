"""Checks that a dynamic scan was honest, run on ZAP's own report.

A scan can "succeed" and still be worthless: logged out the whole time, or pointed at the wrong
host. These checks turn the two mistakes found in early experiments into failures:
  * the document's `servers` list names the real deployed demo, which we do not own;
  * a scan without a valid session only ever sees 401 responses.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

# Calibrated by measurement: an anonymous scan of this API is dominated by 401 responses, the
# authenticated one measured 62% successful (2xx) responses.
MIN_SUCCESS_PERCENT = 40
# The OpenAPI document has 72 operations; some share a path, ZAP counted 68 endpoints.
MIN_ENDPOINTS = 60


@dataclass(frozen=True)
class Check:
    name: str
    passed: bool
    detail: str


def _insight(report: dict[str, Any], key: str) -> float | None:
    for item in report.get("insights", []):
        if item["key"] == key:
            return float(item["statistic"])
    return None


def check_only_allowed_hosts(report: dict[str, Any], allowed: set[str]) -> Check:
    hosts = {site["@host"] for site in report.get("site", [])}
    foreign = sorted(hosts - allowed)
    detail = f"hosts in the report: {sorted(hosts)}" if not foreign else f"foreign hosts: {foreign}"
    return Check("no host outside the local stack", not foreign, detail)


def check_authenticated(report: dict[str, Any]) -> Check:
    share = _insight(report, "insight.code.2xx")
    if share is None:
        return Check("scan was authenticated", False, "the report has no response-code insight")
    return Check(
        "scan was authenticated",
        share >= MIN_SUCCESS_PERCENT,
        f"{share:.0f}% of responses were 2xx (needs at least {MIN_SUCCESS_PERCENT}%)",
    )


def check_coverage(report: dict[str, Any]) -> Check:
    endpoints = _insight(report, "insight.endpoint.total")
    if endpoints is None:
        return Check("endpoints covered", False, "the report has no endpoint count")
    return Check(
        "endpoints covered",
        endpoints >= MIN_ENDPOINTS,
        f"{endpoints:.0f} endpoints scanned (needs at least {MIN_ENDPOINTS})",
    )


def run_checks(report: dict[str, Any], allowed_hosts: set[str]) -> list[Check]:
    return [
        check_only_allowed_hosts(report, allowed_hosts),
        check_authenticated(report),
        check_coverage(report),
    ]
