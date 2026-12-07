"""Read a SARIF file and turn its results into `Finding` objects.

Both Semgrep and Trivy write SARIF, but they fill it differently: Semgrep carries its own
match-based fingerprints, Trivy none. This module hides that, and gives every finding a
fingerprint that survives a change of line number, so the same finding is recognised in the next
run (the baseline depends on that).
"""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from security_automation_ci.model import Finding, Kind, Severity

# CVSS-style bands, the same ones GitHub uses for the `security-severity` property.
_BANDS = (
    (9.0, Severity.CRITICAL),
    (7.0, Severity.HIGH),
    (4.0, Severity.MEDIUM),
    (0.1, Severity.LOW),
)
_LEVELS = {
    "error": Severity.HIGH,
    "warning": Severity.MEDIUM,
    "note": Severity.LOW,
    "none": Severity.INFO,
}


def severity_of(rule: dict[str, Any], level: str | None) -> Severity:
    """Prefer the numeric `security-severity`; fall back to the SARIF level."""
    raw = (rule.get("properties") or {}).get("security-severity")
    if raw is not None:
        try:
            score = float(raw)
        except (TypeError, ValueError):
            score = 0.0
        for threshold, severity in _BANDS:
            if score >= threshold:
                return severity
        return Severity.INFO
    return _LEVELS.get(level or "warning", Severity.MEDIUM)


def normalise_path(uri: str, root_prefixes: tuple[str, ...]) -> str:
    """Make a location relative to the scanned root, with forward slashes.

    A URL (a dynamic scan) becomes its path without host and query, so the finding does not
    depend on the container name or on request parameters.
    """
    if "://" in uri:
        return urlparse(uri).path.lstrip("/") or "/"
    path = uri.replace("\\", "/")
    for prefix in root_prefixes:
        if path.startswith(prefix):
            path = path[len(prefix) :]
    return path.lstrip("/")


def fingerprint(tool: str, rule_id: str, target: str, path: str, evidence: str) -> str:
    """Hash of what identifies a finding, deliberately without the line number."""
    squeezed = re.sub(r"\s+", " ", evidence).strip()
    text = "\x1f".join((tool, rule_id, target, path, squeezed))
    return hashlib.sha256(text.encode()).hexdigest()[:16]


_FIXED = re.compile(r"^Fixed Version:[ \t]*(\S.*)$", re.MULTILINE)


_PACKAGE = re.compile(r"^(?:Package|Installed Version):.*$", re.MULTILINE)


def kind_of(tool: str, rule_id: str, message: str) -> Kind:
    """Which sort of finding this is. Trivy puts vulnerabilities, misconfigurations and secrets
    in one SARIF file with no explicit marker, so its message text decides."""
    if tool == "zap":
        return Kind.DAST
    if tool == "trivy":
        if "Installed Version:" in message:
            return Kind.DEPENDENCY
        return Kind.CONFIG if "Type:" in message else Kind.SECRET
    return Kind.SECRET if "secrets" in rule_id.split(".") else Kind.SAST


def parse_sarif(
    document: dict[str, Any], *, target: str, root_prefixes: tuple[str, ...] = ("/src",)
) -> list[Finding]:
    findings: list[Finding] = []
    seen_alerts: set[str] = set()
    for run in document.get("runs", []):
        driver = run["tool"]["driver"]
        tool = str(driver["name"]).lower().split()[0]  # "Semgrep OSS" -> "semgrep"
        rules = {rule["id"]: rule for rule in driver.get("rules", [])}
        for result in run.get("results", []):
            # Semgrep prefixes our own rules with the folder they are mounted from (/rules).
            rule_id = str(result["ruleId"]).removeprefix("rules.")
            rule = rules.get(result["ruleId"], {})
            level = result.get("level") or (rule.get("defaultConfiguration") or {}).get("level")
            location = result["locations"][0]["physicalLocation"]
            path = normalise_path(location["artifactLocation"]["uri"], root_prefixes)
            region = location.get("region", {})
            snippet = (region.get("snippet") or {}).get("text") or result["message"]["text"]
            message = result["message"]["text"]
            kind = kind_of(tool, rule_id, message)
            fix = bool(_FIXED.search(message)) if kind is Kind.DEPENDENCY else None
            if kind is Kind.DEPENDENCY:
                # Only the package and its version identify the finding. The rest of the message
                # is not stable: Trivy lists the fixed versions in a different order on every run.
                snippet = " ".join(_PACKAGE.findall(message))
            identity = fingerprint(tool, rule_id, target, path, snippet)
            if kind is Kind.DAST:
                # A dynamic scan reports one instance per URL it happened to visit, and which URLs
                # it visits changes between runs. The finding is the alert type on the target.
                identity = fingerprint(tool, rule_id, target, "", "")
                if identity in seen_alerts:
                    continue
                seen_alerts.add(identity)
            findings.append(
                Finding(
                    tool=tool,
                    rule_id=rule_id,
                    title=(rule.get("shortDescription") or {}).get("text")
                    or rule.get("name")
                    or rule_id,
                    severity=severity_of(rule, level),
                    target=target,
                    path=path,
                    line=region.get("startLine"),
                    fingerprint=identity,
                    kind=kind,
                    fix_available=fix,
                )
            )
    return findings


def load_sarif(
    path: Path, *, target: str, root_prefixes: tuple[str, ...] = ("/src",)
) -> list[Finding]:
    return parse_sarif(
        json.loads(path.read_text(encoding="utf-8")), target=target, root_prefixes=root_prefixes
    )
