"""A check the scanners miss: an environment file with secret values that is tracked by Git.

Why it exists: the upstream Toolshop commits `sprint5/API/.env`, including the JWT signing secret.
Trivy's default secret rules are pattern-based (known key formats) and do not flag a plain random
string, so the lab finding F-05 would go unnoticed. This check looks at *Git*, not at the content
shape: a `.env` file that is tracked and holds a non-empty value for a secret-looking name.

The value is never read into a finding or a report; only the file and the variable name are.
"""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

from security_automation_ci.model import Finding, Kind, Severity
from security_automation_ci.sarif import fingerprint

RULE_ID = "tracked-env-secret"
_ENV_FILE = re.compile(r"^\.env(\..+)?$")
_TEMPLATE = re.compile(r"example|template|sample", re.IGNORECASE)
_SECRET_NAME = re.compile(
    r"(SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|PRIVATE_KEY|APP_KEY)", re.IGNORECASE
)
_ASSIGNMENT = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")
_EMPTY_VALUES = {"", '""', "''", "null", "changeme", "change-me"}


def is_env_file(path: str) -> bool:
    name = Path(path).name
    return bool(_ENV_FILE.match(name)) and not _TEMPLATE.search(name)


def secret_names(text: str) -> list[tuple[int, str]]:
    """(line number, variable name) for every secret-looking variable that has a value."""
    found = []
    for number, line in enumerate(text.splitlines(), start=1):
        if line.lstrip().startswith("#"):
            continue
        match = _ASSIGNMENT.match(line)
        if match and _SECRET_NAME.search(match[1]) and match[2].lower() not in _EMPTY_VALUES:
            found.append((number, match[1]))
    return found


def tracked_files(folder: Path) -> list[str]:
    """Files Git tracks under `folder` (paths relative to it); empty if it is not a repository."""
    result = subprocess.run(
        ["git", "-C", str(folder), "ls-files", "-z", "--", "."],
        capture_output=True,
        text=True,
        check=False,
    )
    return [item for item in result.stdout.split("\0") if item] if result.returncode == 0 else []


def scan_tracked_env(folder: Path, target: str) -> list[Finding]:
    findings = []
    for relative in tracked_files(folder):
        if not is_env_file(relative):
            continue
        text = (folder / relative).read_text(encoding="utf-8", errors="replace")
        for line, name in secret_names(text):
            findings.append(
                Finding(
                    tool="custom",
                    rule_id=RULE_ID,
                    title="Environment file with a secret value is tracked by Git",
                    severity=Severity.HIGH,
                    target=target,
                    path=relative,
                    line=line,
                    fingerprint=fingerprint("custom", RULE_ID, target, relative, name),
                    kind=Kind.SECRET,
                )
            )
    return findings
