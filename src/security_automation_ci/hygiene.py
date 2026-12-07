"""Checks and clean-up on raw SARIF files, before anything is gated, uploaded or published.

* `health` - did the scanner really analyse what it was pointed at?
* `redact`   - remove what must not leave this machine (code snippets, matched secret text).
* `rule_digest` - a fingerprint of the rule set that ran, to see rule drift between runs.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from fnmatch import fnmatch
from typing import Any

#: Semgrep reports a rule that could not analyse a snippet *embedded in a file* (for example a
#: shell script inside a workflow) as a warning. The file itself was parsed, so this is a known,
#: counted gap in one rule and not a reason to fail.
_NESTED = "When parsing a snippet as"
_REDACTED = "(removed before publishing)"


def _notifications(doc: dict[str, Any]) -> list[dict[str, Any]]:
    return [
        note
        for run in doc.get("runs", [])
        for invocation in run.get("invocations", [])
        for note in invocation.get("toolExecutionNotifications", [])
    ]


@dataclass(frozen=True)
class Health:
    #: Reasons the scan cannot be trusted; empty when it can.
    reasons: list[str]
    #: Rule-level gaps (a snippet inside a file that one rule could not read).
    nested: int
    #: Whole files the tool could not parse, accepted in advance for this target.
    unparsed: int


_FILE = re.compile(r"Syntax error at line /src/(?P<path>[^:\n]+):")


def health(doc: dict[str, Any], accepted_files: tuple[str, ...] = ()) -> Health:
    """Judge a raw SARIF file: did the tool really analyse what it was pointed at?

    A scan cannot be trusted when the tool says it did not succeed, reports an error, or could
    not parse a whole file (unless that file is accepted in advance, with the reason written
    next to the pattern). Silence on a file that was never analysed would look like a pass.
    """
    reasons: list[str] = []
    nested = unparsed = 0
    for run in doc.get("runs", []):
        for invocation in run.get("invocations", []):
            if invocation.get("executionSuccessful") is False:
                reasons.append("the tool reports that its execution failed")
    for note in _notifications(doc):
        text = str(note.get("message", {}).get("text", ""))
        first = text.splitlines()[0][:200] if text else "unknown error"
        file = _FILE.match(text)
        if note.get("level") == "error":
            reasons.append(first)
        elif _NESTED in text:
            nested += 1
        elif file and any(fnmatch(file["path"], pattern) for pattern in accepted_files):
            unparsed += 1
        elif "yntax error" in text or "Parse error" in text:
            reasons.append(first)
    return Health(reasons, nested, unparsed)


def redact(doc: dict[str, Any], run_id: str) -> dict[str, Any]:
    """Return a copy that is safe to publish and that code scanning keeps apart by `run_id`."""
    clean: dict[str, Any] = _strip(doc)
    for run in clean.get("runs", []):
        run["automationDetails"] = {"id": f"security-automation-ci/{run_id}/"}
    return clean


def _strip(value: Any) -> Any:
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            if key in ("snippet", "contextRegion"):
                continue
            if key == "uri" and isinstance(item, str):
                # The folder is mounted at /src in the scanner's container; code scanning needs
                # the path inside the repository.
                out[key] = item.removeprefix("/src/")
            elif key == "text" and isinstance(item, str):
                out[key] = _clean_message(item)
            else:
                out[key] = _strip(item)
        return out
    if isinstance(value, list):
        return [_strip(item) for item in value]
    return value


def _clean_message(text: str) -> str:
    """Drop the lines of a message that quote matched content (Trivy prints `Match: ...`)."""
    lines = [
        f"{line.split(':', 1)[0]}: {_REDACTED}" if line.startswith("Match:") else line
        for line in text.splitlines()
    ]
    return "\n".join(lines)


def rule_digest(doc: dict[str, Any]) -> tuple[int, str]:
    """Number of rules a run knew and a short digest of their ids (and versions where given)."""
    ids = sorted(
        f"{rule.get('id')}@{rule.get('properties', {}).get('version', '')}"
        for run in doc.get("runs", [])
        for rule in run.get("tool", {}).get("driver", {}).get("rules", [])
    )
    return len(ids), hashlib.sha256("\n".join(ids).encode()).hexdigest()[:16]
