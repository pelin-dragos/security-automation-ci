"""What one scanning session produced: the findings *and* which scans actually ran.

The list of runs matters. A scan that ran and found nothing looks the same as a scan that never
ran if only findings are stored, and the gate must tell them apart: a baselined finding is only
"gone" if the scan that could see it did run.
"""

from __future__ import annotations

import json
from pathlib import Path

from pydantic import BaseModel, Field

from security_automation_ci.model import Finding


class Results(BaseModel):
    runs: list[tuple[str, str]] = Field(default_factory=list)  # (target, tool)
    findings: list[Finding] = Field(default_factory=list)
    #: Wall-clock seconds per scan, keyed "target/tool"; only for scans that really ran.
    seconds: dict[str, float] = Field(default_factory=dict)

    def merge(self, other: Results) -> Results:
        runs = sorted({*self.runs, *other.runs})
        by_fingerprint = {f.fingerprint: f for f in [*self.findings, *other.findings]}
        return Results(
            runs=runs,
            findings=list(by_fingerprint.values()),
            seconds={**self.seconds, **other.seconds},
        )

    def save(self, path: Path) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(self.model_dump_json(indent=2), encoding="utf-8")

    @classmethod
    def load(cls, path: Path) -> Results:
        return cls.model_validate(json.loads(path.read_text(encoding="utf-8")))


def load_session(reports: Path) -> Results:
    """Everything the scanners wrote under `reports/`: the static runs and each dynamic run.

    In CI each static target is scanned by its own job, so `static/` may hold one
    `findings.json` per downloaded artifact, in sub-folders.
    """
    results = Results()
    paths = [
        *sorted((reports / "static").rglob("findings.json")),
        *sorted((reports / "dynamic").glob("*.findings.json")),
    ]
    for path in paths:
        if path.exists():
            results = results.merge(Results.load(path))
    return results
