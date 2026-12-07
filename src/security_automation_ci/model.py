"""The one internal format every scanner result is turned into."""

from __future__ import annotations

from enum import IntEnum, StrEnum

from pydantic import BaseModel, ConfigDict


class Severity(IntEnum):
    """Ordered, so `severity >= Severity.HIGH` reads naturally in the policy."""

    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


class Kind(StrEnum):
    """What sort of weakness a finding is; the policy treats dependencies differently."""

    SAST = "sast"
    DEPENDENCY = "dependency"
    CONFIG = "config"
    SECRET = "secret"
    DAST = "dast"


class Finding(BaseModel):
    """One finding from one tool, independent of the tool that produced it."""

    model_config = ConfigDict(frozen=True)

    tool: str
    rule_id: str
    title: str
    severity: Severity
    target: str  # which scanned thing: "sut-api", "project-1", ...
    path: str  # relative to the target root, forward slashes
    line: int | None
    fingerprint: str  # stable across runs and across line changes (see sarif.fingerprint)
    kind: Kind
    #: For a dependency finding: does a fixed version exist? None when it does not apply.
    fix_available: bool | None = None
