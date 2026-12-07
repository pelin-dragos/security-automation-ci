"""What is scanned, and with which rules. Fixed values, kept in one place."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
AUTOMATION = ROOT.parent
TOOLSHOP = ROOT / ".toolshop"


@dataclass(frozen=True)
class Target:
    name: str
    path: Path
    #: Semgrep rule packs for this target (registry packs; the list is part of the policy).
    semgrep_packs: tuple[str, ...]
    #: Folders never scanned: installed dependencies, build output, local tool state.
    excludes: tuple[str, ...]
    #: Is this application code we are allowed to fix (own) or the application under test?
    own_code: bool
    #: When set, only files matching these globs are scanned (used for a few top-level files).
    includes: tuple[str, ...] = ()
    #: Which tools run on this target by default.
    tools: tuple[str, ...] = ("semgrep", "trivy", "custom")
    #: Files the scanner is known to be unable to parse; a parse failure anywhere else fails the
    #: scan. Each entry needs a reason in a comment next to it.
    unparsed: tuple[str, ...] = ()


_COMMON = ("p/owasp-top-ten", "p/secrets", "p/dockerfile", "p/github-actions")
_JS_EXCLUDES = (
    "node_modules", "dist", "coverage", "playwright-report", "test-results", ".git", ".toolshop",
)  # fmt: skip
_PY_EXCLUDES = (
    ".venv",
    "__pycache__",
    ".mypy_cache",
    ".ruff_cache",
    ".pytest_cache",
    ".git",
    "reports",
    ".toolshop",
)

TARGETS: dict[str, Target] = {
    "sut-api": Target(
        "sut-api",
        TOOLSHOP / "sprint5" / "API",
        (*_COMMON, "p/php", "p/sql-injection", "p/command-injection", "p/jwt"),
        ("vendor", "storage", "node_modules", ".git"),
        own_code=False,
    ),
    "sut-ui": Target(
        "sut-ui",
        TOOLSHOP / "sprint5" / "UI",
        (*_COMMON, "p/typescript", "p/javascript", "p/jwt"),
        _JS_EXCLUDES,
        own_code=False,
        # Angular templates (`*ngIf`, `[prop]`, `(event)`) are not valid HTML for Semgrep's parser,
        # so no rule has ever looked at them. Measured: 10 files in the pinned version.
        unparsed=("src/app/*.component.html",),
    ),
    "sut-compose": Target(
        "sut-compose",
        TOOLSHOP,
        (),
        ("sprint1", "sprint2", "sprint3", "sprint4", "sprint5", "node_modules", ".git"),
        own_code=False,
        includes=("docker-compose*.yml",),
        tools=("semgrep",),
    ),
    "project-1": Target(
        "project-1",
        AUTOMATION / "api-test-automation-pytest",
        (*_COMMON, "p/python"),
        _PY_EXCLUDES,
        own_code=True,
    ),
    "project-2": Target(
        "project-2",
        AUTOMATION / "ui-e2e-playwright",
        (*_COMMON, "p/typescript", "p/javascript"),
        _JS_EXCLUDES,
        own_code=True,
    ),
    "project-3": Target("project-3", ROOT, (*_COMMON, "p/python"), _PY_EXCLUDES, own_code=True),
}

#: Names of the targets that are our own code (held to the stricter rule).
OWN_TARGETS = frozenset(name for name, target in TARGETS.items() if target.own_code)
