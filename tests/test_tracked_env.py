import subprocess
from pathlib import Path

import pytest

from security_automation_ci.model import Severity
from security_automation_ci.tracked_env import is_env_file, scan_tracked_env, secret_names


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        (".env", True),
        ("sprint5/API/.env", True),
        (".env.production", True),
        (".env.example", False),
        (".env_template", False),
        (".env.sample", False),
        ("config/env.php", False),
    ],
)
def test_is_env_file(path: str, expected: bool) -> None:
    assert is_env_file(path) is expected


def test_secret_names_ignores_comments_empty_values_and_plain_settings() -> None:
    text = "\n".join(
        [
            "# JWT_SECRET=old",
            "APP_NAME=shop",
            "JWT_SECRET=abc123",
            "DB_PASSWORD=",
            "API_TOKEN=''",
            "export STRIPE_API_KEY = sk-test",
        ]
    )
    assert secret_names(text) == [(3, "JWT_SECRET"), (6, "STRIPE_API_KEY")]


def _git(folder: Path, *args: str) -> None:
    subprocess.run(["git", "-C", str(folder), *args], check=True, capture_output=True)


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    _git(tmp_path, "init", "-q")
    return tmp_path


def test_tracked_env_with_secret_is_reported_without_its_value(repo: Path) -> None:
    (repo / ".env").write_text("JWT_SECRET=do-not-leak-this\n", encoding="utf-8")
    _git(repo, "add", ".env")

    [finding] = scan_tracked_env(repo, "demo")

    assert (finding.rule_id, finding.severity, finding.path, finding.line) == (
        "tracked-env-secret",
        Severity.HIGH,
        ".env",
        1,
    )
    assert "do-not-leak-this" not in finding.model_dump_json()


def test_untracked_env_is_not_reported(repo: Path) -> None:
    (repo / ".env").write_text("JWT_SECRET=abc\n", encoding="utf-8")

    assert scan_tracked_env(repo, "demo") == []


def test_fingerprint_survives_a_line_change_but_not_a_different_variable(repo: Path) -> None:
    env = repo / ".env"
    env.write_text("JWT_SECRET=a\n", encoding="utf-8")
    _git(repo, "add", ".env")
    [before] = scan_tracked_env(repo, "demo")

    env.write_text("# moved down\nJWT_SECRET=b\n", encoding="utf-8")
    [after] = scan_tracked_env(repo, "demo")

    assert (before.line, after.line) == (1, 2)
    assert before.fingerprint == after.fingerprint
    env.write_text("OTHER_SECRET=b\n", encoding="utf-8")
    [other] = scan_tracked_env(repo, "demo")
    assert other.fingerprint != before.fingerprint
