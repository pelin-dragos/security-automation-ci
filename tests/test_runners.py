from pathlib import Path

import pytest

from security_automation_ci.runners import (
    image,
    semgrep_command,
    trivy_command,
    uncapped,
    zap_command,
)
from security_automation_ci.targets import ROOT, TARGETS


@pytest.mark.parametrize("tool", ["semgrep", "trivy", "zaproxy"])
def test_images_are_pinned_by_version_and_digest(tool: str) -> None:
    reference = image(tool)
    assert ":" in reference.split("@")[0]
    assert "@sha256:" in reference


def test_unknown_tool_is_an_error() -> None:
    with pytest.raises(KeyError):
        image("nmap")


@pytest.mark.parametrize("build", [semgrep_command, trivy_command])
def test_every_mount_comes_before_the_image_and_the_scanned_folder_is_read_only(build) -> None:  # type: ignore[no-untyped-def]
    command = build(TARGETS["sut-api"], "out.sarif")
    position = next(i for i, part in enumerate(command) if "@sha256:" in part)

    assert all(i < position for i, part in enumerate(command) if part == "-v")
    assert any(part.endswith(":/src:ro") for part in command[:position])


def test_semgrep_uses_our_rules_the_target_packs_and_never_sends_metrics() -> None:
    command = semgrep_command(TARGETS["sut-api"], "out.sarif")

    assert "--metrics=off" in command
    assert "/rules" in command
    assert "p/php" in command
    assert command[command.index("--exclude") + 1] == "vendor"


def test_semgrep_limits_a_target_to_its_include_patterns() -> None:
    command = semgrep_command(TARGETS["sut-compose"], "out.sarif")

    assert command[command.index("--include") + 1] == "docker-compose*.yml"


def test_trivy_skips_the_excluded_folders() -> None:
    command = trivy_command(TARGETS["project-2"], "out.sarif")

    assert "/src/.toolshop" in command
    assert "/src/node_modules" in command


def test_the_scanned_project_never_includes_the_other_clone_of_the_application() -> None:
    for name in ("project-1", "project-2", "project-3"):
        assert ".toolshop" in TARGETS[name].excludes


def test_zap_runs_inside_the_stack_network_and_keeps_credentials_in_the_environment(
    tmp_path: Path,
) -> None:
    plan = tmp_path / "plan.yaml"
    command = zap_command(plan, tmp_path, {"TOOLSHOP_ADMIN_PASSWORD": "x"}, "stack_default")

    assert command[:2] == ["--network", "stack_default"]
    assert "TOOLSHOP_ADMIN_PASSWORD=x" in command
    assert command[-4:] == ["zap.sh", "-cmd", "-autorun", "/zap/plan.yaml"]
    assert any(part.endswith(":/zap/plan.yaml:ro") for part in command)


def test_uncapped_raises_only_the_active_scan_cap() -> None:
    plan = (ROOT / "zap" / "api-scan.yaml").read_text(encoding="utf-8")

    full = uncapped(plan)

    assert "maxScanDurationInMins: 90" in full
    assert full.replace("maxScanDurationInMins: 90", "maxScanDurationInMins: 12") == plan


def test_uncapped_refuses_a_plan_without_a_cap() -> None:
    with pytest.raises(ValueError, match="exactly one"):
        uncapped("jobs: []")
