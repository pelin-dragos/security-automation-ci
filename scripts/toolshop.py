"""Manage the Toolshop application under test (API and UI, as scan targets).

Usage: python scripts/toolshop.py {fetch|up|reset|down}

  fetch  clone the upstream sources at the pinned tag into .toolshop/
  up     fetch, build, install PHP dependencies, start the stack, seed the database
  reset  drop and re-seed the database (clean data between runs)
  down   stop the stack and remove its volumes

The version is pinned twice on purpose (tag and commit): the commit check fails loudly
if the tag is ever moved upstream.
"""

from __future__ import annotations

import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLONE_DIR = ROOT / ".toolshop"
COMPOSE_FILE = ROOT / "docker" / "compose.yml"

REPO_URL = "https://github.com/testsmith-io/practice-software-testing.git"
TAG = "2.0"  # last upstream release published under the MIT license
COMMIT = "fbe6d4165262001eccec0a39d08c3567fa154192"

READY_URL = "http://localhost:8091/products"
READY_TIMEOUT_SECONDS = 180


def run(*command: str) -> str:
    result = subprocess.run(command, check=True, capture_output=True, text=True)
    return result.stdout.strip()


def compose(*args: str) -> None:
    subprocess.run(["docker", "compose", "-f", str(COMPOSE_FILE), *args], check=True)


def fetch() -> None:
    if not CLONE_DIR.exists():
        print(f"Cloning Toolshop {TAG} into {CLONE_DIR} ...")
        run("git", "clone", "--depth", "1", "--branch", TAG, REPO_URL, str(CLONE_DIR))
    head = run("git", "-C", str(CLONE_DIR), "rev-parse", "HEAD")
    if head != COMMIT:
        sys.exit(
            f"Unexpected commit in {CLONE_DIR}: {head} (expected {COMMIT}). Remove the folder."
        )


def reset() -> None:
    """Drop and re-seed the database, then empty the application cache.

    The cache matters: Toolshop caches product listings in files under the cloned sources, which
    outlive `down --volumes`. Without clearing it, a freshly seeded database is shadowed by
    product and brand IDs from an earlier seed, and lookups by those IDs fail.
    """
    compose("exec", "-T", "laravel-api", "php", "artisan", "migrate:fresh", "--seed", "--force")
    compose("exec", "-T", "laravel-api", "php", "artisan", "cache:clear")


def wait_until_ready() -> None:
    deadline = time.monotonic() + READY_TIMEOUT_SECONDS
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(READY_URL, timeout=5) as response:
                if response.status == 200:
                    print("Toolshop API is ready.")
                    return
        except (urllib.error.URLError, TimeoutError):
            pass
        time.sleep(2)
    sys.exit(f"Toolshop API did not become ready within {READY_TIMEOUT_SECONDS}s.")


def up() -> None:
    """Start everything, in the order the pieces depend on each other."""
    fetch()  # sources at the pinned tag and commit
    compose("build")  # PHP and nginx images
    compose("--profile", "setup", "run", "--rm", "composer")  # PHP libraries, once
    compose("up", "-d", "--wait")  # `--wait` blocks until every healthcheck passes
    reset()  # known data before the first test
    wait_until_ready()  # last guard: the API itself answers, not only the containers


def down() -> None:
    # `--volumes` deletes the database, so the next start is clean; `--remove-orphans` removes
    # containers left by an earlier compose file.
    compose("down", "--volumes", "--remove-orphans")


COMMANDS = {"fetch": fetch, "up": up, "reset": reset, "down": down}


def main() -> None:
    if len(sys.argv) != 2 or sys.argv[1] not in COMMANDS:
        sys.exit(__doc__)
    COMMANDS[sys.argv[1]]()


if __name__ == "__main__":
    main()
