# Contributing

Thank you for looking. This is a portfolio project, kept to the standard of a team repository.

## Set up

```bash
uv sync
uv run pre-commit install
```

## Workflow

1. Branch from `main`: `feat/...`, `fix/...`, `docs/...`, `ci/...`.
2. Make the change and run the checks below.
3. Open a pull request and fill in the template. The security checks must pass.
4. Squash-merge, with a [Conventional Commit](https://www.conventionalcommits.org/) title.

## Checks before you push

```bash
uv run ruff check . && uv run ruff format --check .
uv run mypy
uv run pytest
```

## Changing a decision

- **Baseline:** `uv run python scripts/gate.py --update-baseline`, then read the diff. Every new entry is a weakness you are accepting as known; say why in the pull request.
- **Suppression:** add it to `policy/suppressions.toml` with owner, reason and expiry, and the verdict to `register/triage.toml`.
- **New finding class:** add a rule to `register/rules.toml`; `build_register.py` fails until every finding is mapped.

No secrets in the repository, including inside test data. Everything is written in English. Toolshop is cloned at run time: do not copy its code or assets here.
