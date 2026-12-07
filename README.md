# security-automation-ci

[![Security](https://github.com/pelin-dragos/security-automation-ci/actions/workflows/security.yml/badge.svg?branch=main)](https://github.com/pelin-dragos/security-automation-ci/actions/workflows/security.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

Security checks in a CI pipeline, with a policy that decides what blocks. Semgrep, Trivy and OWASP ZAP run against [Toolshop 2.0](https://github.com/testsmith-io/practice-software-testing), an open-source practice web shop, and against the code of my own test automation projects. Every finding is normalised, compared with a baseline or a severity rule, mapped to a control and a risk, and either blocks, warns or is suppressed with an owner, a reason and an expiry date.

A scanner without a policy is noise. The point of this repository is the part after the scan.

## What it checks

| Check | Tool | Looks at |
|---|---|---|
| Static analysis | Semgrep (community packs and 3 rules written here) | application and own code, workflows, Dockerfiles |
| Dependencies, configuration, secrets | Trivy | lock files, Dockerfiles, committed secrets |
| Tracked `.env` secrets | a small check on `git ls-files` | files the default secret scan did not flag |
| Dynamic API scan | ZAP, authenticated, active | the running API, from its OpenAPI document |
| Dynamic UI scan | ZAP, passive baseline | the running web UI |
| Retest | project 1's tests and our rules | six findings of an earlier manual assessment |

## How the gate decides

| Where the finding is | Rule |
|---|---|
| Application under test (deliberately weak, frozen upstream) | compared with a committed [baseline](policy/baseline.json): anything new, low or above, blocks; a baselined finding that disappears also blocks (dynamic scans only warn) |
| Our own code | a new high or critical blocks, medium warns; a dependency without a fixed version warns |
| A [suppression](policy/suppressions.toml) | needs owner, reason and expiry of at most 180 days; an expired one blocks |

The numbers are in [policy/policy.toml](policy/policy.toml); the reasons are in [docs/security-strategy.md](docs/security-strategy.md) and the [decision records](docs/adr/README.md).

`scripts/prove_gate.py` shows the gate is not decorative: a clean tree passes and five planted weaknesses (tracked secret, token in code, vulnerable dependency, injectable query, risky workflow) are blocked.

## What it does not check, and why

- **Authorization flaws.** Pattern and dynamic scanners do not know who may see what. Another customer's invoice or an anonymous catalogue write are found by behaviour tests (project 1), not by these tools.
- **Angular templates.** Semgrep cannot parse 10 of the application's templates, so no rule has looked at them. The gap is declared and counted.
- **Container images** are not scanned, only the files that build them.
- **Plain string-built SQL** is missed by the community rules unless request data is visibly the source.
- This is not a penetration test and makes no compliance claim. Control numbers refer to ISO/IEC 27001:2022 Annex A, with titles in my own words.

## Results

- [Findings register](docs/findings.md): classes, controls, risks, retest, triage.
- [Metrics](docs/metrics.md): scan times, findings by tool and severity, gate outcome.
- After a run on `main`: the [HTML summary](https://pelin-dragos.github.io/security-automation-ci/) and, for this repository's own findings, the Security tab.

## Run it

Requirements: Docker, Git, [uv](https://docs.astral.sh/uv/). Own-code targets `project-1` and `project-2` expect those repositories cloned next to this one ([API tests](https://github.com/pelin-dragos/api-test-automation-pytest), [UI tests](https://github.com/pelin-dragos/ui-e2e-playwright)).

```bash
uv sync
uv run python scripts/toolshop.py fetch   # clone Toolshop 2.0 at the pinned commit
uv run python scripts/scan.py             # static scans of every target (about 16 minutes on a laptop, 1 minute in CI)
uv run python scripts/gate.py             # apply the policy; exit code 1 when something blocks
```

Dynamic scans and retest need the application running:

```bash
uv run python scripts/toolshop.py up
uv run python scripts/dast.py ui          # about 30 seconds
uv run python scripts/dast.py api         # about 13 minutes; add --full for 43-45
uv run python scripts/retest.py
uv run python scripts/build_register.py
uv run python scripts/toolshop.py down
```

Scan only one target with `uv run python scripts/scan.py project-3`.

> The dynamic scans attack the application: they only run on a throwaway local stack, inside its own Docker network. Do not point them at anything you do not own.

## How to read a report

`reports/gate/summary.md` (also the job summary and the published page) starts with PASSED or FAILED, then lists **Blocking** (fix it, or suppress it with a reason), **Warnings** and **Suppressed**. Each row has a fingerprint: that is what a suppression refers to. It does not contain the line number, so moving code does not create a "new" finding.

## Use it from another repository

```yaml
jobs:
  security:
    uses: pelin-dragos/security-automation-ci/.github/workflows/scan-repository.yml@<commit sha>
    with:
      target: project-1
      tooling-ref: <the same commit sha>
    permissions:
      contents: read
      security-events: write
```

`target` is one of the entries in `targets.py`; a new repository needs its own entry first.

## Layout

| Path | Content |
|---|---|
| `src/security_automation_ci/` | runners, SARIF reader, policy, gate, register, publishing |
| `scripts/` | the commands above |
| `policy/`, `register/` | decisions as data: policy, baseline, suppressions, mapping, triage |
| `rules/`, `zap/` | own Semgrep rules, ZAP automation plans |
| `docs/` | strategy, decision records, findings register, metrics |

Built with an AI assistant, stage by stage; I chose the scope, reviewed and approved each stage and made the triage decisions. License: [MIT](LICENSE). Toolshop is cloned at run time and not copied here.
