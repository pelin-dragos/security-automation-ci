# Security testing strategy

## Aim

Answer one question on every change: **did this make things worse?** and keep an honest record of what is already weak.

## Scope

| In | Out, and why |
|---|---|
| Toolshop 2.0 API and UI, pinned by tag and commit | the public hosted demo of the same shop: not ours to scan |
| Own code: projects 1, 2 and 3, including their workflows and Dockerfiles | container image scanning: the images are throwaway test harnesses |
| Retest of six findings from an earlier manual assessment | authorization testing by scanners: they cannot do it; project 1's tests do |
| | load testing, fuzzing beyond ZAP's active rules, manual penetration testing |

## Policy tiers

1. **Application under test:** no new findings against the baseline. It is deliberately weak and not ours to fix, so an absolute severity rule would keep the build red forever and be ignored.
2. **Own code:** high and critical block; medium warns; low is recorded. We can fix it, so it is held to an absolute rule.
3. **Exceptions:** a suppression carries owner, reason and expiry (180 days at most). Expiry makes someone look again.

## Where things run

| Event | Runs | Why |
|---|---|---|
| Pull request | unit checks, static scans in parallel, gate | fast enough that nobody wants to bypass it |
| Push to `main` | the same, dynamic scans (API capped at 12 minutes), retest, register, publishing | evidence for what was merged |
| Nightly and on demand | the same with the API scan run to its end (about 45 minutes on a developer machine, 12 on a GitHub runner) | a time cap makes coverage depend on machine speed: 5 alert types under the cap on a developer machine, 8 without it; a GitHub runner reached all 8 within the cap |

If a scan job does not finish successfully, the gate still judges the results it left, and the summary never says PASSED: it says INCOMPLETE, or FAILED when something blocks.

## Rules for the scanners

- Pinned container images (`tool-versions.txt`); the scanned folder is mounted read-only.
- The dynamic scan runs inside the application's Docker network and names only its services. The OpenAPI document lists a real hosted server, which is never used.
- A dynamic scan is only trusted after checks: no foreign host, at least 40% of responses 2xx (it was authenticated), at least 60 endpoints reached, application still answering.
- A static report with an error or an unparsed file fails the scan, unless that file is declared in advance.
- Published SARIF has no code snippets. The raw ZAP report is not uploaded.

## Triage

Verdicts are `accepted-risk`, `false-positive-in-context`, `real-fix-planned` or `fixed`, recorded in `register/triage.toml`. The first two need a matching suppression. A `fixed` decision stays on record after the scan stops reporting the finding, so the false-positive share does not rise just because real problems were repaired. Own-code findings are triaged one by one; the application's are classified by class and baselined.

## Known limits

Rule packs and the vulnerability database change under the pipeline; both are recorded per run, not frozen. Dynamic findings are identified by alert type and target, so the same alert on a new URL does not show as new. See also the list in the [README](../README.md).
