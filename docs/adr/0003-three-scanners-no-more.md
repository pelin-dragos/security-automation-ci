# 0003. Three scanners, run as pinned containers

**Context.** More tools means more overlapping findings and more noise to triage.

**Decision.** Semgrep (code), Trivy (dependencies, configuration, secrets), ZAP (running application), plus one small check for tracked `.env` files, which the default secret scan missed. Images pinned by version and digest; no third-party scanning actions.

**Consequences.** The same commands run locally and in CI. Updating a tool is a deliberate edit of one file. Gaps remain (authorization, image scanning) and are written down instead of covered by another tool.
