# 0002. A committed baseline and line-independent fingerprints

**Context.** Line numbers move on every edit; scanner-provided fingerprints were not usable for this.

**Decision.** A finding is identified by tool, rule, target, path and the squeezed code snippet. Dynamic findings by tool, alert type and target. The baseline is a file in the repository, changed only by a reviewed commit.

**Consequences.** Moving code does not create findings. Two identical snippets in one file count as one. For dynamic scans, URLs varied between runs and caused false blocks, so they were dropped from the identity; a known alert on a new URL is therefore not reported as new. A dynamic baseline only grows on update, because a missing alert is not proof of a fix.
