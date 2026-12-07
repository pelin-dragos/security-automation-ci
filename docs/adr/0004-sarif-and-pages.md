# 0004. SARIF in, HTML summary out

**Context.** Each tool has its own format; reports must be readable without access to a vendor dashboard.

**Decision.** Every scanner writes SARIF, which is normalised into one finding model. Redacted SARIF of this repository goes to code scanning; a small self-contained HTML page goes to GitHub Pages. No report service.

**Consequences.** One reader to maintain. Findings of other repositories are not uploaded to this repository's Security tab, because their paths do not exist here. The HTML page is plain on purpose.
