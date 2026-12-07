# 0005. The application under test is never patched

**Context.** The earlier assessment fixed its findings in a modified copy of the application. Here the application is the pinned upstream release.

**Decision.** Clone it at a fixed tag and commit, never change it, and retest the findings against it.

**Consequences.** Results are reproducible and the retest is honest: five of six findings are still present upstream and the sixth cannot be checked here. Nothing in this repository shows a "before and after" of a fix.
