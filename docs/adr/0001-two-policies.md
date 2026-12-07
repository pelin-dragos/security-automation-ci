# 0001. Two policies: baseline for the application, severity for own code

**Context.** The application under test has dozens of high and critical findings that we will not fix. Our own code can be fixed.

**Decision.** The application is compared with a baseline (new findings block). Own code has an absolute rule (high and critical block).

**Consequences.** The build is green today and still turns red on a regression. A reader must understand that "green" does not mean "secure": the baseline is the list of what is accepted as known. A fixed baselined finding blocks until the baseline is updated, so the list cannot go stale.
