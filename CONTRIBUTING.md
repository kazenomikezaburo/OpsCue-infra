# Contributing

1. Use a dedicated branch from a recorded main SHA and keep one purpose per PR.
2. Review publication scope before committing: code and synthetic fixtures only.
3. Record static checks, actual runtime versions, results and unverified behavior.
4. Open a Draft PR. Important control-plane changes require two eligible human
   reviewers other than the author, latest-push review and resolved conversations.
5. PM decides adoption, merge and privileged execution separately. Direct main
   pushes are forbidden after bootstrap. No automatic implementation/approval/merge.

PM owns administration. FE and BE are review candidates, but collaborator rights
are not granted by this document. PM must approve the required role and its real
scope before any invitation. Until eligible reviewers exist, review remains blocked.

Future Environment approval must be independent of the run's operator and prevent
self-review. Naming an Environment does not prove its protection. Required review,
protected branches, actual Workflow/launcher SHAs and independent run/approval
records must be verified before adoption. Bootstrap does not configure execution.

Existing OpsCue-app required checks, DEC-13, HOLD/BLOCKED and protected old systems
are unchanged. Do not treat synthetic success as product or live-environment
acceptance. Do not store sensitive approval data in this public repository.
