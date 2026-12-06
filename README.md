# OpsCue-infra

PM-managed infrastructure control repository for OpsCue. The first scope is the
CI-2C protected Workflow, launcher, data-only input acquisition and outside process
supervisor. CI-3 may reuse this trust boundary later; IaC, CD and monitoring are
future scope, not implemented here.

## Current state

main contains bootstrap documentation. This branch adds unadopted static control code; see docs/IMPLEMENTATION.md. No privileged launcher is adopted or executed.
Optional static/synthetic CI and remaining adoption gates are documented in [acceptance preparation](docs/ACCEPTANCE.md). Implementation changes use dedicated branches and Draft PRs. After this initial
commit, direct pushes to main, merging and changing protection require separate
PM authority. Two eligible non-author human approvals are required for important
PRs; AI review is not an approval.

## Public and zero-budget boundary

Only publication-reviewed code and synthetic data belong here. Never store
secrets, private original specifications, real environment identifiers, sensitive
approval records or operational data. Initial budget is JPY 0. No paid runner,
model, subscription, storage upload, deployment or external account is authorized.
Pullfrog is not installed or configured for this repository.

Issue [OpsCue-app #42](https://github.com/kazenomikezaburo/OpsCue-app/issues/42) remains
the CI-2C management record. Product PR #44 stays Draft/BLOCKED until the independent
trust boundary is reviewed, adopted and separately demonstrated.
