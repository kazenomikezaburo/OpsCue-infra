# OpsCue-infra agent instructions

- Scope: CI-2C protected Workflow/launcher/input acquisition/outside supervision.
  Reuse the boundary for future CI-3 only when separately authorized. Do not add
  IaC, CD, monitoring or product features in this initial implementation.
- Start by checking the Issue, exact source/base SHA, branch, allowed operations
  and working-tree state. Preserve unrelated work. Use minimal scoped changes.
- Candidate code is untrusted data before OS isolation and privilege drop. Never
  execute candidate Bash, hooks, packages or configuration during acquisition.
- Input comparison is not authorization. Keep executionAuthorized:false by
  default and fail closed on missing approval, identity or observation.
- Privileged execution, browser startup, DB/SQL/migration/Auth/secret operations,
  cloud deployment, paid use, adoption and merge require separate explicit PM
  authority. Static code/tests do not authorize them. Protect legacy environments.
- After the initial bootstrap commit, never push directly to main or force push.
  Use Draft PRs and two eligible non-author human approvals for important changes.
  Do not bypass branch rules or reduce review/test requirements.
- Public code/synthetic data only. No secrets, private originals, real environment
  identifiers, sensitive approval records or operational data in code/logs/GitHub.
- No Pullfrog introduction, provider integration or permission grant without PM
  authorization. AI never provides a human's formal approval or merge decision.
- Run only explicitly authorized static/synthetic checks. No sudo, namespace,
  browser, Docker, privileged supervisor or live target tests in this phase.
- Report exact tests, provenance, limits and remaining PM decisions separately.
