# Acceptance preparation (static only)

## Continuous checks and its trust boundary

`static-synthetic.yml` is an optional PR/push check on GitHub's standard
`ubuntu-slim` runner, an unprivileged platform container from job start.
It uses Python **3.14.7** (non-free-threaded), full Action commit references,
no dependency/cache/artifact installation, and `permissions: {}`.
Checkout is a pinned external action, not a candidate script; it persists no
credentials and fetches no submodules/LFS. Setup downloads the fixed Python
runtime from GitHub if absent. These GitHub control/source/runtime operations
are distinct from test execution; tests need no external service or credential.

The Workflow contains its bootstrap inline: isolated Python (`-I -B`) imports
only the standard library first. Bash reads the two fixed source files with
`--noprofile --norc -n`, with a cleared environment; it does not execute them.
Before any candidate Python import, the process requires non-root/zero active capability
state, no host Docker socket, and applies no-new-privileges and seccomp
(no socket transport, exec, children, ptrace/namespace/mount/io_uring escape).
The capability bounding set may be nonzero on the platform; zero permitted/effective/inheritable/ambient capabilities plus irreversible no-new-privileges and exec denial prevent acquiring it. Socket/exec denials are probed before loading candidate modules.
Any unsupported required feature or failed observation stops before candidate import. The first CI attempt refused before candidate import because Landlock is unavailable on ubuntu-slim. It is not a prerequisite of this static-only check; no read-only mount or filesystem sealing is claimed. Tests share the disposable job filesystem, not a privileged host or real target. No repository/Environment secrets, OIDC token or privileged credential is supplied; no output is promoted into authority.
No sudo, Docker, namespace launcher or privileged method is executed.
Existing 15 tests and added 10 tests are discovered separately with exact counts,
no skipped/expected-failure allowance. Both control CLI and protected Workflow
continue refusing. CI does not instantiate LinuxDriver or run browsers.

**Workflow ownership:** this PR test Workflow is PR-editable. Its successful
output is a test signal, not an authenticated grant or privileged acceptance.
GitHub's platform container exists before the first PR-owned step, unlike
running PR Bash on a sudo-capable full VM. There is no trusted/sensitive follow-up
(`pull_request_target`, `workflow_run`, Environment, artifact consumer, reusable
entry or deployment) that elevates this output. Changes to runner, permissions,
bootstrap, Action pins or guards require renewed human static review; a green
candidate-edited check cannot certify its own policy. No required check changes.

GitHub standard public-repository runners are free; use no larger/self-hosted
runner or paid service. Runner images are mutable platform dependencies; record
the actual image/runtime in each CI run. Python is version-pinned, Actions are
commit-pinned; neither is a separately adopted privileged toolchain digest.

Sources:
- [GitHub runner isolation and public runner cost](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)
- [Environment availability and configuration](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments)

## Shared boundary versus browser-specific source

| Layer | Shared CI-2C / CI-3 | Browser-specific |
| --- | --- | --- |
| Context/approval | `shared.check_claims` checks already-verified claims against independent API facts and policy; `bind_record` binds independent record, IDs, profile, expiry and pins | Existing `approval.compare` remains a CI-2C compatibility model |
| Data acquisition | `measure_blobs` hashes actual byte arrays with ordered profile allowlist; no candidate evaluation | Existing `acquire.read_objects` only fetches six fixed CI-2C blobs from a supplied fresh bare store |
| Stage/release | `check_stage` compares kernel-derived readonly mount/inode/device/uid/mode/hash snapshots immediately before release | CI-2C filesystem layout and trusted Playwright/node mounts |
| Replay | `reserve` proposes a pure compare-and-swap revision, one record/run+attempt/JTI consumption; reruns require a new approval model | No browser coupling |
| End evidence | `check_receipt` binds run/attempt/pins and complete zero-residue observation; normal=0, forced=124 | Ports 5178/5179, Playwright server handshake and timeout probe |
| OS | Identity capture, outside observation and failure abort are reusable concepts; no claim of runtime acceptance | Existing launcher/runtime currently implement CI-2C only; no new CI-3 launcher |

These are static validators of **facts supplied by a trusted adapter**. Python
dicts, booleans or synthetic examples cannot prove their provenance. Every match
returns executionAuthorized:false. Missing/malformed inputs fail by exception
without an execute/copy callback. Production orchestration remains unreachable.

## Remaining integration, not claimed complete

1. Authenticate GitHub OIDC JWS with issuer JWKS/algorithm/kid/key rotation and
   bounded trusted time; independently fetch API run/repository/actor/workflow
   facts and reject all mismatches. No raw JWT decoder, signature verifier,
   OIDC permission or API credential is wired in this phase.
2. PM controls the independent **non-public** approval store. Do not use a PR
   file/issue comment as authority. Verify record authenticity and canonical
   context/manifest hashes, then atomically reserve record + run ID + attempt +
   JTI with a durable CAS. The pure transition is not persistent replay protection.
3. Adopt exact Workflow/launcher commit SHAs and toolchain commit + content hash
   independently of candidate code. Actual values remain unadopted, not sample
   fixture SHAs. Measure real acquired control/runtime/inputs against the grant.
4. Acquire exact allowed Git blobs from the fixed authorized candidate repository
   without checkout/hooks/lifecycle. Wire transport and bounded object storage;
   the current IO adapter has no remote transport. CI-3 byte comparison is shared,
   but CI-3 transport/staging is not wired.
5. Materialize into a fresh private tree owned by the future supervisor, seal it
   with an actual read-only mount or equivalent OS object before candidate access.
   Existing chmod staging is **not** an immutable boundary. Capture mount ID,
   inode/device/link count/mode/hash from held handles, recheck immediately at
   release, and retain the pinned handles/mount until exit. Snapshot equality
   alone cannot close acquisition/release races; actual handle-based acquisition,
   mount sealing and revalidation are still unwired.
6. Reserve before release; mark the private record consumed even on failure.
   Never retry an ambiguous reservation/release or observation. PM decides a new
   grant after recovery. Actual transactional state transitions are not wired.
7. Capture outside OS namespace identities, whole-descendant and listener state,
   exit/timeout and bounded supervisor evidence. Authenticate/write that receipt
   privately with run/pins; stdout/candidate reports cannot supply authority.
   Actual normal/forced/isolation-refusal OS acceptance remains NOT_VERIFIED.

No Environment creation, privilege change or live demonstration is included.

## Proposed Environment: `opscue-protected-execution` (not created)

In repository Settings > Environments, PM would separately:
1. Create this Environment; Required reviewers = `kazenomikezaburo`.
2. Enable **Prevent self-review**; disable **Allow administrators to bypass**.
3. Deployment branches/tags = Selected branches and tags; add **Branch: main**
   only, no tag rule or wildcard. Do not choose all protected branches.
4. Add no secrets or variables. Re-fetch REST configuration to verify
   `prevent_self_review:true`, `can_admins_bypass:false`, reviewer identity and
   exactly one branch policy `main`, type `branch`; missing/unknown = refusal.

Current public-repository plans support these protections. GitHub requires only
one listed Environment reviewer, separate from the PR's two required approvals.
A PM-initiated job cannot be approved by that same PM when self-review is disabled;
a distinct authorized operator is needed. Environment checks gate only jobs that
reference it; they cannot prevent an unrelated Workflow from omitting it or a
repository owner from changing configuration. Therefore the future trusted
controller must independently require and inspect this exact Environment,
approved deployment/run/attempt/actor identities and policy before release.
Branch main alone is insufficient: require the adopted Workflow/launcher SHAs.
Unknown Environment, no approval, wrong target, changed policy or admin bypass
means refusal. No job currently references the proposal, avoiding auto-creation.

## Human access and enforcement

Live readback at preparation: PM remains Admin; FE/BE are not yet collaborators
and no pending repository invitation was visible. PM handles invitations.
After acceptance, read each collaborator's effective permissions and check that
eligible non-author approvals count on the latest PR head. Do not infer acceptance
from an invitation or public comment. Write access includes code branch push,
Workflow/run interactions and merge subject to protection; it is not review-only.
No collaborator grant is performed here.

main currently enforces PR + 2 approvals, dismiss-stale, latest-push approval,
conversation resolution, no force/delete and administrator enforcement. These
settings do not encode 'PM alone makes adoption/merge decisions'; any eligible
writer may have a technical merge path once the rules pass. The PM-only decision
is an operating rule, and Admin can still change repository settings. Two-person
review applies to this important PR under the current blanket branch rule.
Required checks remain unset. No protection or permission changes are performed.

## Independent coordination

CI-3 #49 refuses before checkout until adoption. Existing 11/56 sources remain
preserved; CI-2C #44 stays Draft/BLOCKED. These boundaries do not block FE
implementation/review or BE's independent migration/authorization acceptance plan.
DEC-13 remains unactivated; real DB and product browser execution are separate gates.
