# CI-2C control implementation — static, not adopted

The source is on an implementation branch. The main branch contains bootstrap
documents only. Neither merging, deployment nor privileged execution is performed.
`control.cli` and the manual Workflow both unconditionally refuse with exit 78.
The protected Workflow has no PR trigger, Environment, secret, provisioning or model run. A separate nonprivileged static/synthetic check is described in [acceptance preparation](ACCEPTANCE.md).

## Implemented source

- `approval.py`: pure exact binding of control repo/workflow SHA, independent
  operator/approver, run ID, attempt 1, expiry, launcher/candidate SHA and ordered
  regular-blob hashes. Match always returns executionAuthorized:false.
- `acquire.py`: fixed read-only Git-object commands in a clean environment, no
  candidate checkout/archive/hook/config execution; full byte/hash/type preflight
  before staging a fresh read-only tree. Remote transport is not wired.
- `enter-net.sh`: trusted launcher definition for network, mount/PID separation,
  read-only inputs/control/toolchain, private output, UID/GID 65534 and full
  capability/no-new-privs drop before the trusted runtime starts candidate code.
- `isolation.py`/`runtime.sh`: trusted guard before candidate server/spec; loopback
  only, host sentinel/socket refusal and IPv4/IPv6/DNS transport refusal. A stdin
  release handshake is not inherited by the candidate server.
- `supervisor.py`/`linux_driver.py`: outside child identity from bubblewrap info FD,
  pinned network namespace FD, listener-before/release/wait/no-process/listener-after
  protocol, normal 0 and forced 124, failure abort and bounded observations.
- `timeout_probe.py`: trusted long-running parent, detached child/grandchild and
  listener. It is source only and is NOT executed by unit tests.

Bubblewrap reports child-pid in the caller's PID namespace; the outer launcher
unshares network only and lets bubblewrap create the PID namespace. No candidate
marker/TAP/screenshot can certify isolation or cleanup.
[Upstream status-FD documentation](https://github.com/containers/bubblewrap/blob/main/bwrap.xml).

## Exact trust boundary and remaining integration

The approved Workflow and launcher SHAs must be adopted independently after review.
Acquire trusted control code and its runtime/toolchain by those immutable references
and measured hashes, not the product tree. Before using LinuxDriver, a future
reviewed controller must authenticate the actual GitHub context, independent PM
record/run reservation, permissions and Environment; measure the real control,
toolchain and candidate trees; make staging immutable/root-owned; recheck freshness
and close TOCTOU gaps. The low-level driver is not an authorization validator.
Its root-only methods are intentionally unreachable from this unadopted CLI.

Existing-file connection adapters now implement signed context verification, private ledger/CAS interfaces, sealed input handling and pre-release Environment/lease checks; see ACCEPTANCE.md. No private service, token request, remote object transport, dependency installation or authorized CLI entry is connected.
Public synthetic examples cannot authenticate an approval. Sensitive records never
belong in this public repo. Unknown/duplicate runs require new independent approval.
CI-3 must reuse the same boundary after adoption, not add a PR-side Bash launcher.

## Static/synthetic verification only

Run `python -B -m unittest discover -s tests -v` and Bash `-n` on the two shell files.
Tests use fake Git runners, fake supervisor adapters and synthetic temporary files. Existing25 plus14 connection cases include a published public RSA signature verified with the existing OpenSSL library; no real keys or token credentials are used.
They never call LinuxDriver, sudo, bwrap, namespaces, the timeout probe, a browser,
network transport, DB/Auth/SQL, package installation or a cloud target. Python
syntax is compiled in memory. Imports define the OS adapter but tests never
instantiate it or invoke its privileged methods.
These tests validate decisions and ordering, not OS isolation or process cleanup.

Live acceptance remains separately blocked: normal and forced lifecycle, external
IPv4/IPv6/DNS/host file/socket refusal, wrong context/hash/run/attempt, absent or
failed observation, residue and failure recovery. The toolchain version/digests,
actual Workflow/launcher SHAs and execution grant are deliberately unset.

## Protection and roles

main protection was configured/read back: PR-only, 2 approvals, stale-review
dismissal, latest-push approval, conversation resolution, force/delete disabled,
and enforce-admins enabled. Existing OpsCue-app required checks were untouched.
No control-repo required check or collaborator invitation has been added.

FE/BE public read access permits comments, but counting their reviews toward GitHub
required approvals needs eligible write access. A personal-repo collaborator grant
also enables branch pushes and workflow/merge actions subject to protection; it is
broader than a review-only role. PM must decide those grants separately. Until
then this important PR cannot satisfy two non-author eligible human approvals.

PM-only adoption/merge decisions, zero-budget policy and no paid executions are
operating rules. Environment existence/reviewer/self-review/branch restrictions
are not configured or enforced yet. A future proposed operator and approver must
be different people; PM cannot self-approve a PM-dispatched protected job.
