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
Existing39 tests (15+10+14) are preserved;12 OS-blocker negative cases bring the total to51, discovered as15+36 with exact counts,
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

## Connected implementation / remaining adoption gates

The connection is now implemented in existing files, not adopted or executed:
- `approval.GitHubIdentity`: strict JOSE/base64/duplicate JSON checks; RS256
  verification using existing OpenSSL EVP; issuer JWKS from the fixed HTTPS
  origin; independent public GitHub run API binding; time/issuer/audience/subject/
  repo ID/actor/run/attempt/Workflow SHA/main/Environment matching. No token request
  or credential lookup is wired. `public_github_get` rejects arbitrary URLs,
  redirects and proxies. Unit tests use fake transport and a published **public**
  RFC7515 A.2 signature vector; no private key or real OIDC token is used.
- `PrivateLedger`: authenticated read / one-shot durable CAS reservation / lease
  recheck / bootstrap attestation interface. No backend defaults, service or
  credentials are supplied. Missing/ambiguous outcomes stop; no automatic retry.
  `SyntheticAtomicLedger` is a locked test backend only, blocked from a real
  LinuxDriver. It is not a durable private ledger and is not authority.
- `GitBundleReader`: supplied fresh trusted bare stores, full commit equality,
  regular blob modes and exact byte hashes; no checkout/archive/hook/package
  evaluation. Network transport populating these stores remains disconnected.
- `prepare_connection`: checks independently acquired Environment approval,
  PM/operator separation, canonical context/input manifest digests, source commits,
  adopted control/toolchain manifest digests and actual input bytes. It consumes
  the atomic reservation before OS resources, seals the bundle, and connects the
  pre-release revalidation callback. Every result keeps executionAuthorized:false.
- `SealedBundle`: root-owned memfds with WRITE/GROW/SHRINK/SEAL kernel seals,
  retained descriptors, inode/device/owner/mode/size/hash revalidation, separate
  launcher read handle and sealed NUL argument FD. Control/input/toolchain are
  copied by bubblewrap `--ro-bind-data`; mutable source directories are no longer
  bind-mounted. Read-only mounts are inspected from outside before boot release.
  No Landlock requirement. This source is **not an OS proof**.
- LinuxDriver rechecks context/Environment/lease/FDs before launch, boot release
  and test release. Existing privilege drop and outside descendant/listener
  supervision handle normal/forced and injected file/network violations; abort
  also checks residue when observation is available. Unknown observation means
  refusal and mandatory whole-environment disposal, never a cleanup PASS.

The public CLI and protected Workflow remain unconditional exit 78. There is no
adopted executable entry, Environment job reference, OIDC permission or private
adapter installation. Workflow adoption, privilege and refusal release need
separate explicit approval. The trusted bootstrap VM/image/Python/OpenSSL/root
launcher utilities must also have independently authenticated fixed digests;
`PrivateLedger.check_bootstrap` is disconnected and real preparation refuses.
Caller-supplied Python callbacks are trusted controller adapters, not PR data;
the public CLI does not accept/import adapter names or callable values from JSON.

Actual Linux toolchain closure, bootstrap digest, private backend durability/
authentication, JWKS rotation and real GitHub token acquisition, OS FD/mount
semantics, abort recovery and live evidence remain NOT_VERIFIED. No new CI-3
launcher is added. OS-probe is a synthetic primitive test profile only.

## Environment readback (PM-configured)

`opscue-protected-execution` exists. Readback verified PM reviewer only,
prevent_self_review:true, can_admins_bypass:false, exactly Branch main, no tags,
Environment secrets=0 and variables=0. No settings were changed here.
Environment approval is not privileged execution permission. PM cannot approve
a PM-initiated job. A distinct assigned operator is still required. The protected
Workflow currently does not reference the Environment and still refuses.

Environment gates only jobs referencing it, not unrelated Workflows or an Admin
changing settings. Independent run/attempt approval evidence is still required
by the controller; branch main alone cannot replace adopted fixed SHAs.


## Human access and enforcement

Live readback at preparation: PM remains Admin; FE/BE are not yet collaborators; both Write invitations are pending. PM handles invitations.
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


## First synthetic OS acceptance: approval packet (UNAPPROVED)

Candidate: GitHub Public standard `ubuntu-24.04` x64 VM, one job, maximum
20 minutes, attempt1 only, no automatic rerun. No Windows/legacy connection,
product code, browser, DB, application credentials, package installation or paid
runner. No VM is created or privileged code executed in this change.

The command below is a **closed preparation template**, not execution approval.
The public CLI remains exit78. The protected Workflow still immediately refuses,
with its maximum now20 minutes. No adoption or refusal release is performed.

The five blocker changes reuse existing files:
1. `trusted_open/trusted_read`: bounded read through held parent/file FDs,
   O_NOFOLLOW/O_NONBLOCK, root ownership and no group/other writes, before/after
   inode/size/timestamp checks. The command imports only a kernel-sealed ZIP FD
   with an independently approved SHA256; no packet-selected Python path/import.
2. `validate_os_packet`: exact schema, duplicate/nonfinite JSON refusal, numeric
   IDs, exact integer attempt1, PM/operator separation, expiry window <=1200s,
   nonzero full SHA/digests and independent runtime equality. Packet values cannot
   select filesystem paths, adapter modules, callbacks or command fragments.
3. `consume_os_packet`: authenticated `verify_os_runtime` plus one durable
   `consume_os_once` transaction over the entire packet and its digest, followed
   by lease validation before data acquisition/resources and every release.
   No local marker, retry, refund or synthetic backend is accepted as authority.
4. `AcceptanceDeadline`: a verified outside-test-process hard-stop/disposal
   schedule is mandatory before consumption/cases. Local monotonic/lease checks
   supplement it. GNU timeout encloses bootstrap+all cases (TERM1140s/KILL+5s),
   and the adopted job must be cancelled by the platform at20 minutes. SIGTERM
   becomes a failure path with bounded best-effort evidence; SIGKILL cannot run
   Python finally, so the outside schedule must survive it. Missing scheduling
   or verification capability means refusal, never a local-timer fallback.
5. `PrivateEvidence/run_os_acceptance`: root0700 pinned directory and relative
   exclusive0600 files, complete writes/fsync, failure fallback to a private
   outside controller, handle closing after preservation, disposal requested in
   finally even after failed arming/reservation/storage. Only the exact injected
   observation-denial exception is expected; unrelated failures stop all cases.
   No automatic evidence deletion. A disposal request is **not** proof of VM
   disposal: acceptanceComplete remains false pending independent confirmation.

The private packet has exactly these fields (no real example record is public):
`scope,run_id,attempt,operator_id,approver_id,issued_at,expires_at,control_sha,
control_archive_digest,image_digest,kernel_digest,bootstrap_digest,
toolchain_digest,command_digest,runner,job_count,budget_seconds,automatic_retry,
record_id`. IDs are decimal strings1..20 digits, no leading zero; attempt/job_count
are integer1; budget_seconds is integer1200; automatic_retry is false. Times are
finite Unix seconds with issued_at<=now<expires_at and window<=1200s. Scope is
synthetic-os-primitives-only, runner is ubuntu-24.04. Digests must be measured
actual values, independently tied to the approved artifact/run by the private
backend, not self-reported by the packet.

Before execution PM must provide/freeze: reviewed control commit and stored ZIP
digest with authenticated commit provenance; actual Linux image/kernel/bootstrap/
toolchain hashes and complete bootstrap/ELF/library closure; exact command hash;
distinct operator/PM approver; actual run ID/attempt1/expiry; authenticated private
runtime/ledger connection; outside deadline/disposal adapter; private evidence
target and retrieval policy; confirmed JPY0. The mutable runner label alone is
not an image pin. No artifact, hash, adapter or run assignment is supplied now.

`command_digest` is SHA256 of the approved UTF-8/LF shell command with **only**
the EXPECTED_PACKET_SHA256 assignment normalized to the UNSET literal below.
The independent packet/command approval covers the final literal separately;
this avoids a circular packet-hash/command-hash definition. The trusted runtime
adapter verifies the actual frozen Workflow/command and digests; packet equality
alone does not authenticate them.

The bootstrap Python, stdlib, sudo, timeout, kernel and base image are the trusted
computing base and must be verified independently before sudo. After fixed hash
verification, the ZIP's CONTROL_SHA marker is an additional consistency check,
not proof of Git provenance. Stored members only, bounded size/count, no duplicate,
symlink, bytecode or path traversal entry. The same sealed archive FD stays open
throughout all control imports. Private adapters may only be wired in separately
reviewed trusted control code; default None remains a hard refusal.


```bash
# UNAPPROVED: the current Workflow/CLI still refuse; do not execute this template.
# The adopted single job must have timeout-minutes: 20, run_attempt=1, no retry.
# timeout covers bootstrap reads/imports and the complete harness. TERM at 1140s,
# KILL after a further 5s; the provider's outside-job schedule is mandatory too.
sudo -- /usr/bin/timeout --signal=TERM --kill-after=5s 1140s \
  /usr/bin/env -i PATH=/usr/bin:/bin /usr/bin/python3 -I -B - <<'PY'
import fcntl, hashlib, io, json, os, re, stat, sys, zipfile
def require(condition, code):
    if not condition:
        raise SystemExit(code)
EXPECTED_PACKET_SHA256 = "UNSET_PM_APPROVAL_REQUIRED"
EXPECTED_CONTROL_ARCHIVE_SHA256 = "UNSET_PM_APPROVAL_REQUIRED"
EXPECTED_CONTROL_SHA = "UNSET_PM_APPROVAL_REQUIRED"
def pin(value, length):
    return re.fullmatch('[0-9a-f]{'+str(length)+'}',value) is not None and set(value) != {'0'}
require(pin(EXPECTED_PACKET_SHA256,64) and pin(EXPECTED_CONTROL_ARCHIVE_SHA256,64)
        and pin(EXPECTED_CONTROL_SHA,40), 'OS_ACCEPTANCE_NOT_APPROVED')
def trusted_open(path, *, directory=False):
    """Linux openat walk. Hold every parent FD until the next verified open."""
    require(sys.platform == 'linux' and type(path) is str and path.startswith('/'), 'TRUSTED_PATH')
    parts = path.split('/')[1:]
    require(parts and all(re.fullmatch(r'[A-Za-z0-9_.-]+',part) and part not in ('.','..')
                          for part in parts), 'TRUSTED_PATH')
    fd = os.open('/',os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for index, part in enumerate(parts):
            parent = os.fstat(fd)
            require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == 0
                    and not parent.st_mode & 0o022, 'TRUSTED_PARENT')
            is_dir = index < len(parts)-1 or directory
            flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
            if is_dir: flags |= os.O_DIRECTORY
            child = os.open(part,flags,dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        require(info.st_uid == 0 and not info.st_mode & 0o022
                and (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)),
                'TRUSTED_OBJECT')
        return fd
    except Exception:
        os.close(fd)
        raise

def trusted_read(path, maximum, *, private=False):
    require(type(maximum) is int and 0 < maximum <= 268435456, 'READ_LIMIT')
    fd = trusted_open(path)
    try:
        before = os.fstat(fd)
        require(before.st_size <= maximum and before.st_nlink == 1
                and (not private or stat.S_IMODE(before.st_mode) == 0o400), 'TRUSTED_FILE')
        chunks, count = [], 0
        while True:
            data = os.read(fd,min(65536,maximum+1-count))
            if not data: break
            chunks.append(data); count += len(data)
            require(count <= maximum, 'READ_LIMIT')
        after = os.fstat(fd)
        require((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns) ==
                (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
                and count == before.st_size, 'READ_CHANGED')
        return b''.join(chunks)
    finally:
        os.close(fd)
raw = trusted_read('/var/lib/opscue-acceptance/approved.json',131072,private=True)
archive = trusted_read('/var/lib/opscue-acceptance/control.zip',8388608)
require(hashlib.sha256(raw).hexdigest() == EXPECTED_PACKET_SHA256, 'PACKET_DIGEST')
require(hashlib.sha256(archive).hexdigest() == EXPECTED_CONTROL_ARCHIVE_SHA256, 'CONTROL_DIGEST')
# Archive digest/commit association must have independent authenticated provenance,
# not just a commit label inside the ZIP. No filesystem code path is imported.
with zipfile.ZipFile(io.BytesIO(archive)) as source:
    entries = source.infolist()
    names = [entry.filename for entry in entries]
    require(0 < len(entries) <= 64 and len(names) == len(set(names))
            and 'CONTROL_SHA' in names and 'control/__init__.py' in names, 'CONTROL_LAYOUT')
    for entry in entries:
        require(entry.filename == 'CONTROL_SHA' or
                re.fullmatch(r'control/[A-Za-z0-9_-]+\.(py|sh|txt)',entry.filename), 'CONTROL_PATH')
        require(entry.compress_type == zipfile.ZIP_STORED and entry.file_size <= 200000
                and stat.S_IFMT(entry.external_attr >> 16) in (0,stat.S_IFREG), 'CONTROL_TYPE')
        source.read(entry.filename)  # bounded, stored members; validates CRC before import
    require(source.read('CONTROL_SHA').decode('ascii').strip() == EXPECTED_CONTROL_SHA, 'CONTROL_COMMIT')
fd = os.memfd_create('opscue-trusted-control',os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
try:
    offset = 0
    while offset < len(archive):
        count = os.write(fd,archive[offset:])
        require(count > 0,'CONTROL_WRITE')
        offset += count
    os.fchmod(fd,0o400)
    mask = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
    fcntl.fcntl(fd,fcntl.F_ADD_SEALS,mask)
    require(fcntl.fcntl(fd,fcntl.F_GET_SEALS) & mask == mask,'CONTROL_SEALS')
    os.lseek(fd,0,os.SEEK_SET)
    sys.path.insert(0, "/proc/self/fd/" + str(fd))
    from control.cli import run_os_acceptance
    # Deliberately disconnected. Real runtime/ledger/lifecycle/case adapters must
    # be separately reviewed, digest-pinned and adopted in trusted code.
    # No adapter module/path/callable is ever accepted from approved.json.
    run_os_acceptance(raw,EXPECTED_PACKET_SHA256,archive)
finally:
    os.close(fd)
PY
```


Expected cases are unchanged: normal exit0 with detached descendants/listener
reclaimed; forced exit124 after12s plus5s kill grace; file/network violations
exit1 before test release. The last case injects a unique typed observation
denial, records rejection and cleanupVerified:false, and requires whole-VM
disposal. It cannot turn unrelated PermissionError or cleanup errors into a PASS.

The independent backend must atomically bind record ID, packet digest, actual
run ID/attempt, operator/PM approver, control/archive/image/kernel/bootstrap/
toolchain/command digests, expiry and OS-only scope. A reservation is consumed
even on later failure; unknown transaction outcomes are not retried. Its runtime
verification and lease checks must authenticate actual GitHub/Environment facts.
The test-only in-memory ledger is not durable authority. No real private backend
or credentials are provisioned in this change.

The lifecycle adapter must verify a provider/platform deadline bound to the same
run/attempt, single ubuntu-24.04 VM/job, 1200s limit and hard stop/disposal scheduled
**outside** the tested process/namespace. It must use bounded control-plane calls
within the timeout grace, retain a private failure record even if local storage
fails, and honor an idempotent disposal request. No successful request receipt may
be represented as a completed disposal receipt. No real lifecycle service is
implemented; unavailable/unknown functions cause refusal before cases.

Private evidence includes the packet/command/artifact identities, monotonic
timeline, consumed lease reference, case exits, held FD hashes/owner/mode/seals,
root write/grow/shrink refusals, outside input mount IDs, namespaces and process/
listener observations. Every case factory must persist supervisor.log and
failure/observation evidence before close; close must not delete unsaved logs.
No public artifact upload or approval record in Actions logs. If evidence cannot
be preserved, fail the acceptance and still stop/dispose the VM. PM independently
verifies provider disposal after job termination. Storage must survive VM loss;
its actual private destination/transport is still unassigned.

Stop immediately on mismatch, expired/replayed grant, missing feature, failed
observation, residue, failed evidence storage, or unknown watchdog/disposal result.
Never weaken the requirements for missing Landlock: sealed memfd/read-only mount/
privilege separation still need OS proof. No automatic restart, retry, refund,
migration/DB/Auth operation or fallback to Windows/legacy. Recovery requires new
independent approval/record/run; do not reuse the VM. Environment creation,
package acquisition, privileged execution and Workflow adoption remain separate.


## Validation Web environment: one approval-controlled manual procedure

No Vercel/Supabase target is connected or created by this procedure now.

1. **PM scope/cost approval:** choose a new verification-only Vercel Project and
   team, dedicated Supabase target, approved application SHA and public upload
   scope. Confirm plan/use eligibility and JPY0 usage/stop conditions. Hobby is
   not a blanket approval for a business workload; no paid feature/upgrade.
   Existing projects, production/legacy DB, shared credentials and domains are
   excluded. Keep the Infra OS acceptance independent of FE/BE planning.
2. **BE acceptance prerequisites:** invitation acceptance + effective Developer
   permissions, Hosted PostgreSQL compatibility, ordered migrations, synthetic
   Auth/fixtures, Auth/RLS/RPC acceptance and stop/restore/retry plan. PM separately
   approves each real DB/Auth/migration operation. Jobs/notifications/outbound
   effects must be provably disabled; absent controls mean stop, not assumed off.
   DEC-13 remains unactivated; independent DB planning continues.
3. **Empty Project creation approval:** PM creates an empty validation Project
   in the chosen team (not Git import). Configure Next.js/root directory/approved
   Node/build settings, but no Git integration, automatic deploy, Cron, hooks or
   production alias. Creating/linking a Project is an external write and requires
   that explicit approval; the agent does none in this phase.
4. **Access and configuration approval:** enable Vercel Authentication with
   All Deployments protection and confirm every generated URL is protected before
   publishing. Assign only authorized reviewers. PM manages Preview-only target
   URL/key variables; no service_role/client secret, production/legacy values or
   secrets in command arguments/logs/GitHub. Verify Supabase Auth site/redirect
   allowlist against the selected protected URL under a separate Auth approval.
5. **Local link/build approval:** use a clean isolated checkout of the fixed
   application SHA. After PM confirms the new Project ID/team, only then run
   `vercel link --project <PM_PROJECT_ID> --scope <PM_TEAM>` in that checkout.
   Record its local .vercel target; reject any existing wrong link. Environment
   pull/registration is PM-managed and separately approved. Build/prerender may
   access DB/external services, so it is not an offline-only permission. Do not
   disable the existing Preview guard to obtain a green build.
6. **Single manual Preview deployment approval:** after all previous gates and
   source upload review, `vercel deploy --scope <PM_TEAM> --yes` from that fixed
   linked checkout; no `--prod`, promotion, Git link or automatic rerun. Freeze
   CLI version, exact command, target IDs/SHA/input hash/operator/time before use.
   This remote build/deploy and any resulting DB traffic require explicit scope.
   Stop on a wrong team/project/target, unapproved traffic or cost, unexpected job
   startup, exposed URL, guard failure or secret leakage. No product-browser or
   DB/Auth acceptance is inferred from deployment success.
7. **Receipt and recovery:** record deployment ID/URL/source SHA/config metadata,
   access protection, job/notification suppression, budget and authorized test
   scope privately. FE supplies UI cases; BE supplies DB acceptance. If failure,
   cancel build/disable access under PM's approved stop procedure; no automatic
   promotion, rollback migration, deletion or redeploy. Every retry needs a new
   approval. Public summaries contain no real target identifiers or credentials.

Sources: [Vercel Git automation](https://vercel.com/docs/git),
[Deployment Protection](https://vercel.com/docs/deployment-protection),
[Hobby eligibility](https://vercel.com/docs/plans/hobby),
[Supabase environment separation](https://supabase.com/docs/guides/deployment/managing-environments).
