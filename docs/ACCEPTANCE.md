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

This first experiment tests OS primitives with trusted synthetic control/probe
bytes only, not product code, browser, application keys, DB, Auth, cloud or a
production ledger. It does not accept the full GitHub/private-ledger connection.
No supplied value is allowed to stand for an actual digest.

| Field | Required before execution |
| --- | --- |
| Control commit | Exact reviewed Infra commit from this PR, frozen in PM approval; no branch name |
| Toolchain | Full content manifest/hash of Linux Python, standard library, ELF loader/libraries, bash/setpriv and required probe dependencies; no Node/Chromium |
| Bootstrap | Independently verified ephemeral Linux image/kernel/root Python/OpenSSL/timeout/unshare/ip/bwrap/nsenter/ss versions and file hashes; free runner only |
| Inputs | Exactly synthetic `/work/probe.txt`; ordered SHA256 manifest, no product refs |
| Operator / approver | Assigned different people; PM approver; Write acceptance and Environment approval verified separately |
| Run / attempt / expiry | Actual single run ID, attempt 1, bounded UTC expiry; no automatic rerun |
| Private evidence | PM-managed grant hash, consumed-run record, command hash, source/toolchain hashes, namespace/mount observations, exit and cleanup results; never public approval records |

Actual Linux artifacts/hashes, operator/run/expiry and the one-off approval are
**not supplied**. The OS command is therefore not executable/approved now.
Do not use the mutable ubuntu-slim static-test image as a privileged OS baseline.
Use a separate disposable, PM-approved Linux VM; outer supervisor root only,
runtime UID/GID65534, all capabilities dropped, no-new-privileges, private PID/
network/mount namespaces, loopback only, synthetic output only. Package
installation/acquisition needs a separately enumerated origin/digest plan;
the command below performs no download or dependency installation.

Proposed full one-off command template (not run; UNSET digest refuses immediately).
PM must stamp the final commit/digests/command and explicitly authorize this
OS-only call; it does not unlock `control.cli.main` or adopt the Workflow.
The root-owned private packet is data, not an imported Python adapter or shell.
Its `files` entries contain absolute source locations of pre-provisioned public
artifacts, plus the same role/path/mode/sha256 manifest used by SealedBundle.
The packet itself and runtime artifact locations belong outside this public repo.

```bash
sudo -- /usr/bin/env -i PATH=/usr/bin:/bin /usr/bin/python3 -I -B - <<'PY'
import errno, hashlib, json, os, pathlib, re, stat, tempfile, time
EXPECTED_PACKET_SHA256 = "UNSET_PM_APPROVAL_REQUIRED"
if not re.fullmatch(r"[0-9a-f]{64}", EXPECTED_PACKET_SHA256):
    raise SystemExit("OS_ACCEPTANCE_NOT_APPROVED")
packet = pathlib.Path("/var/lib/opscue-acceptance/approved.json")
info = packet.lstat()
assert stat.S_ISREG(info.st_mode) and info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o400
raw = packet.read_bytes()
assert len(raw) <= 1048576 and hashlib.sha256(raw).hexdigest() == EXPECTED_PACKET_SHA256
plan = json.loads(raw)
assert plan["attempt"] == 1 and plan["operator_id"] != plan["approver_id"]
assert plan["scope"] == "synthetic-os-primitives-only" and time.time() < plan["expires_epoch"]
assert re.fullmatch(r"[0-9a-f]{40}", plan["control_sha"])
assert re.fullmatch(r"[0-9a-f]{64}", plan["toolchain_digest"])
# Bootstrap image provenance must already be verified independently by PM.
for name, digest in plan["bootstrap_files"].items():
    assert name.startswith("/usr/") or name.startswith("/lib")
    assert hashlib.sha256(pathlib.Path(name).read_bytes()).hexdigest() == digest
manifest = plan["manifest"]
files = {}
for item in manifest:
    source = pathlib.Path(plan["files"][item["path"]])
    st = source.lstat()
    assert stat.S_ISREG(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022
    data = source.read_bytes()
    assert hashlib.sha256(data).hexdigest() == item["sha256"]
    files[item["path"]] = data
assert {x["path"] for x in manifest if x["role"] == "input"} == {"/work/probe.txt"}
assert files["/work/probe.txt"] == b"opscue-os-probe-v1\n"
# Verify toolchain/control manifests against the separately approved packet.
encode = lambda value: json.dumps(value,sort_keys=True,separators=(",",":")).encode()
assert hashlib.sha256(encode([x for x in manifest if x["role"]=="toolchain"])).hexdigest() == plan["toolchain_digest"]
control_manifest = [x for x in manifest if x['role']=='control']
assert hashlib.sha256(encode(control_manifest)).hexdigest() == plan['control_digest']
control_root = pathlib.Path(plan['verified_control_root'])
expected_control = {x['path'].removeprefix('/control/') for x in control_manifest}
actual_control = {str(p.relative_to(control_root)) for p in (control_root/'control').rglob('*') if p.is_file()}
assert actual_control == expected_control
for item in control_manifest:
    source = pathlib.Path(plan['files'][item['path']])
    assert source == control_root / item['path'].removeprefix('/control/')
    assert all(not p.is_symlink() for p in [source, *source.parents])
# All control files are now tied to the independently approved packet/commit.
import sys
sys.path.insert(0,plan["verified_control_root"])
from control.acquire import SealedBundle
from control.linux_driver import LinuxDriver
from control.supervisor import supervise
used = pathlib.Path("/var/lib/opscue-acceptance/used") / (str(plan["run_id"]) + "-1")
claim = os.open(used, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
os.write(claim, raw); os.fsync(claim); os.close(claim)
# PM must also consume this run in the independent record; VM-local markers
# alone cannot prevent replay on another VM. Failure never refunds consumption.
evidence = pathlib.Path('/var/lib/opscue-acceptance/evidence') / str(plan['run_id'])
evidence.mkdir(mode=0o700)
with tempfile.TemporaryDirectory(prefix="opscue-os-") as scratch:
    roots = [pathlib.Path(scratch)/name for name in ("input","toolchain","runs")]
    for root in roots: root.mkdir(mode=0o700)
    def release_check():
        assert time.time() < plan["expires_epoch"]
        bundle.recheck()
    for mode in ("os-normal","os-forced","file-violation","network-violation"):
        bundle = SealedBundle(files,manifest)
        try:
            bundle.recheck()
            seals = []
            for entry, fd, original in bundle.entries:
                if entry['role'] != 'input': continue
                for mutation in (lambda: os.write(fd,b'x'), lambda: os.ftruncate(fd,original.st_size+1), lambda: os.ftruncate(fd,original.st_size-1)):
                    try: mutation()
                    except OSError as error: assert error.errno == errno.EPERM
                    else: raise RuntimeError('sealed input mutation accepted')
                seals.append(dict(path=entry['path'],sha256=entry['sha256'],inode=original.st_ino,
                                  seals=bundle.fcntl.fcntl(fd,bundle.fcntl.F_GET_SEALS)))
            (evidence/(mode+'-seals.json')).write_text(json.dumps(seals))
            driver = LinuxDriver(plan["verified_control_root"],str(roots[0]),
                                 str(roots[1]),str(roots[2]),bundle=bundle,pre_release=release_check)
            capture = driver.capture
            def capture_evidence(handle):
                observed = capture(handle)
                (evidence/(mode+'-namespaces.json')).write_text(json.dumps(observed))
                return observed
            driver.capture = capture_evidence
            result = supervise(driver,mode)
            assert result["observed"] and result["executionAuthorized"] is False
            # Trusted outer observer, not candidate output, supplies mount evidence.
            (evidence/(mode+".json")).write_text(json.dumps(result))
        finally:
            bundle.close()
    bundle = SealedBundle(files,manifest)
    try:
        driver = LinuxDriver(plan["verified_control_root"],str(roots[0]),str(roots[1]),
                             str(roots[2]),bundle=bundle,pre_release=release_check)
        def observation_failure(_pid):
            raise PermissionError("synthetic observation failure")
        driver.observer.capture = observation_failure
        try:
            supervise(driver,"os-normal")
        except PermissionError:
            pass
        else:
            raise RuntimeError("observation failure was accepted")
    finally:
        bundle.close()
    # Operator captures sanitized evidence into PM's private store BEFORE disposal.
    print("OS primitive cases complete; observation-failure cleanup is NOT proven; destroy VM")
PY
```

Before approving the template, freeze its actual packet/source/toolchain hashes,
root-owned source closure/import path and independently consumed run reservation.
The placeholder must not be filled from candidate JSON or a self-reported hash.
The control SHA/complete control manifest must be verified before Python imports.
The command is a review candidate, not a substitute for those preconditions.

Expected cases: os-normal exit0 with detached descendants/listener reclaimed;
os-forced exit124 after12s with kill-after5s and whole namespace/listener reclaimed;
file/network violations exit1 before probe/test release with no listener. For
observational denial, no accepted result, no further case/retry, abort outer group
and destroy the entire VM; do not claim zero residue without external evidence.
The first observed failure ends the command; preserve private failure evidence.

Immutability evidence: held-FD hash/identity/owner/mode/seal mask, attempted root
write/grow/shrink refusal (one-off OS evidence still required), and outside
read-only mount IDs before boot release. Success must include original byte/hash
match after run. Candidate markers cannot prove these properties.

Resource/cleanup limits: at most four positive/refusal modes plus one observation
failure, one VM/run, no retries; mode wall limits180s (forced12s+5s kill grace),
overall20 minutes. No paid runner or artifact upload. If JPY0 is not confirmed,
stop. On any uncertain cleanup, immediately stop/discard the entire VM. PM saves
sanitized evidence first; destroy scratch only within its verified absolute path,
close all held FDs, terminate the run and confirm VM disposal. Never reuse the
VM/packet/reservation; recovery needs a fresh explicit PM approval and run.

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
