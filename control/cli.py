"""Unconditionally closed until separate adoption and privileged-run authorization."""
def main():
    print('OPSCUE_CONTROL_NOT_ADOPTED: static implementation only; executionAuthorized:false')
    return 78

if __name__ == '__main__':
    raise SystemExit(main())

# Preparation is callable only by a future trusted controller. No launch entry.
import json
from dataclasses import dataclass
from hashlib import sha256
from datetime import datetime, timezone
from .approval import require, PrivateLedger
from .shared import bind_record
from .acquire import SealedBundle

def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(',',':'),ensure_ascii=True,allow_nan=False).encode()

@dataclass
class PreparedRun:
    bundle: object
    driver: object
    ledger: object
    lease: object
    record: dict
    claims: dict
    executionAuthorized: bool = False

    def close(self):
        self.bundle.close()

def prepare_connection(token, record_id, policy, *, identity=None, ledger=None,
                       environment_reader=None, bundle_reader=None,
                       bundle_factory=SealedBundle, driver_factory=None, clock=None):
    """Authenticate, consume a private grant, seal bytes, connect a closed driver.

    The actual private service is intentionally absent. A synthetic backend may
    exercise tests but can never connect a real OS driver.
    """
    from .linux_driver import LinuxDriver
    import time
    require(identity is not None and isinstance(ledger,PrivateLedger)
            and ledger.backend is not None and callable(environment_reader)
            and callable(bundle_reader), 'CONNECTION_DISCONNECTED')
    driver_factory = LinuxDriver if driver_factory is None else driver_factory
    require(not getattr(ledger.backend,'synthetic_only',False) or driver_factory is not LinuxDriver,
            'SYNTHETIC_LEDGER_NOT_EXECUTION')
    clock = time.time if clock is None else clock
    if driver_factory is LinuxDriver:
        ledger.check_bootstrap(policy['pins']['bootstrap_digest'])
    claims = identity.authenticate(token,policy,int(clock()))
    def environment():
        snapshot = environment_reader(claims['run_id'],claims['run_attempt'])
        require(snapshot['name'] == 'opscue-protected-execution'
                and snapshot['can_admins_bypass'] is False
                and snapshot['prevent_self_review'] is True
                and snapshot['branches'] == ('main',) and snapshot['tags'] == ()
                and snapshot['reviewers'] == (policy['pm_id'],)
                and snapshot['approved_by'] == policy['pm_id']
                and snapshot['approved_by'] != claims['actor_id']
                and snapshot['run_id'] == claims['run_id']
                and snapshot['attempt'] == claims['run_attempt']
                and snapshot['secrets_count'] == snapshot['variables_count'] == 0, 'ENVIRONMENT_GATE')
    environment()
    record, revision = ledger.read(record_id)
    require(record['approver_id'] == policy['pm_id'], 'APPROVER')
    inputs, files, manifest, commits = bundle_reader(record)
    require(commits == {'control':record['launcher_sha'],'input':record['candidate_sha'],
                        'toolchain':record['toolchain_sha']}, 'SOURCE_COMMIT')
    pins = policy['pins']
    require(record['context_digest'] == sha256(canonical(claims)).hexdigest(), 'CONTEXT_DIGEST')
    now = datetime.fromtimestamp(clock(),timezone.utc).isoformat(timespec='milliseconds').replace('+00:00','Z')
    bind_record(claims,record,pins,canonical(inputs),now)
    require(record['candidate_sha'] == pins['candidate_sha'], 'CANDIDATE_PIN')
    for role, digest_key in (('control','control_digest'),('toolchain','toolchain_digest')):
        role_entries = [item for item in manifest if item['role'] == role]
        require(bool(role_entries) and sha256(canonical(role_entries)).hexdigest() == pins[digest_key], 'ROLE_DIGEST')
    from .shared import measure_blobs
    input_blobs = [{'path':entry['path'],'mode':entry['mode'],
                    'content':files['/work/'+entry['path'].rsplit('/',1)[1]]} for entry in inputs]
    measure_blobs(record['profile'],input_blobs,inputs)
    expected_inputs = {'/work/'+entry['path'].rsplit('/',1)[1]:entry['sha256'] for entry in inputs}
    require({item['path']:item['sha256'] for item in manifest if item['role']=='input'} == expected_inputs,
            'INPUT_LAYOUT')
    # Atomic reservation is consumed BEFORE OS resources; any later failure stays consumed.
    lease = ledger.reserve(record,claims,revision)
    bundle = None
    try:
        bundle = bundle_factory(files,manifest)
        def recheck():
            if driver_factory is LinuxDriver:
                ledger.check_bootstrap(policy['pins']['bootstrap_digest'])
            fresh = identity.authenticate(token,policy,int(clock()))
            require(canonical(fresh) == canonical(claims), 'CONTEXT_CHANGED')
            environment()
            instant_now = datetime.fromtimestamp(clock(),timezone.utc)
            from .approval import instant
            require(instant(record['valid_from']) <= instant_now < instant(record['expires_at']), 'GRANT_EXPIRED')
            ledger.recheck(lease,record,claims)
            bundle.recheck()
        recheck()
        driver = driver_factory(policy['control_path'],policy['input_path'],
                                policy['toolchain_path'],policy['scratch_path'],
                                bundle=bundle,pre_release=recheck)
        return PreparedRun(bundle,driver,ledger,lease,record,claims)
    except Exception:
        if bundle is not None: bundle.close()
        raise

def run_os_acceptance(raw, expected_digest, control_archive, *, runtime=None, ledger=None,
                      lifecycle=None, case_factory=None, evidence_factory=None,
                      wall_clock=None, monotonic=None):
    """Closed OS-only orchestration. Trusted adapters are never loaded from a packet."""
    import time
    from .approval import validate_os_packet, consume_os_packet
    from .acquire import PrivateEvidence
    from .supervisor import AcceptanceDeadline, SyntheticObservationDenied, supervise
    require(type(runtime) is dict and ledger is not None and lifecycle is not None
            and callable(case_factory), 'OS_ACCEPTANCE_DISCONNECTED')
    wall_clock = time.time if wall_clock is None else wall_clock
    packet = validate_os_packet(raw,expected_digest,runtime,wall_clock())
    require(type(control_archive) is bytes
            and sha256(control_archive).hexdigest() == packet['control_archive_digest'], 'CONTROL_ARCHIVE')
    require(all(callable(getattr(lifecycle,name,None)) for name in (
        'arm_deadline_and_disposal','verify_deadline','check_deadline',
        'request_disposal','verify_disposal_request','record_failure')), 'LIFECYCLE_DISCONNECTED')
    evidence_factory = PrivateEvidence if evidence_factory is None else evidence_factory
    evidence, guard, lease, primary = None, None, None, None
    errors, results = [], []
    phase = 'runtime'
    try:
        require(isinstance(ledger,PrivateLedger) and ledger.backend is not None
                and callable(getattr(ledger.backend,'verify_os_runtime',None)), 'OS_RUNTIME_DISCONNECTED')
        ledger.backend.verify_os_runtime(dict(runtime),expected_digest)
        phase = 'deadline'
        guard = AcceptanceDeadline(lifecycle,packet,clock=monotonic)
        guard.install_termination_handler()
        phase = 'reservation'
        lease = consume_os_packet(ledger,packet,expected_digest)
        phase = 'evidence'
        evidence = evidence_factory(packet['run_id'],packet['attempt'])
        evidence.write('started',dict(run_id=packet['run_id'],attempt=1,
                       packet_digest=expected_digest,control_sha=packet['control_sha']))
        def check():
            guard.check()
            require(packet['issued_at'] <= wall_clock() < packet['expires_at'], 'PACKET_EXPIRED')
            ledger.backend.check_os_lease(lease,dict(packet),expected_digest)
        for mode in ('os-normal','os-forced','file-violation','network-violation','observation-failure'):
            phase = mode
            check()
            case, denial, case_failure = None, None, None
            try:
                # A factory may acquire bytes/create resources only AFTER the atomic consumption.
                case = case_factory(dict(packet),lease,mode,check)
                check()
                original = case.driver.pre_release
                def release():
                    check()
                    original()
                case.driver.pre_release = release
                if mode == 'observation-failure':
                    # The case factory injects a typed observation denial into the real observer.
                    denial = SyntheticObservationDenied('SYNTHETIC_OBSERVATION_DENIED')
                    def deny_observation(_pid):
                        raise denial
                    case.driver.observer.capture = deny_observation
                    result = supervise(case.driver,'os-normal')
                    raise RuntimeError('OBSERVATION_FAILURE_ACCEPTED')
                result = supervise(case.driver,mode)
                check()
                results.append(result)
            except SyntheticObservationDenied as error:
                if mode != 'observation-failure' or error is not denial:
                    case_failure = error
                else:
                    # Expected refusal, not proof of cleanup; whole-VM disposal still required.
                    results.append(dict(mode=mode,refused=True,cleanupVerified=False,executionAuthorized=False))
            except BaseException as error:
                case_failure = error
            finally:
                if case is not None:
                    for action in (lambda: case.persist_evidence(evidence), case.close):
                        try: action()
                        except BaseException as cleanup_error:
                            if case_failure is None: case_failure = cleanup_error
                            else: errors.append(type(cleanup_error).__name__)
            if case_failure is not None:
                raise case_failure
        phase = 'result'
        evidence.write('result',dict(cases=results,executionAuthorized=False,
                                     acceptanceComplete=False,disposal='pending'))
    except BaseException as error:
        primary = error
        report = dict(run_id=packet['run_id'],attempt=1,phase=phase,error_type=type(error).__name__,secondary_errors=list(errors),
                      executionAuthorized=False,acceptanceComplete=False)
        try:
            if evidence is not None: evidence.write('failure',report)
            else: lifecycle.record_failure(report)
        except BaseException as storage_error:
            errors.append(type(storage_error).__name__)
            try: lifecycle.record_failure(report)
            except BaseException as fallback_error: errors.append(type(fallback_error).__name__)
    finally:
        # Every valid/connected attempt requests disposal, even arming/storage/consumption failure.
        try:
            receipt = (guard.dispose() if guard is not None else lifecycle.request_disposal(dict(packet)))
            require(type(receipt) is dict and receipt.get('state') == 'requested'
                    and receipt.get('run_id') == packet['run_id']
                    and type(receipt.get('attempt')) is int and receipt['attempt'] == 1, 'DISPOSAL_ACK')
            if guard is None: lifecycle.verify_disposal_request(receipt,dict(packet))
            if evidence is not None:
                evidence.write('disposal',dict(state='requested',run_id=packet['run_id'],attempt=1,
                                               completionVerified=False))
        except BaseException as disposal_error:
            errors.append(type(disposal_error).__name__)
            try:
                lifecycle.record_failure(dict(run_id=packet['run_id'],attempt=1,phase='disposal',
                                              error_type=type(disposal_error).__name__))
            except BaseException as fallback_error: errors.append(type(fallback_error).__name__)
        if guard is not None:
            try: guard.restore_termination_handler()
            except BaseException as restore_error: errors.append(type(restore_error).__name__)
        if evidence is not None:
            try: evidence.close()
            except BaseException as close_error: errors.append(type(close_error).__name__)
    if primary is not None or errors:
        # Do not leak private transport exception messages into public Actions logs.
        from .approval import Refused
        raise Refused('OS_ACCEPTANCE_FAILED:'+phase+':'+(type(primary).__name__ if primary else 'cleanup')) from None
    return dict(executionAuthorized=False,acceptanceComplete=False,disposal='pending_external_confirmation')
