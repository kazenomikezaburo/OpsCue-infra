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
