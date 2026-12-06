"""Shared decision model, never an authentication or execution adapter.

All facts below require independently authenticated acquisition. This module
compares synthetic/public inputs only; its result never grants execution.
"""
from hashlib import sha256
from .approval import fields, require, hex_value, instant, PATHS

PROFILES = {
    'os-probe': ('synthetic/probe.txt',),
    'ci2c': PATHS,
    'ci3': ('scripts/ci3/validate-input.mjs', 'scripts/ci3/validate-input.test.mjs'),
}

def check_claims(claims, api, policy, now):
    """Compare already signature-verified OIDC claims with independent API facts.

    Raw JWT decoding is intentionally absent. Signature/JWKS verification,
    TLS/issuer acquisition and freshness must be supplied by the future adapter.
    """
    keys = ('repository', 'repository_id', 'actor', 'actor_id', 'run_id',
            'run_attempt', 'event_name', 'ref', 'workflow_ref', 'workflow_sha')
    require(type(claims) is dict and type(api) is dict, 'CONTEXT')
    for key in keys:
        require(key in claims and key in api and claims[key] == api[key], 'CONTEXT_BINDING')
    require(claims['repository'] == policy['repository']
            and claims['repository_id'] == policy['repository_id'], 'REPOSITORY')
    require(claims['event_name'] == 'workflow_dispatch' and claims['ref'] == 'refs/heads/main', 'ORIGIN')
    require(claims['workflow_ref'] == policy['workflow_ref']
            and claims['workflow_sha'] == policy['workflow_sha']
            and hex_value(policy['workflow_sha'], 40), 'WORKFLOW')
    require(claims.get('iss') == 'https://token.actions.githubusercontent.com'
            and claims.get('aud') == policy['audience']
            and claims.get('sub') == policy['subject'], 'OIDC_POLICY')
    require(all(type(claims.get(key)) is int for key in ('iat', 'nbf', 'exp'))
            and type(now) is int, 'CLAIM_TIME')
    require(claims['nbf'] <= now < claims['exp'] and claims['iat'] <= now
            and 0 < claims['exp'] - claims['iat'] <= 300, 'CLAIM_TIME')
    require(type(claims.get('jti')) is str and 1 <= len(claims['jti']) <= 128, 'JTI')
    require(claims['run_attempt'] == '1', 'ATTEMPT')
    require(api.get('triggering_actor_id') == claims['actor_id'], 'RERUN_ACTOR')
    return {'matched': True, 'executionAuthorized': False}

def measure_blobs(profile, blobs, manifest):
    require(profile in PROFILES and type(blobs) is list and type(manifest) is list, 'PROFILE')
    paths = PROFILES[profile]
    require(len(blobs) == len(manifest) == len(paths), 'MANIFEST')
    measured = []
    for path, blob, entry in zip(paths, blobs, manifest):
        fields(entry, ('path', 'sha256', 'mode'))
        fields(blob, ('path', 'mode', 'content'))
        require(entry['path'] == blob['path'] == path
                and entry['mode'] == blob['mode'] == '100644', 'BLOB_TYPE')
        require(type(blob['content']) is bytes and len(blob['content']) <= 2_000_000, 'BLOB_SIZE')
        digest = sha256(blob['content']).hexdigest()
        require(hex_value(entry['sha256'], 64) and digest == entry['sha256'], 'BLOB_HASH')
        measured.append((path, digest, len(blob['content'])))
    return tuple(measured)

def bind_record(context, record, pins, manifest, now):
    fields(record, ('record_id', 'context_digest', 'operator_id', 'approver_id',
                    'run_id', 'attempt', 'profile', 'candidate_repository',
                    'candidate_sha', 'workflow_sha', 'launcher_sha', 'toolchain_sha',
                    'toolchain_digest', 'manifest_digest', 'valid_from', 'expires_at'))
    require(record['profile'] in PROFILES, 'PROFILE')
    require(record['operator_id'] == context['actor_id']
            and record['operator_id'] != record['approver_id'], 'SEPARATION')
    require(record['run_id'] == context['run_id'] and record['attempt'] == context['run_attempt'] == '1', 'RUN')
    require(record['context_digest'] == pins['context_digest']
            and hex_value(record['context_digest'], 64), 'CONTEXT_DIGEST')
    for key in ('workflow_sha', 'launcher_sha', 'toolchain_sha'):
        require(hex_value(record[key], 40) and record[key] == pins[key], 'PIN')
    require(record['workflow_sha'] == context['workflow_sha'], 'PIN')
    require(hex_value(record['toolchain_digest'], 64)
            and record['toolchain_digest'] == pins['toolchain_digest'], 'TOOLCHAIN')
    require(record['candidate_repository'] == pins['candidate_repository']
            and hex_value(record['candidate_sha'], 40), 'CANDIDATE')
    # Canonical ordered manifest bytes are supplied by the reviewed serializer.
    require(type(manifest) is bytes and len(manifest) <= 16_384
            and sha256(manifest).hexdigest() == record['manifest_digest'], 'MANIFEST_DIGEST')
    require(instant(record['valid_from']) <= instant(now) < instant(record['expires_at']), 'EXPIRED')
    require(type(record['record_id']) is str and 1 <= len(record['record_id']) <= 128, 'RECORD')
    return {'matched': True, 'executionAuthorized': False}

def reserve(ledger, record_id, run_id, attempt, jti, expected_revision):
    """Pure proposed CAS transition. A private atomic durable adapter is mandatory."""
    fields(ledger, ('revision', 'records', 'runs', 'jtis'))
    require(type(expected_revision) is int and type(ledger['revision']) is int
            and ledger['revision'] == expected_revision, 'LEDGER_VERSION')
    require(all(type(ledger[key]) is tuple for key in ('records', 'runs', 'jtis')), 'LEDGER')
    require(all(type(value) is str and 0 < len(value) <= 128 for value in (record_id, run_id, jti))
            and attempt == '1', 'RESERVATION')
    key = (run_id, attempt)
    require(record_id not in ledger['records'] and key not in ledger['runs']
            and jti not in ledger['jtis'], 'REPLAY')
    return {'revision': expected_revision + 1, 'records': ledger['records'] + (record_id,),
            'runs': ledger['runs'] + (key,), 'jtis': ledger['jtis'] + (jti,)}

def check_stage(before, at_release, expected):
    """Compare kernel-derived snapshots, not chmod success or candidate reports."""
    require(type(before) is dict and type(at_release) is dict and before == at_release, 'TOCTOU')
    fields(before, ('mount_id', 'read_only', 'root_uid', 'root_mode', 'entries'))
    require(type(before['mount_id']) is int and before['mount_id'] > 0
            and before['read_only'] is True and before['root_uid'] == 0
            and before['root_mode'] == 0o555, 'STAGE_BOUNDARY')
    require(type(before['entries']) is tuple and len(before['entries']) == len(expected), 'STAGE')
    for actual, measured in zip(before['entries'], expected):
        fields(actual, ('path', 'sha256', 'size', 'device', 'inode', 'uid', 'mode', 'links'))
        require((actual['path'], actual['sha256'], actual['size']) == measured, 'STAGE_BYTES')
        require(actual['uid'] == 0 and actual['mode'] == 0o444 and actual['links'] == 1
                and type(actual['device']) is int and actual['device'] >= 0
                and type(actual['inode']) is int and actual['inode'] > 0, 'STAGE_OBJECT')
    return {'matched': True, 'executionAuthorized': False}

def check_receipt(receipt, run_id, attempt, pins):
    fields(receipt, ('run_id', 'attempt', 'workflow_sha', 'launcher_sha', 'toolchain_digest',
                     'mode', 'exit', 'kernel_identity', 'observation_complete',
                     'remaining_processes', 'remaining_listeners'))
    require(receipt['run_id'] == run_id and receipt['attempt'] == attempt == '1', 'RECEIPT_RUN')
    for key in ('workflow_sha', 'launcher_sha', 'toolchain_digest'):
        require(receipt[key] == pins[key], 'RECEIPT_PIN')
    require(receipt['mode'] in ('normal', 'forced')
            and type(receipt['exit']) is int
            and receipt['exit'] == (0 if receipt['mode'] == 'normal' else 124), 'RECEIPT_EXIT')
    require(receipt['observation_complete'] is True
            and type(receipt['kernel_identity']) is str and bool(receipt['kernel_identity']), 'OBSERVATION')
    require(type(receipt['remaining_processes']) is int and receipt['remaining_processes'] == 0
            and type(receipt['remaining_listeners']) is int and receipt['remaining_listeners'] == 0, 'RESIDUE')
    return {'matched': True, 'executionAuthorized': False}
