"""Pure binding checks; matching never confers execution permission."""
from datetime import datetime
from hashlib import sha256
import re

PATHS = tuple('tools/ci-browser-ui/' + name for name in (
    'fixture.css', 'fixture.html', 'fixture.js', 'playwright.config.mjs',
    'recruitment.spec.mjs', 'server.mjs'))

class Refused(ValueError):
    pass

def require(condition, code):
    if not condition:
        raise Refused(code)

def fields(value, expected):
    require(type(value) is dict and set(value) == set(expected), 'STRUCTURE')

def hex_value(value, length):
    return type(value) is str and re.fullmatch('[0-9a-f]{' + str(length) + '}', value) is not None and set(value) != {'0'}

def instant(value):
    require(type(value) is str and re.fullmatch(r'\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z', value), 'TIME')
    try:
        parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
    except ValueError as error:
        raise Refused('TIME') from error
    return parsed

def validate_manifest(items):
    require(type(items) is list and len(items) == len(PATHS), 'MANIFEST')
    for expected, item in zip(PATHS, items):
        fields(item, ('path', 'sha256', 'mode'))
        require(item['path'] == expected and hex_value(item['sha256'], 64) and item['mode'] == '100644', 'MANIFEST')

def compare(context, record, now):
    """Context/record provenance must be independently verified by a future adapter."""
    fields(context, ('repository', 'repository_id', 'event', 'ref', 'workflow_path',
                     'workflow_sha', 'actor', 'run_id', 'run_attempt'))
    fields(record, ('approval_id', 'repository_id', 'workflow_sha', 'launcher_sha',
                    'candidate_sha', 'operator', 'approver', 'run_id', 'valid_from',
                    'expires_at', 'files', 'profile', 'status'))
    require(context['repository'] == 'kazenomikezaburo/OpsCue-infra', 'CONTROL_REPOSITORY')
    require(context['event'] == 'workflow_dispatch' and context['ref'] == 'refs/heads/main', 'WORKFLOW_ORIGIN')
    require(context['workflow_path'] == '.github/workflows/ci-browser-protected.yml', 'WORKFLOW_ORIGIN')
    for key in ('workflow_sha', 'launcher_sha', 'candidate_sha'):
        require(hex_value(record[key], 40), 'SHA')
    require(context['workflow_sha'] == record['workflow_sha'], 'WORKFLOW_SHA')
    for key in ('repository_id', 'run_id'):
        require(type(record[key]) is str and re.fullmatch('[1-9][0-9]{0,19}', record[key]), 'IDENTITY')
        require(context[key] == record[key], 'IDENTITY')
    require(type(context['run_attempt']) is int and context['run_attempt'] == 1, 'REPLAY')
    require(record['status'] == 'approved-synthetic-design' and record['profile'] == 'ci2c', 'APPROVAL')
    for key in ('approval_id', 'operator', 'approver'):
        require(type(record[key]) is str and re.fullmatch('[A-Za-z0-9_-]{1,64}', record[key]), 'APPROVAL')
    require(context['actor'] == record['operator'] and record['operator'] != record['approver'], 'SEPARATION')
    require(instant(record['valid_from']) <= instant(now) < instant(record['expires_at']), 'EXPIRED')
    validate_manifest(record['files'])
    return {'matched': True, 'executionAuthorized': False, 'adoptionRequired': True}

def verify_objects(objects, manifest):
    """Acquire exact in-memory Git blobs as data; never evaluate their contents."""
    validate_manifest(manifest)
    require(type(objects) is list and len(objects) == len(PATHS), 'OBJECTS')
    verified = []
    for expected, blob in zip(manifest, objects):
        fields(blob, ('path', 'mode', 'content'))
        require(blob['path'] == expected['path'] and blob['mode'] == '100644', 'OBJECT_MODE')
        require(type(blob['content']) is bytes and len(blob['content']) <= 2_000_000, 'OBJECT_SIZE')
        require(sha256(blob['content']).hexdigest() == expected['sha256'], 'OBJECT_HASH')
        verified.append((expected['path'].rsplit('/', 1)[1], blob['content']))
    return tuple(verified)
