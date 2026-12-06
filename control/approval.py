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

# Connection adapters below are unreachable from the public refusing CLI.
import base64
import ctypes
import json
import os
from threading import Lock

def json_object(raw):
    require(type(raw) is bytes and len(raw) <= 131072, 'JSON_SIZE')
    def unique(pairs):
        result = {}
        for key, value in pairs:
            require(key not in result, 'DUPLICATE_JSON')
            result[key] = value
        return result
    value = json.loads(raw, object_pairs_hook=unique,
                       parse_constant=lambda _: require(False, 'JSON_CONSTANT'))
    require(type(value) is dict, 'JSON_OBJECT')
    return value

def unbase64(value):
    require(type(value) is str and 0 < len(value) <= 32768
            and re.fullmatch('[A-Za-z0-9_-]+', value), 'BASE64')
    decoded = base64.urlsafe_b64decode(value + '=' * (-len(value) % 4))
    require(base64.urlsafe_b64encode(decoded).decode().rstrip('=') == value, 'BASE64')
    return decoded

def verify_rs256(jwk, message, signature):
    """OpenSSL EVP verifies public RSA signatures; no signing/key generation."""
    require(jwk.get('kty') == 'RSA' and jwk.get('e') == 'AQAB', 'RSA_KEY')
    n, e = unbase64(jwk['n']), unbase64(jwk['e'])
    require(256 <= len(n) <= 512 and n[0] >= 128
            and len(signature) == len(n), 'RSA_SIZE')
    def der(tag, body):
        length = len(body)
        size = length.to_bytes((length.bit_length()+7)//8 or 1, 'big')
        return bytes([tag]) + (bytes([length]) if length < 128 else bytes([128+len(size)])+size) + body
    def integer(raw):
        return der(2, (b'\0' if raw[0] & 128 else b'') + raw)
    rsa = der(48, integer(n) + integer(e))
    encoded = der(48, bytes.fromhex('300d06092a864886f70d0101010500') + der(3, b'\0' + rsa))
    # Toolchain policy must cover this library and Python before adopting the adapter.
    path = ('C:/Program Files/Git/mingw64/bin/libcrypto-3-x64.dll' if os.name == 'nt'
            else '/usr/lib/x86_64-linux-gnu/libcrypto.so.3')
    lib = ctypes.CDLL(path)
    pointer, size_t = ctypes.c_void_p, ctypes.c_size_t
    lib.d2i_PUBKEY.argtypes = [pointer, ctypes.POINTER(pointer), ctypes.c_long]
    lib.d2i_PUBKEY.restype = pointer
    lib.EVP_MD_CTX_new.restype = pointer
    lib.EVP_sha256.restype = pointer
    lib.EVP_DigestVerifyInit.argtypes = [pointer,pointer,pointer,pointer,pointer]
    lib.EVP_DigestVerify.argtypes = [pointer,pointer,size_t,pointer,size_t]
    lib.EVP_MD_CTX_free.argtypes = [pointer]
    lib.EVP_PKEY_free.argtypes = [pointer]
    buffer = ctypes.create_string_buffer(encoded)
    cursor = pointer(ctypes.addressof(buffer))
    key = lib.d2i_PUBKEY(None, ctypes.byref(cursor), len(encoded))
    context = lib.EVP_MD_CTX_new()
    try:
        require(key and context, 'RSA_PARSE')
        require(lib.EVP_DigestVerifyInit(context,None,lib.EVP_sha256(),None,key) == 1, 'RSA_INIT')
        require(lib.EVP_DigestVerify(context,signature,len(signature),message,len(message)) == 1, 'SIGNATURE')
    finally:
        if context: lib.EVP_MD_CTX_free(context)
        if key: lib.EVP_PKEY_free(key)

class GitHubIdentity:
    """Read-only origin-pinned transport. No token request or credential lookup."""
    JWKS = 'https://token.actions.githubusercontent.com/.well-known/jwks'

    def __init__(self, fetch=None):
        self.fetch = fetch

    def authenticate(self, token, policy, now):
        from .shared import check_claims
        require(callable(self.fetch), 'IDENTITY_TRANSPORT_DISCONNECTED')
        require(type(token) is str and len(token) <= 32768 and token.count('.') == 2, 'JWT')
        head, body, signature = token.split('.')
        header = json_object(unbase64(head))
        require(set(header) <= {'alg','typ','kid'} and header.get('alg') == 'RS256'
                and header.get('typ') == 'JWT' and type(header.get('kid')) is str
                and 0 < len(header['kid']) <= 128, 'JOSE')
        jwks = json_object(self.fetch(self.JWKS))
        require(type(jwks.get('keys')) is list and len(jwks['keys']) <= 20, 'JWKS')
        keys = [key for key in jwks['keys'] if key.get('kid') == header['kid']]
        require(len(keys) == 1 and keys[0].get('use') == 'sig'
                and keys[0].get('alg') == 'RS256', 'JWKS_KEY')
        verify_rs256(keys[0], (head+'.'+body).encode('ascii'), unbase64(signature))
        claims = json_object(unbase64(body))
        for key in ('repository_id','actor_id','run_id','run_attempt'):
            require(type(claims.get(key)) is str and re.fullmatch('[1-9][0-9]{0,19}',claims[key]), 'CLAIM_ID')
        require(claims.get('repository') == 'kazenomikezaburo/OpsCue-infra'
                and claims['repository'] == policy['repository'], 'REPOSITORY')
        url = 'https://api.github.com/repos/kazenomikezaburo/OpsCue-infra/actions/runs/' + claims['run_id']
        run = json_object(self.fetch(url))
        api = dict(repository=run['repository']['full_name'], repository_id=str(run['repository']['id']),
                   actor=run['actor']['login'],actor_id=str(run['actor']['id']),
                   run_id=str(run['id']),run_attempt=str(run['run_attempt']),
                   event_name=run['event'],ref='refs/heads/'+run['head_branch'],
                   workflow_ref=policy['repository']+'/'+run['path']+'@refs/heads/'+run['head_branch'],
                   workflow_sha=run['head_sha'],triggering_actor_id=str(run['triggering_actor']['id']))
        check_claims(claims,api,policy,now)
        require(claims.get('environment') == 'opscue-protected-execution', 'ENVIRONMENT')
        return claims

def public_github_get(url):
    """No redirects, proxies, credentials, caller headers, or arbitrary origin."""
    import urllib.request
    require(url == GitHubIdentity.JWKS or re.fullmatch(
        r'https://api\.github\.com/repos/kazenomikezaburo/OpsCue-infra/actions/runs/[1-9][0-9]{0,19}',url), 'FETCH_ORIGIN')
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *_args, **_kwargs):
            raise Refused('FETCH_REDIRECT')
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    request = urllib.request.Request(url,headers={'Accept':'application/json','User-Agent':'OpsCue-static-control'})
    with opener.open(request,timeout=10) as response:
        require(response.status == 200 and response.url == url, 'FETCH_STATUS')
        body = response.read(131073)
        require(len(body) <= 131072, 'FETCH_SIZE')
        return body

class PrivateLedger:
    """Trusted private backend contract; defaults disconnected. No service is built.

    Backend must authenticate reads and atomically consume record/run/attempt/JTI
    with durable compare-and-swap, returning an opaque lease bound to all fields.
    Read failures/timeouts/ambiguous CAS outcomes are never retried.
    """
    def __init__(self, backend=None):
        self.backend = backend

    def read(self, record_id):
        require(self.backend is not None, 'LEDGER_DISCONNECTED')
        return self.backend.read_authenticated(record_id)

    def reserve(self, record, claims, revision):
        require(self.backend is not None, 'LEDGER_DISCONNECTED')
        lease = self.backend.reserve_once(record['record_id'],claims['run_id'],
                                          claims['run_attempt'],claims['jti'],revision)
        require(lease is not None, 'LEDGER_RESERVATION')
        self.backend.check_lease(lease,record,claims)
        return lease

    def check_bootstrap(self, digest):
        require(self.backend is not None and callable(getattr(self.backend,'check_bootstrap',None))
                and hex_value(digest,64), 'BOOTSTRAP_DISCONNECTED')
        self.backend.check_bootstrap(digest)

    def recheck(self, lease, record, claims):
        require(self.backend is not None and lease is not None, 'LEDGER_DISCONNECTED')
        self.backend.check_lease(lease,record,claims)

class SyntheticAtomicLedger:
    """In-process atomic contract test backend ONLY, never accepted for execution."""
    synthetic_only = True
    def __init__(self, record):
        self._lock = Lock()
        self._record = json.loads(json.dumps(record))
        self._revision = 0
        self._used = set()
        self._leases = {}

    def read_authenticated(self, record_id):
        with self._lock:
            require(record_id == self._record['record_id'], 'LEDGER_RECORD')
            return json.loads(json.dumps(self._record)), self._revision

    def reserve_once(self, record_id, run_id, attempt, jti, revision):
        with self._lock:
            keys = (('record',record_id),('run',run_id,attempt),('jti',jti))
            require(revision == self._revision and attempt == '1'
                    and not any(key in self._used for key in keys), 'LEDGER_CAS')
            self._used.update(keys)
            self._revision += 1
            lease = str(self._revision)
            self._leases[lease] = (record_id,run_id,attempt,jti)
            return lease

    def check_lease(self, lease, record, claims):
        with self._lock:
            require(self._leases.get(lease) == (record['record_id'],claims['run_id'],
                    claims['run_attempt'],claims['jti']), 'LEDGER_LEASE')

# Strict one-off OS packet: comparison never authorizes execution.
import math

def validate_os_packet(raw, expected_digest, runtime, now):
    require(type(raw) is bytes and len(raw) <= 131072 and hex_value(expected_digest,64)
            and sha256(raw).hexdigest() == expected_digest, 'PACKET_DIGEST')
    packet = json_object(raw)
    fields(packet, ('scope','run_id','attempt','operator_id','approver_id','issued_at','expires_at',
                    'control_sha','control_archive_digest','image_digest','kernel_digest',
                    'bootstrap_digest','toolchain_digest','command_digest','runner','job_count',
                    'budget_seconds','automatic_retry','record_id'))
    require(type(runtime) is dict and type(now) in (int,float) and math.isfinite(now), 'RUNTIME')
    for key in ('run_id','operator_id','approver_id'):
        require(type(packet[key]) is str and re.fullmatch(r'[1-9][0-9]{0,19}',packet[key]), 'PACKET_ID')
        require(packet[key] == runtime[key], 'RUNTIME_BINDING')
    require(type(packet['attempt']) is int and packet['attempt'] == 1
            and type(runtime['attempt']) is int and runtime['attempt'] == 1, 'PACKET_ATTEMPT')
    require(packet['operator_id'] != packet['approver_id']
            and packet['approver_id'] == runtime['pm_id'], 'PACKET_APPROVER')
    require(packet['scope'] == 'synthetic-os-primitives-only'
            and packet['runner'] == 'ubuntu-24.04'
            and type(packet['job_count']) is int and packet['job_count'] == 1
            and type(packet['budget_seconds']) is int and packet['budget_seconds'] == 1200
            and packet['automatic_retry'] is False, 'PACKET_SCOPE')
    require(runtime.get('runner') == packet['runner']
            and type(runtime.get('job_count')) is int and runtime['job_count'] == 1
            and type(runtime.get('budget_seconds')) is int and runtime['budget_seconds'] == 1200
            and runtime.get('automatic_retry') is False, 'RUNTIME_SCOPE')
    for key in ('issued_at','expires_at'):
        require(type(packet[key]) in (int,float) and math.isfinite(packet[key]), 'PACKET_TIME')
    require(packet['issued_at'] <= now < packet['expires_at']
            and 0 < packet['expires_at'] - packet['issued_at'] <= 1200, 'PACKET_EXPIRED')
    require(type(packet['record_id']) is str and re.fullmatch(r'[A-Za-z0-9_-]{1,64}',packet['record_id']), 'PACKET_RECORD')
    for key in ('control_sha','control_archive_digest','image_digest','kernel_digest',
                'bootstrap_digest','toolchain_digest','command_digest'):
        require(hex_value(packet[key],40 if key=='control_sha' else 64)
                and packet[key] == runtime[key], 'PACKET_PIN')
    return packet

def consume_os_packet(ledger, packet, packet_digest):
    """One authenticated durable transaction; a local VM marker is not authority."""
    require(isinstance(ledger,PrivateLedger) and ledger.backend is not None
            and not getattr(ledger.backend,'synthetic_only',False), 'OS_LEDGER_DISCONNECTED')
    backend = ledger.backend
    require(callable(getattr(backend,'consume_os_once',None))
            and callable(getattr(backend,'check_os_lease',None)), 'OS_LEDGER_DISCONNECTED')
    lease = backend.consume_os_once(dict(packet),packet_digest)
    require(lease is not None, 'OS_RESERVATION_UNKNOWN')
    backend.check_os_lease(lease,dict(packet),packet_digest)
    return lease
