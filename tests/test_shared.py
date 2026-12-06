"""Synthetic snapshots only. No JWT, GitHub, ledger or kernel adapter is called."""
from copy import deepcopy
from hashlib import sha256
import unittest
from control.approval import Refused
from control.shared import (PROFILES, check_claims, measure_blobs, bind_record,
                            reserve, check_stage, check_receipt)

def fixture():
    context = dict(repository='kazenomikezaburo/OpsCue-infra', repository_id='123',
                   actor='synthetic-operator', actor_id='456', run_id='789',
                   run_attempt='1', event_name='workflow_dispatch', ref='refs/heads/main',
                   workflow_ref='kazenomikezaburo/OpsCue-infra/.github/workflows/ci-browser-protected.yml@refs/heads/main',
                   workflow_sha='a'*40)
    claims = dict(context, iss='https://token.actions.githubusercontent.com',
                  aud='synthetic-audience', sub='synthetic-subject', iat=100, nbf=100, exp=200, jti='synthetic-jti')
    api = dict(context, triggering_actor_id='456')
    policy = dict(repository=context['repository'], repository_id='123',
                  workflow_ref=context['workflow_ref'], workflow_sha='a'*40,
                  audience='synthetic-audience', subject='synthetic-subject')
    pins = dict(context_digest='d'*64, workflow_sha='a'*40, launcher_sha='b'*40,
                toolchain_sha='c'*40, toolchain_digest='e'*64, candidate_repository='synthetic/product')
    record = dict(record_id='synthetic-record', context_digest='d'*64,
                  operator_id='456', approver_id='999', run_id='789', attempt='1', profile='ci3',
                  candidate_repository='synthetic/product', candidate_sha='f'*40,
                  workflow_sha='a'*40, launcher_sha='b'*40, toolchain_sha='c'*40,
                  toolchain_digest='e'*64, manifest_digest=sha256(b'[]').hexdigest(),
                  valid_from='2026-12-06T00:00:00.000Z', expires_at='2026-12-06T01:00:00.000Z')
    return context, claims, api, policy, pins, record

class SharedTests(unittest.TestCase):
    def test_claims_match_is_not_authentication(self):
        _, claims, api, policy, _, _ = fixture()
        self.assertFalse(check_claims(claims, api, policy, 150)['executionAuthorized'])

    def test_claims_wrong_origin_identity_time_attempt(self):
        for key, value in [('repository_id','0'), ('workflow_sha','b'*40),
                           ('iss','synthetic-invalid'), ('aud','other'), ('sub','other'),
                           ('exp',150), ('iat',151), ('nbf',151), ('jti',''),
                           ('run_attempt','2'), ('event_name','pull_request')]:
            _, claims, api, policy, _, _ = fixture()
            claims[key] = value
            with self.subTest(key=key), self.assertRaises(Refused):
                check_claims(claims, api, policy, 150)
        _, claims, api, policy, _, _ = fixture()
        api['triggering_actor_id'] = 'other'
        with self.assertRaises(Refused): check_claims(claims, api, policy, 150)

    def test_two_profiles_measure_bytes_without_executing(self):
        for profile, paths in PROFILES.items():
            payload = b'not executable; synthetic bytes only'
            blobs = [dict(path=p,mode='100644',content=payload) for p in paths]
            manifest = [dict(path=p,mode='100644',sha256=sha256(payload).hexdigest()) for p in paths]
            self.assertEqual(len(measure_blobs(profile, blobs, manifest)), len(paths))
            for change in (dict(mode='120000'),dict(content=b'changed'),dict(path='../bad')):
                bad = deepcopy(blobs); bad[0].update(change)
                with self.assertRaises(Refused): measure_blobs(profile, bad, manifest)

    def test_record_fixed_pins_and_independence(self):
        context, _, _, _, pins, record = fixture()
        now = '2026-12-06T00:30:00.000Z'
        self.assertFalse(bind_record(context,record,pins,b'[]',now)['executionAuthorized'])
        for key, value in [('approver_id','456'),('run_id','000'),('attempt','2'),
                           ('context_digest','f'*64),('workflow_sha','0'*40),
                           ('launcher_sha','a'*40),('toolchain_sha','a'*40),
                           ('toolchain_digest','d'*64),('candidate_repository','other'),
                           ('candidate_sha','f'*7),('expires_at',now)]:
            bad = dict(record); bad[key] = value
            with self.subTest(key=key), self.assertRaises(Refused):
                bind_record(context,bad,pins,b'[]',now)
        with self.assertRaises(Refused): bind_record(context,record,pins,b'changed',now)

    def test_reservation_is_pure_proposal_with_cas(self):
        ledger = dict(revision=0,records=(),runs=(),jtis=())
        after = reserve(ledger,'record','run','1','jti',0)
        self.assertEqual(ledger['revision'],0)
        self.assertEqual(after['revision'],1)
        with self.assertRaises(Refused): reserve(ledger,'r','r','1','j',1)

    def test_replay_each_dimension_and_rerun_refused(self):
        ledger = reserve(dict(revision=0,records=(),runs=(),jtis=()),'record','run','1','jti',0)
        for record, run, attempt, jti in [('record','new','1','new'),('new','run','1','new'),
                                         ('new','new','1','jti'),('new','new','2','new')]:
            with self.assertRaises(Refused): reserve(ledger,record,run,attempt,jti,1)

    def stage(self):
        measured = (('synthetic/input','a'*64,4),)
        snap = dict(mount_id=1,read_only=True,root_uid=0,root_mode=0o555,
                    entries=(dict(path='synthetic/input',sha256='a'*64,size=4,
                                  device=1,inode=2,uid=0,mode=0o444,links=1),))
        return measured, snap

    def test_immutable_stage_snapshot_and_toctou(self):
        measured, snap = self.stage()
        self.assertFalse(check_stage(snap,deepcopy(snap),measured)['executionAuthorized'])
        for key, value in [('mount_id',2),('read_only',False),('root_uid',1000)]:
            changed = deepcopy(snap); changed[key] = value
            with self.assertRaises(Refused): check_stage(snap,changed,measured)

    def test_writable_linked_replaced_stage_refused(self):
        measured, snap = self.stage()
        for key, value in [('mode',0o644),('links',2),('uid',1000),('sha256','b'*64)]:
            bad = deepcopy(snap); bad['entries'][0][key] = value
            with self.assertRaises(Refused): check_stage(bad,deepcopy(bad),measured)

    def receipt(self):
        _, _, _, _, pins, _ = fixture()
        receipt = dict(run_id='789',attempt='1',workflow_sha='a'*40,launcher_sha='b'*40,
                       toolchain_digest='e'*64,mode='normal',exit=0,kernel_identity='synthetic-kernel',
                       observation_complete=True,remaining_processes=0,remaining_listeners=0)
        return receipt, pins

    def test_normal_and_timeout_receipts_remain_non_authorizing(self):
        receipt, pins = self.receipt()
        self.assertFalse(check_receipt(receipt,'789','1',pins)['executionAuthorized'])
        receipt.update(mode='forced',exit=124)
        self.assertFalse(check_receipt(receipt,'789','1',pins)['executionAuthorized'])

    def test_receipt_missing_wrong_or_residue_refused(self):
        receipt, pins = self.receipt()
        for key, value in [('run_id','other'),('attempt','2'),('workflow_sha','b'*40),
                           ('launcher_sha','a'*40),('toolchain_digest','a'*64),
                           ('exit',137),('kernel_identity',''),('observation_complete',False),
                           ('remaining_processes',1),('remaining_listeners',1),
                           ('remaining_processes',False)]:
            bad = dict(receipt); bad[key] = value
            with self.subTest(key=key), self.assertRaises(Refused): check_receipt(bad,'789','1',pins)



# Connection negative cases; no privileged adapter or network is invoked.
import base64
import tempfile
from types import SimpleNamespace
from unittest.mock import patch, Mock
from control.approval import (GitHubIdentity, PrivateLedger, SyntheticAtomicLedger,
                              verify_rs256, unbase64, json_object)
from control.acquire import SealedBundle
from control.cli import canonical, prepare_connection
from control.linux_driver import LinuxDriver
from control.supervisor import supervise
from test_control import FakeAdapter

class ConnectionTests(unittest.TestCase):
    def test_public_rfc_signature_and_corrupt_signature(self):
        # RFC7515 A.2 published public key/signature ONLY; no private key material.
        key = dict(kty='RSA',e='AQAB',n=(
            'ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddx'
            'HmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMs'
            'D1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSH'
            'SXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdV'
            'MTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8'
            'NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ'))
        message = ('eyJhbGciOiJSUzI1NiJ9.'
                   'eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ').encode()
        signature = unbase64(
            'cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7'
            'AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4'
            'BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K'
            '0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqv'
            'hJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrB'
            'p0igcN_IoypGlUPQGe77Rw')
        verify_rs256(key,message,signature)
        for data, sig in ((message+b'x',signature),(message,b'\0'*len(signature))):
            with self.assertRaises(Refused): verify_rs256(key,data,sig)

    def token(self, claims, header=None):
        header = header or dict(alg='RS256',typ='JWT',kid='synthetic')
        encode = lambda value: base64.urlsafe_b64encode(canonical(value)).decode().rstrip('=')
        return encode(header)+'.'+encode(claims)+'.c2ln'

    def test_identity_rejects_disconnection_header_and_duplicate_json(self):
        with self.assertRaises(Refused): GitHubIdentity().authenticate('x',{},0)
        with self.assertRaises(Refused): json_object(b'{"a":1,"a":2}')
        fetch = Mock()
        for header in (dict(alg='none',typ='JWT',kid='synthetic'),
                       dict(alg='RS256',typ='JWT',kid='synthetic',jku='https://invalid')):
            with self.assertRaises(Refused):
                GitHubIdentity(fetch).authenticate(self.token({},header),{},0)
        fetch.assert_not_called()

    def test_identity_verifies_signature_then_independent_api_binding(self):
        _,claims,_,policy,_,_ = fixture()
        claims['environment'] = 'opscue-protected-execution'
        run = dict(repository=dict(full_name=claims['repository'],id=123),
                   actor=dict(login=claims['actor'],id=456),id=789,run_attempt=1,
                   event='workflow_dispatch',head_branch='main',head_sha='a'*40,
                   path='.github/workflows/ci-browser-protected.yml',triggering_actor=dict(id=456))
        calls = []
        def fetch(url):
            calls.append(url)
            return canonical(dict(keys=[dict(kid='synthetic',use='sig',alg='RS256')])) if url == GitHubIdentity.JWKS else canonical(run)
        with patch('control.approval.verify_rs256') as verify:
            self.assertEqual(GitHubIdentity(fetch).authenticate(self.token(claims),policy,150),claims)
            verify.assert_called_once()
            self.assertEqual(len(calls),2)
            run['head_sha']='b'*40
            with self.assertRaises(Refused): GitHubIdentity(fetch).authenticate(self.token(claims),policy,150)
        with patch('control.approval.verify_rs256',side_effect=Refused('SIGNATURE')):
            calls.clear()
            with self.assertRaises(Refused): GitHubIdentity(fetch).authenticate(self.token(claims),policy,150)
            self.assertEqual(calls,[GitHubIdentity.JWKS])

    def test_atomic_reservation_replay_stale_and_ambiguous_not_retried(self):
        _,claims,_,_,_,record=fixture()
        ledger = PrivateLedger(SyntheticAtomicLedger(record))
        _,version=ledger.read(record['record_id'])
        lease=ledger.reserve(record,claims,version)
        ledger.recheck(lease,record,claims)
        with self.assertRaises(Refused): ledger.reserve(record,claims,version)
        backend=Mock()
        backend.reserve_once.side_effect=TimeoutError('synthetic ambiguous outcome')
        with self.assertRaises(TimeoutError): PrivateLedger(backend).reserve(record,claims,0)
        backend.reserve_once.assert_called_once()
        with self.assertRaises(Refused): PrivateLedger().read('synthetic')

    def test_missing_connection_never_seals_or_constructs_driver(self):
        seal,driver=Mock(),Mock()
        with self.assertRaises(Refused):
            prepare_connection('token','record',{},bundle_factory=seal,driver_factory=driver)
        seal.assert_not_called(); driver.assert_not_called()
        with self.assertRaises(Refused): LinuxDriver('/a','/b','/c','/d')

    def test_bundle_invalid_path_hash_and_mode_before_memfd(self):
        fake_fcntl=SimpleNamespace()
        cases=[dict(role='input',path='/work/../bad',sha256='a'*64,mode=0o444),
               dict(role='input',path='/host',sha256='a'*64,mode=0o444),
               dict(role='input',path='/work/x',sha256='a'*64,mode=0o555),
               dict(role='input',path='/work/x',sha256='a'*64,mode=0o444)]
        with patch('control.acquire.sys.platform','linux'), patch('control.acquire.os.geteuid',return_value=0,create=True), patch.dict('sys.modules',fcntl=fake_fcntl), patch('control.acquire.os.memfd_create',create=True) as create:
            for entry in cases:
                with self.assertRaises(Refused): SealedBundle({entry['path']:b'data'},[entry])
            create.assert_not_called()

    def fd_bundle(self):
        import stat
        bundle=object.__new__(SealedBundle)
        bundle.fcntl=SimpleNamespace(F_SEAL_WRITE=1,F_SEAL_GROW=2,F_SEAL_SHRINK=4,F_SEAL_SEAL=8,F_GET_SEALS=9,
                                     fcntl=Mock(return_value=15))
        snapshot=SimpleNamespace(st_mode=stat.S_IFREG|0o444,st_uid=0,st_dev=1,st_ino=2,st_size=4)
        entry=dict(role='input',path='/work/x',mode=0o444,sha256=sha256(b'data').hexdigest())
        bundle.entries=[(entry,42,snapshot)]; bundle.extra_fds=[]
        return bundle,snapshot

    def test_held_fd_recheck_rejects_missing_seal_identity_or_bytes(self):
        bundle,snapshot=self.fd_bundle()
        with patch('control.acquire.os.fstat',return_value=snapshot), patch('control.acquire.os.pread',return_value=b'data',create=True):
            bundle.recheck()
            bundle.fcntl.fcntl.return_value=7
            with self.assertRaises(Refused): bundle.recheck()
            bundle.fcntl.fcntl.return_value=15
            snapshot.st_ino=3
            other=SimpleNamespace(**vars(snapshot));other.st_ino=4
            with patch('control.acquire.os.fstat',return_value=other):
                with self.assertRaises(Refused): bundle.recheck()
            with patch('control.acquire.os.pread',return_value=b'evil',create=True):
                with self.assertRaises(Refused): bundle.recheck()

    def test_bwrap_uses_data_fd_instead_of_mutable_input_directory(self):
        bundle,_=self.fd_bundle()
        with patch.object(bundle,'recheck'), patch('control.acquire.os.lseek',create=True):
            args=bundle.arguments('/private/output','os-normal')
        self.assertIn('--ro-bind-data',args)
        self.assertEqual(args[args.index('--ro-bind-data')+1:args.index('--ro-bind-data')+3],['42','/work/x'])
        self.assertNotIn('--ro-bind',args)
        with self.assertRaises(Refused): bundle.arguments('/private/output','candidate-command')

    def prepared_fixture(self):
        import datetime
        context,claims,_,policy,pins,record=fixture()
        claims['environment']='opscue-protected-execution'
        clock=datetime.datetime(2026,12,6,0,30,tzinfo=datetime.timezone.utc).timestamp()
        payload=b'synthetic only'
        inputs=[dict(path=p,mode='100644',sha256=sha256(payload).hexdigest()) for p in PROFILES['ci3']]
        files={'/work/'+p.rsplit('/',1)[1]:payload for p in PROFILES['ci3']}
        files.update({'/control/control/enter-net.sh':b'trusted synthetic', '/usr/bin/python3':b'synthetic toolchain'})
        manifest=[dict(role='input' if p.startswith('/work/') else 'control' if p.startswith('/control/') else 'toolchain',
                       path=p,mode=0o444,sha256=sha256(data).hexdigest()) for p,data in sorted(files.items())]
        pins.update(candidate_sha='f'*40,context_digest=sha256(canonical(claims)).hexdigest(),
                    control_digest=sha256(canonical([x for x in manifest if x['role']=='control'])).hexdigest(),
                    toolchain_digest=sha256(canonical([x for x in manifest if x['role']=='toolchain'])).hexdigest())
        record.update(context_digest=pins['context_digest'],toolchain_digest=pins['toolchain_digest'],
                      manifest_digest=sha256(canonical(inputs)).hexdigest())
        policy.update(pins=pins,pm_id='999',control_path='/a',input_path='/b',toolchain_path='/c',scratch_path='/d')
        identity=Mock(); identity.authenticate.return_value=claims
        env=dict(name='opscue-protected-execution',can_admins_bypass=False,prevent_self_review=True,
                 branches=('main',),tags=(),reviewers=('999',),approved_by='999',
                 run_id='789',attempt='1',secrets_count=0,variables_count=0)
        source=Mock(return_value=(inputs,files,manifest,dict(control='b'*40,input='f'*40,toolchain='c'*40)))
        return claims,record,policy,identity,Mock(return_value=env),source,clock

    def test_connected_preparation_is_closed_and_lease_rechecked(self):
        claims,record,policy,identity,env,source,clock=self.prepared_fixture()
        backend=SyntheticAtomicLedger(record); bundle=Mock(); driver=Mock()
        prepared=prepare_connection('token',record['record_id'],policy,identity=identity,
            ledger=PrivateLedger(backend),environment_reader=env,bundle_reader=source,
            bundle_factory=Mock(return_value=bundle),driver_factory=driver,clock=lambda:clock)
        self.assertFalse(prepared.executionAuthorized)
        bundle.recheck.assert_called_once()
        callback=driver.call_args.kwargs['pre_release']
        callback()
        self.assertEqual(bundle.recheck.call_count,2)
        with self.assertRaises(Refused): backend.reserve_once(record['record_id'],'789','1','new',1)
        prepared.close();bundle.close.assert_called_once()

    def test_wrong_environment_or_commit_refuses_before_sealing(self):
        for field in ('environment','commit','hash'):
            claims,record,policy,identity,env,source,clock=self.prepared_fixture()
            if field=='environment': env.return_value['can_admins_bypass']=True
            if field=='commit': source.return_value[3]['input']='a'*40
            if field=='hash': source.return_value[2][0]['sha256']='a'*64
            seal=Mock()
            with self.subTest(field=field), self.assertRaises(Refused):
                prepare_connection('token',record['record_id'],policy,identity=identity,
                    ledger=PrivateLedger(SyntheticAtomicLedger(record)),environment_reader=env,bundle_reader=source,
                    bundle_factory=seal,driver_factory=Mock(),clock=lambda:clock)
            seal.assert_not_called()

    def test_lease_failure_before_release_blocks_and_synthetic_ledger_cannot_use_real_driver(self):
        claims,record,policy,identity,env,source,clock=self.prepared_fixture()
        ledger=PrivateLedger(SyntheticAtomicLedger(record))
        with self.assertRaises(Refused):
            prepare_connection('token',record['record_id'],policy,identity=identity,ledger=ledger,
                environment_reader=env,bundle_reader=source,clock=lambda:clock)
        driver=Mock();bundle=Mock()
        prepare_connection('token',record['record_id'],policy,identity=identity,ledger=ledger,
            environment_reader=env,bundle_reader=source,bundle_factory=Mock(return_value=bundle),
            driver_factory=driver,clock=lambda:clock)
        with patch.object(ledger,'recheck',side_effect=Refused('LEASE_REVOKED')):
            with self.assertRaises(Refused): driver.call_args.kwargs['pre_release']()

    def test_violation_has_no_test_release_and_observation_failure_aborts(self):
        adapter=FakeAdapter();adapter.exit=1
        result=supervise(adapter,'file-violation')
        self.assertFalse(result['executionAuthorized'])
        self.assertNotIn('tests',adapter.events)
        adapter=FakeAdapter();adapter.observation_error=True
        with self.assertRaises(PermissionError): supervise(adapter,'os-normal')
        self.assertIn('abort',adapter.events)


class MountConnectionTests(unittest.TestCase):
    def test_outside_mountinfo_refuses_writable_missing_or_observation_failure(self):
        from control.supervisor import LinuxObserver
        observer=LinuxObserver()
        with patch('pathlib.Path.read_text',return_value='12 1 0:1 / /work/probe.txt ro - tmpfs tmpfs ro'):
            self.assertEqual(observer.verify_input_mounts(123,['/work/probe.txt']),{'/work/probe.txt':'12'})
        for text in ('12 1 0:1 / /work/probe.txt rw - tmpfs tmpfs rw',''):
            with patch('pathlib.Path.read_text',return_value=text), self.assertRaises(Refused):
                observer.verify_input_mounts(123,['/work/probe.txt'])
        with patch('pathlib.Path.read_text',side_effect=PermissionError('synthetic')), self.assertRaises(PermissionError):
            observer.verify_input_mounts(123,['/work/probe.txt'])

class GitConnectionTests(unittest.TestCase):
    def test_exact_commit_regular_blob_hash_and_no_checkout(self):
        from control.acquire import GitBundleReader
        calls=[]
        payload=b'synthetic bytes'
        manifest=[dict(role='input',path='/work/probe.txt',mode=0o444,sha256=sha256(payload).hexdigest())]
        def runner(argv,**kwargs):
            calls.append(argv)
            if '--is-bare-repository' in argv: data=b'true\n'
            elif '--verify' in argv: data=('a'*40+'\n').encode()
            elif 'ls-tree' in argv: data=('100644 blob '+'b'*40+'\tsynthetic/probe.txt\0').encode()
            elif '-s' in argv: data=str(len(payload)).encode()
            else: data=payload
            return SimpleNamespace(stdout=data)
        with tempfile.TemporaryDirectory() as directory:
            reader=GitBundleReader({'input':directory},{'/work/probe.txt':'synthetic/probe.txt'},[],manifest,runner)
            record=dict(launcher_sha='c'*40,candidate_sha='a'*40,toolchain_sha='d'*40)
            self.assertEqual(reader(record)[1]['/work/probe.txt'],payload)
            for invalid in ('../bad','synthetic//bad'):
                reader.source_paths['/work/probe.txt']=invalid
                with self.assertRaises(Refused): reader(record)
            reader.source_paths['/work/probe.txt']='synthetic/probe.txt'
            record['candidate_sha']='c'*40
            with self.assertRaises(Refused): reader(record)
        self.assertFalse(any(word in call for call in calls for word in ('checkout','archive','clone','fetch')))



class OSBlockerTests(unittest.TestCase):
    def packet(self):
        import json
        from control.cli import canonical
        packet=dict(scope='synthetic-os-primitives-only',run_id='123',attempt=1,
                    operator_id='1',approver_id='2',issued_at=900,expires_at=1100,
                    control_sha='a'*40,control_archive_digest='a'*64,image_digest='b'*64,
                    kernel_digest='c'*64,bootstrap_digest='d'*64,toolchain_digest='e'*64,
                    command_digest='f'*64,runner='ubuntu-24.04',job_count=1,
                    budget_seconds=1200,automatic_retry=False,record_id='SYNTHETIC_ONLY')
        runtime=dict(packet,pm_id='2')
        return packet,runtime,canonical(packet)

    def test_packet_traversal_boolean_unknown_nan_expiry_and_zero_pins(self):
        from control.approval import validate_os_packet
        import json
        packet,runtime,_=self.packet()
        changes=[dict(run_id='/tmp/escape'),dict(run_id='../bad'),dict(run_id='01'),
                 dict(attempt=True),dict(attempt=2),dict(job_count=True),dict(budget_seconds=True),
                 dict(operator_id='2'),dict(approver_id='3'),dict(expires_at=float('inf')),
                 dict(expires_at=1000),dict(issued_at=1001),dict(expires_at=2201),
                 dict(control_sha='0'*40),dict(control_archive_digest='A'*64),
                 dict(automatic_retry=True),dict(extra='unknown')]
        for change in changes:
            bad=dict(packet)
            bad.update(change)
            raw=json.dumps(bad,separators=(',',':')).encode()
            with self.subTest(change=change),self.assertRaises(Refused):
                validate_os_packet(raw,sha256(raw).hexdigest(),runtime,1000)
        raw=b'{"run_id":"1","run_id":"2"}'
        with self.assertRaises(Refused): validate_os_packet(raw,sha256(raw).hexdigest(),runtime,1000)

    def test_packet_wrong_runtime_pin_and_unapproved_digest(self):
        from control.approval import validate_os_packet
        packet,runtime,raw=self.packet()
        for field in ('run_id','operator_id','control_sha','kernel_digest','command_digest','runner','job_count','budget_seconds','automatic_retry'):
            changed=dict(runtime); changed[field]='9'
            with self.assertRaises(Refused): validate_os_packet(raw,sha256(raw).hexdigest(),changed,1000)
        for digest in ('UNSET','0'*64,'f'*64):
            with self.assertRaises(Refused): validate_os_packet(raw,digest,runtime,1000)

    def test_disconnected_or_test_ledger_never_consumes(self):
        from control.approval import consume_os_packet
        packet,_,raw=self.packet()
        for ledger in (None,PrivateLedger(),PrivateLedger(SyntheticAtomicLedger(packet))):
            with self.assertRaises(Refused): consume_os_packet(ledger,packet,sha256(raw).hexdigest())

    def environment(self):
        from control.cli import canonical
        import json
        packet,runtime,_=self.packet()
        archive=b'synthetic archive not executable'
        packet['control_archive_digest']=sha256(archive).hexdigest()
        runtime['control_archive_digest']=packet['control_archive_digest']
        raw=canonical(packet)
        events=[]
        backend=SimpleNamespace(synthetic_only=False,verify_os_runtime=Mock(),
             consume_os_once=Mock(side_effect=lambda *args: events.append('consume') or 'opaque-test-lease'),
             check_os_lease=Mock())
        lifecycle=Mock()
        lifecycle.arm_deadline_and_disposal.return_value=dict(run_id='123',attempt=1,budget_seconds=1200,
                          outside_test_process=True,hard_stop=True,disposal_scheduled=True)
        lifecycle.request_disposal.side_effect=lambda *args: events.append('dispose') or dict(run_id='123',attempt=1,state='requested')
        evidence=Mock()
        def factory(p,lease,mode,check):
            events.append('factory')
            driver=FakeAdapter()
            driver.pre_release=Mock()
            driver.exit=124 if mode=='os-forced' else 1 if mode in ('file-violation','network-violation') else 0
            driver.observer=SimpleNamespace(capture=Mock())
            if mode=='observation-failure':
                driver.capture=lambda handle: driver.observer.capture(123)
            return SimpleNamespace(driver=driver,persist_evidence=Mock(),close=Mock())
        args=dict(runtime=runtime,ledger=PrivateLedger(backend),lifecycle=lifecycle,
                  case_factory=Mock(side_effect=factory),evidence_factory=Mock(return_value=evidence),
                  wall_clock=lambda:1000,monotonic=lambda:0)
        return packet,raw,archive,args,backend,lifecycle,evidence,events

    def invoke(self, raw, archive, args):
        from control.cli import run_os_acceptance
        from control.supervisor import AcceptanceDeadline
        with patch.object(AcceptanceDeadline,'install_termination_handler'), patch.object(AcceptanceDeadline,'restore_termination_handler'):
            return run_os_acceptance(raw,sha256(raw).hexdigest(),archive,**args)

    def test_ambiguous_consumption_never_retries_or_builds_case(self):
        _,raw,archive,args,backend,lifecycle,_,events=self.environment()
        backend.consume_os_once.side_effect=TimeoutError('synthetic ambiguity')
        with self.assertRaises(Refused): self.invoke(raw,archive,args)
        backend.consume_os_once.assert_called_once()
        args['case_factory'].assert_not_called()
        lifecycle.record_failure.assert_called()
        self.assertEqual(events,['dispose'])

    def test_unarmed_or_expired_deadline_prevents_case_and_disposes(self):
        for kind in ('unarmed','expired'):
            _,raw,archive,args,backend,lifecycle,_,events=self.environment()
            if kind=='unarmed': lifecycle.arm_deadline_and_disposal.return_value['hard_stop']=False
            else:
                ticks=iter((0,1200))
                args['monotonic']=lambda:next(ticks)
            with self.subTest(kind=kind), self.assertRaises(Refused): self.invoke(raw,archive,args)
            args['case_factory'].assert_not_called()
            self.assertEqual(events[-1],'dispose')

    def test_evidence_failure_still_disposes_and_never_refunds(self):
        _,raw,archive,args,backend,lifecycle,evidence,events=self.environment()
        evidence.write.side_effect=OSError('synthetic storage failure')
        with self.assertRaises(Refused): self.invoke(raw,archive,args)
        backend.consume_os_once.assert_called_once()
        args['case_factory'].assert_not_called()
        lifecycle.record_failure.assert_called()
        self.assertEqual(events,['consume','dispose'])
        evidence.close.assert_called_once()

    def test_unrelated_permission_error_stops_and_preserves_before_disposal(self):
        _,raw,archive,args,_,lifecycle,evidence,events=self.environment()
        case=args['case_factory'].side_effect({},'lease','os-normal',lambda:None)
        case.driver.capture=Mock(side_effect=PermissionError('unexpected'))
        args['case_factory']=Mock(return_value=case); events.clear()
        with self.assertRaises(Refused): self.invoke(raw,archive,args)
        args['case_factory'].assert_called_once()
        case.persist_evidence.assert_called_once_with(evidence)
        case.close.assert_called_once()
        self.assertEqual(evidence.write.call_args_list[-2].args[0],'failure')
        self.assertEqual(events,['consume','dispose'])

        for failing_action in ('persist_evidence','close'):
            _,raw,archive,args,_,_,evidence,_=self.environment()
            case=args['case_factory'].side_effect({},'lease','os-normal',lambda:None)
            case.driver.capture=Mock(side_effect=PermissionError('primary'))
            getattr(case,failing_action).side_effect=OSError('secondary')
            args['case_factory']=Mock(return_value=case)
            with self.assertRaises(Refused): self.invoke(raw,archive,args)
            report=next(call.args[1] for call in evidence.write.call_args_list if call.args[0]=='failure')
            self.assertEqual(report['error_type'],'PermissionError')
            self.assertIn('OSError',report['secondary_errors'])
    def test_disposal_failure_is_not_success_and_expected_denial_not_cleanup_proof(self):
        _,raw,archive,args,_,lifecycle,evidence,events=self.environment()
        lifecycle.request_disposal.side_effect=TimeoutError('synthetic disposal unknown')
        with self.assertRaises(Refused): self.invoke(raw,archive,args)
        lifecycle.record_failure.assert_called()
        result=next(call.args[1] for call in evidence.write.call_args_list if call.args[0]=='result')
        self.assertFalse(result['acceptanceComplete'])
        self.assertFalse(result['cases'][-1]['cleanupVerified'])

    def test_termination_handler_raises_instead_of_silently_continuing(self):
        from control.supervisor import AcceptanceDeadline
        guard=object.__new__(AcceptanceDeadline)
        with patch('signal.getsignal',return_value='previous'),patch('signal.signal') as register:
            guard.install_termination_handler()
            handler=register.call_args.args[1]
            with self.assertRaises(Refused): handler(15,None)
            guard.restore_termination_handler()
            self.assertEqual(register.call_args.args[1],'previous')

    def test_unsafe_parent_and_symlink_open_never_read_bytes(self):
        import stat
        from control.acquire import trusted_open
        parent=SimpleNamespace(st_mode=stat.S_IFDIR|0o777,st_uid=0)
        with patch.multiple('control.acquire.os',O_DIRECTORY=1,O_CLOEXEC=2,create=True), patch('control.acquire.sys.platform','linux'), patch('control.acquire.os.open',return_value=3) as opened, patch('control.acquire.os.close'), patch('control.acquire.os.fstat',return_value=parent):
            with self.assertRaises(Refused): trusted_open('/var/lib/packet')
            opened.assert_called_once()
        parent.st_mode=stat.S_IFDIR|0o755
        with patch.multiple('control.acquire.os',O_DIRECTORY=1,O_CLOEXEC=2,O_NOFOLLOW=4,O_NONBLOCK=8,create=True), patch('control.acquire.sys.platform','linux'), patch('control.acquire.os.open',side_effect=(3,OSError('symlink refused'))) as opened, patch('control.acquire.os.close'), patch('control.acquire.os.fstat',return_value=parent):
            with self.assertRaises(OSError): trusted_open('/var/lib/packet')
            self.assertEqual(opened.call_args.kwargs['dir_fd'],3)
            self.assertTrue(opened.call_args.args[1] & 4)
        with patch('control.acquire.os.open') as opened:
            for path in ('relative','/var/../bad','/var//bad'):
                with self.assertRaises(Refused): trusted_open(path)
            opened.assert_not_called()

    def test_changed_file_identity_refuses_same_fd_bytes(self):
        import stat
        from control.acquire import trusted_read
        first=SimpleNamespace(st_mode=stat.S_IFREG|0o400,st_uid=0,st_size=4,st_nlink=1,
                              st_dev=1,st_ino=2,st_mtime_ns=1,st_ctime_ns=1)
        second=SimpleNamespace(**vars(first));second.st_ino=3
        with patch('control.acquire.trusted_open',return_value=42) as opened,patch('control.acquire.os.fstat',side_effect=(first,second)),patch('control.acquire.os.read',side_effect=(b'data',b'')),patch('control.acquire.os.close'):
            with self.assertRaises(Refused): trusted_read('/fixed/packet',100,private=True)
            opened.assert_called_once_with('/fixed/packet')

    def test_evidence_path_id_and_child_name_reject_without_open(self):
        from control.acquire import PrivateEvidence
        with patch('control.acquire.trusted_open') as opened:
            for run,attempt in (('../bad',1),('/tmp/bad',1),('123',True),('123',2)):
                with self.assertRaises(Refused): PrivateEvidence(run,attempt)
            opened.assert_not_called()
        import stat
        with patch('control.acquire.trusted_open',return_value=7), patch('control.acquire.os.fstat',return_value=SimpleNamespace(st_mode=stat.S_IFDIR|0o755)), patch('control.acquire.os.close'), patch('control.acquire.os.mkdir') as mkdir:
            with self.assertRaises(Refused): PrivateEvidence('123',1)
            mkdir.assert_not_called()
        evidence=object.__new__(PrivateEvidence)
        with patch('control.acquire.os.open') as opened:
            with self.assertRaises(Refused): evidence.write('../bad',{})
            opened.assert_not_called()
        evidence.fd=7
        with patch.multiple('control.acquire.os',O_NOFOLLOW=4,O_CLOEXEC=2,create=True), patch('control.acquire.os.open',return_value=8) as opened, patch('control.acquire.os.write',side_effect=(1,0)), patch('control.acquire.os.close') as closed, patch('control.acquire.os.fsync') as sync:
            with self.assertRaises(Refused): evidence.write('failure',{})
            self.assertEqual(opened.call_args.kwargs['dir_fd'],7)
            closed.assert_called_once_with(8)
            sync.assert_not_called()


if __name__ == '__main__':
    unittest.main()
