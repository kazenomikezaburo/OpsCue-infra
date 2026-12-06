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

if __name__ == '__main__':
    unittest.main()
