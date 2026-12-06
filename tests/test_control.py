from copy import deepcopy
from hashlib import sha256
import io
import json
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from control.approval import PATHS, Refused, compare, verify_objects
from control.acquire import read_objects, stage_verified
from control.cli import main
from control.isolation import validate_snapshot
from control.linux_driver import launch_arguments
from control.supervisor import host_child, supervise

def fixture():
    content = b'synthetic code treated as data, never executed\n'
    manifest = [{'path': path, 'sha256': sha256(content).hexdigest(), 'mode': '100644'} for path in PATHS]
    context = {'repository': 'kazenomikezaburo/OpsCue-infra', 'repository_id': '12345',
               'event': 'workflow_dispatch', 'ref': 'refs/heads/main',
               'workflow_path': '.github/workflows/ci-browser-protected.yml', 'workflow_sha': 'a'*40,
               'actor': 'synthetic-operator', 'run_id': '45678', 'run_attempt': 1}
    record = {'approval_id': 'SYNTHETIC-1', 'repository_id': '12345', 'workflow_sha': 'a'*40,
              'launcher_sha': 'b'*40, 'candidate_sha': 'c'*40, 'operator': 'synthetic-operator',
              'approver': 'synthetic-reviewer', 'run_id': '45678',
              'valid_from': '2026-12-05T00:00:00.000Z', 'expires_at': '2026-12-05T01:00:00.000Z',
              'files': manifest, 'profile': 'ci2c', 'status': 'approved-synthetic-design'}
    objects = [{'path': path, 'mode': '100644', 'content': content} for path in PATHS]
    return context, record, objects

NOW = '2026-12-05T00:30:00.000Z'

class ApprovalTests(unittest.TestCase):
    def test_match_never_authorizes(self):
        context, record, _ = fixture()
        before = deepcopy((context, record))
        self.assertEqual(compare(context, record, NOW), {'matched': True, 'executionAuthorized': False, 'adoptionRequired': True})
        self.assertEqual((context, record), before)

    def test_origin_and_identity_refusals(self):
        cases = [('repository', 'kazenomikezaburo/OpsCue-app'), ('repository_id', '999'),
                 ('event', 'pull_request'), ('event', 'pull_request_target'), ('ref', 'refs/heads/candidate'),
                 ('workflow_path', '.github/workflows/candidate.yml'), ('workflow_sha', 'd'*40),
                 ('actor', 'synthetic-other'), ('run_id', '999'), ('run_attempt', 2), ('run_attempt', True)]
        for key, value in cases:
            with self.subTest(key=key, value=value):
                context, record, _ = fixture()
                context[key] = value
                with self.assertRaises(Refused): compare(context, record, NOW)

    def test_record_refusals(self):
        cases = [('launcher_sha', 'b'*7), ('launcher_sha', '0'*40), ('workflow_sha', None),
                 ('candidate_sha', 'C'*40), ('status', 'pending'), ('profile', 'ci3'),
                 ('approver', 'synthetic-operator'), ('expires_at', NOW)]
        for key, value in cases:
            with self.subTest(key=key):
                context, record, _ = fixture(); record[key] = value
                with self.assertRaises(Refused): compare(context, record, NOW)

    def test_expired_missing_unknown_fields(self):
        for mutate in (lambda r: r.pop('approval_id'), lambda r: r.update(command='synthetic'),
                       lambda r: r.update(expires_at='2026-12-04T00:00:00.000Z')):
            context, record, _ = fixture(); mutate(record)
            with self.assertRaises(Refused): compare(context, record, NOW)

    def test_manifest_paths_modes_order_hashes(self):
        for key, value in [('path', '../candidate.sh'), ('path', 'tools/ci-browser-ui/launch-sandbox.sh'),
                           ('mode', '120000'), ('mode', '100755'), ('sha256', 'd'*12)]:
            context, record, _ = fixture(); record['files'][0][key] = value
            with self.subTest(key=key, value=value), self.assertRaises(Refused): compare(context, record, NOW)
        context, record, _ = fixture(); record['files'].reverse()
        with self.assertRaises(Refused): compare(context, record, NOW)

class AcquisitionTests(unittest.TestCase):
    def test_bytes_are_data_and_stage_is_read_only(self):
        _, record, objects = fixture()
        verified = verify_objects(objects, record['files'])
        with tempfile.TemporaryDirectory() as temporary:
            target = Path(temporary) / 'inputs'
            stage_verified(verified, str(target))
            self.assertEqual((target / 'server.mjs').read_bytes(), objects[0]['content'])
            self.assertTrue((target / 'node_modules').is_dir())
            # Windows chmod semantics differ; actual mount/read-only enforcement is unverified.
            for path in target.iterdir(): path.chmod(0o700)
            target.chmod(0o700)

    def test_bad_objects_reject_before_any_stage(self):
        for mutate in (lambda o: o[0].update(mode='120000'), lambda o: o[0].update(content=b'changed'),
                       lambda o: o[0].update(path='../bad'), lambda o: o.pop()):
            _, record, objects = fixture(); mutate(objects)
            with self.assertRaises(Refused): verify_objects(objects, record['files'])

    def test_existing_destination_refused(self):
        _, record, objects = fixture()
        with tempfile.TemporaryDirectory() as temporary:
            with self.assertRaises(Refused): stage_verified(verify_objects(objects, record['files']), temporary)

    def test_git_adapter_uses_only_fixed_read_commands_and_clean_environment(self):
        _, record, objects = fixture(); calls = []
        def runner(argv, **kwargs):
            calls.append(argv)
            self.assertEqual(kwargs['env']['GIT_CONFIG_GLOBAL'], '/dev/null')
            self.assertEqual(kwargs['env']['GIT_TERMINAL_PROMPT'], '0')
            if '--is-bare-repository' in argv: value = b'true\n'
            elif '--verify' in argv: value = ('c'*40 + '\n').encode()
            elif 'ls-tree' in argv: value = ('100644 blob ' + 'd'*40 + '\t' + argv[-1] + '\0').encode()
            else: value = objects[0]['content']
            return SimpleNamespace(stdout=value)
        with tempfile.TemporaryDirectory() as temporary:
            self.assertEqual(len(read_objects(temporary, 'c'*40, record['files'], runner)), 6)
        self.assertTrue(all(argv[0] == '/usr/bin/git' for argv in calls))
        self.assertFalse(any(word in argv for argv in calls for word in ('checkout', 'archive', 'fetch', 'clone')))

class FakeAdapter:
    def __init__(self, mode='normal'):
        self.events = []; self.exit = 124 if mode == 'forced' else 0
        self.before = True; self.after = False; self.processes_gone = True
        self.same_namespace = False; self.observation_error = False
    def launch(self, mode): self.events.append('launch'); return object()
    def capture(self, handle):
        self.events.append('kernel-capture')
        if self.observation_error: raise PermissionError('synthetic')
        return {'pid_namespace': 'pid:2', 'host_pid_namespace': 'pid:1',
                'network_namespace': 'net:1' if self.same_namespace else 'net:2', 'host_network_namespace': 'net:1'}
    def release_boot(self, handle): self.events.append('boot')
    def wait_listener(self, observation, port): self.events.append('listener-before'); return self.before
    def release_tests(self, handle): self.events.append('tests')
    def wait(self, handle): self.events.append('wait'); return self.exit
    def wait_no_processes(self, observation): self.events.append('processes-after'); return self.processes_gone
    def listener(self, observation, port): self.events.append('listener-after'); return self.after
    def abort(self, handle): self.events.append('abort')
    def close_observation(self, observation): self.events.append('close-fd')

class SupervisionTests(unittest.TestCase):
    def test_normal_and_forced_order(self):
        for mode in ('normal', 'forced'):
            adapter = FakeAdapter(mode)
            self.assertFalse(supervise(adapter, mode)['executionAuthorized'])
            self.assertEqual(adapter.events, ['launch', 'kernel-capture', 'boot', 'listener-before', 'tests',
                                             'wait', 'processes-after', 'listener-after', 'close-fd'])

    def test_fail_closed_on_each_observation_failure(self):
        for field, value in [('same_namespace', True), ('before', False), ('exit', 137),
                             ('processes_gone', False), ('after', True), ('observation_error', True)]:
            adapter = FakeAdapter(); setattr(adapter, field, value)
            with self.subTest(field=field), self.assertRaises((Refused, PermissionError)):
                supervise(adapter, 'normal')
            self.assertIn('abort', adapter.events)
            if field in ('same_namespace', 'before', 'observation_error'):
                self.assertNotIn('tests', adapter.events)

    def test_child_identity_is_from_bwrap_status_not_candidate_markers(self):
        self.assertEqual(host_child('{"child-pid": 123, "future-field": 1}'), 123)
        for value in ('{}', '{"child-pid":true}', '{"child-pid":1}', '{"child-pid":-2}', 'x'*4097):
            with self.assertRaises((Refused, json.JSONDecodeError)): host_child(value)

    def test_fixed_launcher_arguments(self):
        argv = launch_arguments('/opt/control', '/var/tmp/inputs', '/opt/toolchain', '/var/tmp/output', 5, 6, 'normal')
        self.assertIn('/opt/control/control/enter-net.sh', argv)
        self.assertNotIn('/var/tmp/inputs/launch-sandbox.sh', argv)
        self.assertIn('--net', argv)
        for mode in ('candidate-command', '../bad'):
            with self.assertRaises(Refused): launch_arguments('/a', '/b', '/c', '/d', 5, 6, mode)

class IsolationTests(unittest.TestCase):
    def test_snapshots_refuse_before_candidate(self):
        status = 'NoNewPrivs:\t1\n' + ''.join(name + ':\t0000000000000000\n' for name in ('CapInh','CapPrm','CapEff','CapBnd','CapAmb'))
        validate_snapshot(65534, status, {'lo'}, False)
        for args in ((0, status, {'lo'}, False), (65534, status, {'lo','eth0'}, False),
                     (65534, status, {'lo'}, True), (65534, status.replace('NoNewPrivs:\t1', 'NoNewPrivs:\t0'), {'lo'}, False),
                     (65534, status.replace('CapBnd:\t0000000000000000', 'CapBnd:\t0000000000000001'), {'lo'}, False)):
            with self.assertRaises(Refused): validate_snapshot(*args)

    def test_cli_cannot_launch_even_if_a_caller_claims_approval(self):
        with patch('subprocess.Popen', side_effect=AssertionError('must not launch')), patch('sys.stdout', new=io.StringIO()):
            self.assertEqual(main(), 78)

if __name__ == '__main__':
    unittest.main()
