"""Outside supervision protocol plus Linux kernel observation adapter.

Real adapter methods are not invoked by the synthetic unit suite. No launcher
can be started by this module's import or the unadopted CLI.
"""
import json
import os
from pathlib import Path
import subprocess
from .approval import Refused, require

def host_child(status_text):
    require(type(status_text) is str and len(status_text) <= 4096, 'STATUS_CHANNEL')
    status = json.loads(status_text)
    require(type(status) is dict and type(status.get('child-pid')) is int and 1 < status['child-pid'] < 2**31, 'STATUS_CHANNEL')
    return status['child-pid']

def supervise(adapter, mode):
    """Adapter launch identity must originate from the trusted status FD, not PR output."""
    require(mode in ('normal', 'forced','os-normal','os-forced','file-violation','network-violation'), 'MODE')
    handle = adapter.launch(mode)
    observation = None
    try:
        observation = adapter.capture(handle)
        require(observation['pid_namespace'] != observation['host_pid_namespace'], 'PID_NAMESPACE')
        require(observation['network_namespace'] != observation['host_network_namespace'], 'NETWORK_NAMESPACE')
        adapter.release_boot(handle)
        violation = mode in ('file-violation','network-violation')
        if violation:
            require(adapter.wait(handle) == 1, 'VIOLATION_EXIT')
            require(adapter.wait_no_processes(observation), 'DESCENDANTS_REMAIN')
            require(not adapter.listener(observation,5178) and not adapter.listener(observation,5179), 'LISTENER_REMAINS')
            return {'observed': True, 'executionAuthorized': False, 'mode': mode}
        port = 5178 if mode in ('normal','os-normal') else 5179
        require(adapter.wait_listener(observation, port), 'LISTENER_NOT_OBSERVED')
        adapter.release_tests(handle)
        result = adapter.wait(handle)
        require(result == (0 if mode in ('normal','os-normal') else 124), 'EXIT_STATUS')
        require(adapter.wait_no_processes(observation), 'DESCENDANTS_REMAIN')
        require(not adapter.listener(observation, port), 'LISTENER_REMAINS')
        return {'observed': True, 'executionAuthorized': False, 'mode': mode}
    except Exception:
        adapter.abort(handle)
        if observation is not None:
            require(adapter.wait_no_processes(observation), 'ABORT_DESCENDANTS_REMAIN')
            require(not adapter.listener(observation,5178) and not adapter.listener(observation,5179), 'ABORT_LISTENER_REMAINS')
        raise
    finally:
        if observation is not None:
            adapter.close_observation(observation)

class LinuxObserver:
    """Root-only kernel observations, with a pinned network namespace FD."""
    def capture(self, pid):
        require(os.name == 'posix' and os.geteuid() == 0, 'OBSERVER_PRIVILEGE')
        require(type(pid) is int and pid > 1, 'STATUS_CHANNEL')
        base = Path('/proc') / str(pid)
        pid_ns = os.readlink(base / 'ns/pid')
        net_ns = os.readlink(base / 'ns/net')
        fd = os.open(base / 'ns/net', os.O_RDONLY | os.O_CLOEXEC)
        try:
            require(os.readlink(base / 'ns/pid') == pid_ns and os.readlink(base / 'ns/net') == net_ns, 'IDENTITY_RACE')
            return {'pid_namespace': pid_ns, 'network_namespace': net_ns, 'network_fd': fd,
                    'host_pid_namespace': os.readlink('/proc/self/ns/pid'),
                    'host_network_namespace': os.readlink('/proc/self/ns/net')}
        except Exception:
            os.close(fd)
            raise

    def verify_input_mounts(self, pid, paths):
        lines = (Path('/proc') / str(pid) / 'mountinfo').read_text().splitlines()
        mounts = {line.split()[4]:line.split() for line in lines}
        evidence = {}
        for path in paths:
            require(path in mounts and 'ro' in mounts[path][5].split(','), 'INPUT_MOUNT_WRITABLE')
            evidence[path] = mounts[path][0]
        require(bool(evidence), 'INPUT_MOUNT_ABSENT')
        return evidence

    def processes(self, observation):
        found = []
        for entry in Path('/proc').iterdir():
            if not entry.name.isdecimal():
                continue
            try:
                if os.readlink(entry / 'ns/pid') == observation['pid_namespace']:
                    found.append(int(entry.name))
            except (FileNotFoundError, ProcessLookupError):
                continue
            # Permission/observation errors must propagate, never count as zero.
        return found

    def listener(self, observation, port):
        require(port in (5178, 5179), 'PORT')
        fd = observation['network_fd']
        result = subprocess.run(['/usr/bin/nsenter', '--net=/proc/' + str(os.getpid()) + '/fd/' + str(fd),
                                 '/usr/bin/ss', '-H', '-ltn'], check=True, capture_output=True,
                                timeout=5, env={'PATH': '/usr/bin:/bin'})
        require(len(result.stdout) <= 1_000_000, 'LISTENER_OBSERVATION')
        for line in result.stdout.decode('ascii').splitlines():
            parts = line.split()
            require(len(parts) >= 5, 'LISTENER_OBSERVATION')
            if parts[3].rsplit(':', 1)[-1] == str(port):
                return True
        return False

    def close(self, observation):
        os.close(observation['network_fd'])

class SyntheticObservationDenied(PermissionError):
    pass

class AcceptanceDeadline:
    """External hard-stop/disposal schedule plus local checks; never a local timer alone."""
    def __init__(self, lifecycle, packet, clock=None):
        import time
        require(lifecycle is not None, 'LIFECYCLE_DISCONNECTED')
        self.lifecycle, self.packet = lifecycle, packet
        self.clock = time.monotonic if clock is None else clock
        self.started = self.clock()
        receipt = lifecycle.arm_deadline_and_disposal(dict(packet),1200)
        require(type(receipt) is dict and receipt.get('run_id') == packet['run_id']
                and type(receipt.get('attempt')) is int and receipt['attempt'] == 1
                and type(receipt.get('budget_seconds')) is int and receipt['budget_seconds'] == 1200
                and receipt.get('outside_test_process') is True
                and receipt.get('hard_stop') is True
                and receipt.get('disposal_scheduled') is True, 'DEADLINE_NOT_ARMED')
        lifecycle.verify_deadline(receipt,dict(packet))
        self.receipt = receipt

    def check(self):
        require(self.clock()-self.started < 1200, 'OVERALL_DEADLINE')
        self.lifecycle.check_deadline(self.receipt,dict(self.packet))

    def install_termination_handler(self):
        import signal
        self.previous_term = signal.getsignal(signal.SIGTERM)
        def interrupted(_signal,_frame):
            raise Refused('OVERALL_DEADLINE')
        signal.signal(signal.SIGTERM,interrupted)

    def restore_termination_handler(self):
        import signal
        if hasattr(self,'previous_term'):
            signal.signal(signal.SIGTERM,self.previous_term)

    def dispose(self):
        receipt = self.lifecycle.request_disposal(dict(self.packet))
        require(type(receipt) is dict and receipt.get('run_id') == self.packet['run_id']
                and type(receipt.get('attempt')) is int and receipt['attempt'] == 1
                and receipt.get('state') == 'requested', 'DISPOSAL_NOT_ACKNOWLEDGED')
        self.lifecycle.verify_disposal_request(receipt,dict(self.packet))
        return receipt
