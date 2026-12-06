"""Unadopted real OS adapter. Syntax only; unit tests substitute a fake adapter.

No instance is created by cli.py or Workflow. Do not call without separate PM
adoption, independently authenticated run grant, and privileged-run permission.
"""
from dataclasses import dataclass
import os
from pathlib import Path
import selectors
import signal
import subprocess
import tempfile
import time
from .approval import require
from .supervisor import LinuxObserver, host_child

@dataclass
class Handle:
    process: object
    status_fd: int
    boot_fd: int
    log: object
    limit: int

def launch_arguments(control, inputs, toolchain, output, status_fd, boot_fd, mode):
    require(mode in ('normal', 'forced', 'file-violation', 'network-violation','os-normal','os-forced'), 'MODE')
    for path in (control, inputs, toolchain, output):
        require(type(path) is str and path.startswith('/') and '..' not in path.split('/'), 'TRUSTED_PATH')
    require(type(status_fd) is int and status_fd > 2 and type(boot_fd) is int and boot_fd > 2, 'FD')
    limit = '12s' if mode in ('forced','os-forced') else '180s'
    return ['/usr/bin/timeout', '--signal=TERM', '--kill-after=5s', limit,
            '/usr/bin/unshare', '--net', '--fork', '--kill-child=SIGKILL', '--',
            '/usr/bin/bash', control + '/control/enter-net.sh', control, inputs,
            toolchain, output, str(status_fd), str(boot_fd), mode]

class LinuxDriver:
    def __init__(self, control, inputs, toolchain, scratch_parent, *, bundle=None, pre_release=None):
        require(bundle is not None and callable(pre_release), 'DRIVER_DISCONNECTED')
        require(os.name == 'posix' and os.geteuid() == 0, 'DRIVER_PRIVILEGE')
        for path in (control, inputs, toolchain, scratch_parent):
            value = Path(path)
            require(value.is_absolute() and value.is_dir() and not value.is_symlink(), 'TRUSTED_PATH')
        self.control, self.inputs, self.toolchain = control, inputs, toolchain
        self.scratch_parent = scratch_parent
        self.bundle, self.pre_release = bundle, pre_release
        self.observer = LinuxObserver()

    def launch(self, mode):
        self.pre_release()
        scratch = Path(tempfile.mkdtemp(prefix='opscue-supervisor-', dir=self.scratch_parent))
        output = scratch / 'output'
        output.mkdir(mode=0o700)
        os.chown(output, 65534, 65534)
        status_r, status_w = os.pipe()
        boot_r, boot_w = os.pipe()
        log = (scratch / 'supervisor.log').open('xb')
        try:
            argv = launch_arguments(self.control, self.inputs, self.toolchain, str(output), status_w, boot_r, mode)
            launcher_fd = self.bundle.read_handle('/control/control/enter-net.sh')
            argv[argv.index('/usr/bin/bash')+1] = '/proc/self/fd/' + str(launcher_fd)
            args_fd = self.bundle.argument_fd(self.bundle.arguments(str(output),mode))
            argv.append(str(args_fd))
            process = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=log, stderr=log,
                                       pass_fds=(status_w, boot_r) + self.bundle.fds, start_new_session=True,
                                       env={'PATH': '/usr/bin:/bin'})
        except Exception:
            for fd in (status_r, status_w, boot_r, boot_w):
                os.close(fd)
            log.close()
            raise
        os.close(status_w)
        os.close(boot_r)
        return Handle(process, status_r, boot_w, log, 12 if mode in ('forced','os-forced') else 180)

    def capture(self, handle):
        data = b''
        deadline = time.monotonic() + 8
        try:
            with selectors.DefaultSelector() as selector:
                selector.register(handle.status_fd, selectors.EVENT_READ)
                while True:
                    remaining = deadline - time.monotonic()
                    require(remaining > 0 and selector.select(remaining), 'STATUS_TIMEOUT')
                    chunk = os.read(handle.status_fd, 4097 - len(data))
                    if not chunk:
                        break
                    data += chunk
                    require(len(data) <= 4096, 'STATUS_SIZE')
            pid = host_child(data.decode('utf-8'))
            observation = self.observer.capture(pid)
            try:
                inputs = [item['path'] for item,_,_ in self.bundle.entries if item['role'] == 'input']
                observation['input_mounts'] = self.observer.verify_input_mounts(pid,inputs)
                return observation
            except Exception:
                self.observer.close(observation)
                raise
        finally:
            os.close(handle.status_fd)
            handle.status_fd = -1

    def release_boot(self, handle):
        self.pre_release()
        os.write(handle.boot_fd, b'1')
        os.close(handle.boot_fd)
        handle.boot_fd = -1

    def release_tests(self, handle):
        self.pre_release()
        handle.process.stdin.write(b'1')
        handle.process.stdin.flush()
        handle.process.stdin.close()

    def listener(self, observation, port):
        return self.observer.listener(observation, port)

    def wait_listener(self, observation, port):
        deadline = time.monotonic() + 8
        while time.monotonic() < deadline:
            if self.listener(observation, port):
                return True
            time.sleep(0.05)
        return False

    def wait(self, handle):
        result = handle.process.wait(timeout=handle.limit + 8)
        handle.log.close()
        return result

    def wait_no_processes(self, observation):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            if not self.observer.processes(observation):
                return True
            time.sleep(0.05)
        return False

    def abort(self, handle):
        if handle.process.poll() is None:
            os.killpg(handle.process.pid, signal.SIGTERM)
            try:
                handle.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(handle.process.pid, signal.SIGKILL)
                handle.process.wait(timeout=5)
        for name in ('status_fd', 'boot_fd'):
            fd = getattr(handle, name)
            if fd >= 0:
                os.close(fd)
                setattr(handle, name, -1)
        handle.log.close()

    def close_observation(self, observation):
        self.observer.close(observation)
