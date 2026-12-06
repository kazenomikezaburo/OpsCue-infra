"""Data-only adapter for a fresh, privately owned bare Git object database.

No checkout, archive extraction, lifecycle, hook, candidate shell or imports.
Functions perform IO only when explicitly called; CLI adoption remains refused.
"""
from pathlib import Path
import subprocess
from .approval import PATHS, require, hex_value, verify_objects

def read_objects(bare_repository, candidate_sha, manifest, runner=subprocess.run):
    require(hex_value(candidate_sha, 40), 'SHA')
    repository = Path(bare_repository)
    require(repository.is_absolute() and not repository.is_symlink() and repository.is_dir(), 'BARE_REPOSITORY')
    clean = {'PATH': '/usr/bin:/bin', 'GIT_CONFIG_NOSYSTEM': '1',
             'GIT_CONFIG_GLOBAL': '/dev/null', 'GIT_TERMINAL_PROMPT': '0',
             'GIT_ASKPASS': '/usr/bin/false', 'HOME': '/nonexistent'}
    prefix = ['/usr/bin/git', '-c', 'core.hooksPath=/dev/null', '-c', 'core.fsmonitor=false',
              '-c', 'protocol.file.allow=never', '--git-dir=' + str(repository)]
    def git(*args):
        result = runner(prefix + list(args), env=clean, capture_output=True, timeout=15, check=True)
        require(type(result.stdout) is bytes and len(result.stdout) <= 2_000_000, 'GIT_OUTPUT')
        return result.stdout
    require(git('rev-parse', '--is-bare-repository').strip() == b'true', 'BARE_REPOSITORY')
    require(git('rev-parse', '--verify', candidate_sha + '^{commit}').strip().decode('ascii') == candidate_sha, 'SHA')
    objects = []
    for path in PATHS:
        entry = git('ls-tree', '-z', candidate_sha, '--', path)
        require(entry.count(b'\0') == 1, 'GIT_TREE')
        header, actual_path = entry[:-1].split(b'\t', 1)
        mode, kind, oid = header.split(b' ')
        require(actual_path.decode('utf-8') == path and kind == b'blob' and mode == b'100644', 'GIT_TREE')
        require(hex_value(oid.decode('ascii'), 40), 'GIT_TREE')
        objects.append({'path': path, 'mode': '100644', 'content': git('cat-file', 'blob', oid.decode('ascii'))})
    return verify_objects(objects, manifest)

def stage_verified(verified, destination):
    """All bytes must be verified before opening a new empty staging directory."""
    root = Path(destination)
    require(root.is_absolute() and not root.exists() and not root.is_symlink(), 'STAGE_DESTINATION')
    require(all(not parent.is_symlink() for parent in root.parents), 'STAGE_DESTINATION')
    require(type(verified) is tuple and tuple(name for name, _ in verified) == tuple(p.rsplit('/', 1)[1] for p in PATHS), 'STAGE_INPUTS')
    require(all(type(data) is bytes for _, data in verified), 'STAGE_INPUTS')
    root.mkdir(mode=0o700)
    (root / 'node_modules').mkdir(mode=0o555)
    for name, data in verified:
        with (root / name).open('xb') as output:
            output.write(data)
        (root / name).chmod(0o444)
    root.chmod(0o555)

# Root-only OS adapter; static tests replace all kernel calls.
import hashlib
import json
import os
import re
import stat
import sys
from .approval import fields

class SealedBundle:
    """Held kernel-sealed memfds for control/input/toolchain, never mutable binds."""
    def __init__(self, files, manifest):
        require(sys.platform == 'linux' and os.geteuid() == 0, 'SEAL_PRIVILEGE')
        import fcntl
        self.fcntl, self.entries, self.extra_fds = fcntl, [], []
        require(type(files) is dict and type(manifest) is list and 0 < len(manifest) <= 8192, 'BUNDLE')
        require(set(files) == {item['path'] for item in manifest} and len(files) == len(manifest), 'BUNDLE_PATHS')
        require(all(type(value) is bytes for value in files.values())
                and sum(map(len,files.values())) <= 268435456, 'BUNDLE_SIZE')
        try:
            for entry in manifest:
                fields(entry, ('role','path','sha256','mode'))
                path, role = entry['path'], entry['role']
                require(type(path) is str and not any(part in ('.','..') for part in path.split('/')) and '//' not in path
                        and re.fullmatch(r'/[A-Za-z0-9_./+-]+',path), 'BUNDLE_PATH')
                roots = {'control':('/control/control/',), 'input':('/work/',),
                         'toolchain':('/usr/','/lib/','/lib64/','/runtime/','/etc/fonts/')}
                require(role in roots and path.startswith(roots[role]), 'BUNDLE_ROLE')
                require(entry['mode'] in (0o444,0o555) and (role != 'input' or entry['mode'] == 0o444), 'BUNDLE_MODE')
                data = files[path]
                require(hex_value(entry['sha256'],64) and hashlib.sha256(data).hexdigest() == entry['sha256'], 'BUNDLE_HASH')
                fd = self._seal(data,entry['mode'])
                self.entries.append((dict(entry),fd,os.fstat(fd)))
            self.recheck()
        except Exception:
            self.close()
            raise

    def _mask(self):
        f = self.fcntl
        return f.F_SEAL_WRITE | f.F_SEAL_GROW | f.F_SEAL_SHRINK | f.F_SEAL_SEAL

    def _seal(self, data, mode):
        fd = os.memfd_create('opscue-sealed',os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
        try:
            offset = 0
            while offset < len(data):
                written = os.write(fd,data[offset:])
                require(written > 0, 'SEAL_WRITE')
                offset += written
            os.fchmod(fd,mode)
            self.fcntl.fcntl(fd,self.fcntl.F_ADD_SEALS,self._mask())
            os.lseek(fd,0,os.SEEK_SET)
            return fd
        except Exception:
            os.close(fd)
            raise

    def recheck(self):
        require(bool(self.entries), 'SEALED_CLOSED')
        for entry, fd, initial in self.entries:
            current = os.fstat(fd)
            require(stat.S_ISREG(current.st_mode) and current.st_uid == 0
                    and stat.S_IMODE(current.st_mode) == entry['mode']
                    and (current.st_dev,current.st_ino,current.st_size) ==
                        (initial.st_dev,initial.st_ino,initial.st_size), 'SEALED_IDENTITY')
            require(self.fcntl.fcntl(fd,self.fcntl.F_GET_SEALS) & self._mask() == self._mask(), 'SEALS_MISSING')
            digest = hashlib.sha256()
            for offset in range(0,current.st_size,65536):
                digest.update(os.pread(fd,min(65536,current.st_size-offset),offset))
            require(digest.hexdigest() == entry['sha256'], 'SEALED_BYTES')

    def read_handle(self, path):
        fd = os.open('/proc/self/fd/'+str(self.descriptor(path)),os.O_RDONLY | os.O_CLOEXEC)
        self.extra_fds.append(fd)
        return fd

    def descriptor(self, path):
        return next(fd for item,fd,_ in self.entries if item['path'] == path)

    @property
    def fds(self):
        return tuple(fd for _,fd,_ in self.entries) + tuple(self.extra_fds)

    def arguments(self, output, mode):
        require(mode in ('normal','forced','os-normal','os-forced','file-violation','network-violation'), 'MODE')
        self.recheck()
        for _,fd,_ in self.entries: os.lseek(fd,0,os.SEEK_SET)
        args = ['--unshare-pid','--unshare-ipc','--unshare-uts','--new-session','--die-with-parent',
                '--cap-drop','ALL','--cap-add','CAP_SETUID','--cap-add','CAP_SETGID','--cap-add','CAP_SETPCAP',
                '--clearenv','--proc','/proc','--dev','/dev','--perms','1777','--tmpfs','/tmp',
                '--dir','/home','--bind',output,'/output']
        directories = set()
        for entry,_,_ in self.entries:
            parts = entry['path'].split('/')[1:-1]
            for end in range(1,len(parts)+1):
                directories.add('/'+'/'.join(parts[:end]))
        for directory in sorted(directories,key=lambda value:(value.count('/'),value)):
            args += ['--dir',directory]
        for entry,fd,_ in self.entries:
            args += ['--perms',oct(entry['mode'])[2:],'--ro-bind-data',str(fd),entry['path']]
        if mode == 'file-violation':
            args += ['--ro-bind-data',str(self.descriptor('/control/control/nonsecret-canary.txt')),'/host-canary']
        args += ['--chdir','/work','--setenv','PATH','/runtime:/usr/bin:/bin',
                 '--setenv','HOME','/tmp','--setenv','TMPDIR','/tmp','--setenv','CONTROL_MODE',mode,
                 '--setenv','CI','true','--setenv','PLAYWRIGHT_BROWSERS_PATH','/browsers',
                 '--setenv','CI_BROWSER_EVIDENCE','/output/evidence']
        return args

    def argument_fd(self, args):
        require(type(args) is list and all(type(value) is str and '\0' not in value for value in args), 'ARGV')
        fd = self._seal(('\0'.join(args)+'\0').encode(),0o444)
        self.extra_fds.append(fd)
        return fd

    def close(self):
        for fd in self.fds:
            os.close(fd)
        self.entries.clear()
        self.extra_fds.clear()


class GitBundleReader:
    """Fresh trusted bare stores only; exact commit/blob reads, never checkout.

    Sources/manifest are fixed public policy data; transport populating the stores
    is not implemented here and cannot be supplied by the candidate repository.
    """
    def __init__(self, repositories, source_paths, inputs, manifest, runner=subprocess.run):
        self.repositories, self.source_paths = repositories, source_paths
        self.inputs, self.manifest, self.runner = inputs, manifest, runner

    def __call__(self, record):
        commits = dict(control=record['launcher_sha'],input=record['candidate_sha'],toolchain=record['toolchain_sha'])
        files = {}
        for entry in self.manifest:
            role, target = entry['role'],entry['path']
            require(role in commits and hex_value(commits[role],40), 'SOURCE_COMMIT')
            root = Path(self.repositories[role])
            require(root.is_absolute() and root.is_dir() and not root.is_symlink(), 'BARE_REPOSITORY')
            path = self.source_paths[target]
            require(type(path) is str and re.fullmatch(r'[A-Za-z0-9_./+-]+',path)
                    and not any(part in ('','.','..') for part in path.split('/')), 'SOURCE_PATH')
            prefix = ['/usr/bin/git','-c','core.hooksPath=/dev/null','-c','core.fsmonitor=false',
                      '-c','protocol.file.allow=never','--git-dir='+str(root)]
            env = dict(PATH='/usr/bin:/bin',GIT_CONFIG_NOSYSTEM='1',GIT_CONFIG_GLOBAL='/dev/null',
                       GIT_TERMINAL_PROMPT='0',GIT_ASKPASS='/usr/bin/false',HOME='/nonexistent')
            def git(*args):
                result = self.runner(prefix+list(args),env=env,capture_output=True,check=True,timeout=15)
                require(type(result.stdout) is bytes and len(result.stdout) <= 67108864, 'GIT_OUTPUT')
                return result.stdout
            require(git('rev-parse','--is-bare-repository').strip() == b'true', 'BARE_REPOSITORY')
            require(git('rev-parse','--verify',commits[role]+'^{commit}').strip().decode() == commits[role], 'SOURCE_COMMIT')
            tree = git('ls-tree','-z',commits[role],'--',path)
            require(tree.count(b'\0') == 1, 'SOURCE_TREE')
            header, actual = tree[:-1].split(b'\t',1)
            mode, kind, oid = header.split()
            expected_mode = b'100755' if entry['mode'] == 0o555 else b'100644'
            require(mode == expected_mode and kind == b'blob' and actual.decode() == path
                    and hex_value(oid.decode(),40), 'SOURCE_TREE')
            size_raw = git('cat-file','-s',oid.decode()).strip()
            require(size_raw.isdigit() and int(size_raw) <= 67108864, 'SOURCE_SIZE')
            data = git('cat-file','blob',oid.decode())
            require(len(data) == int(size_raw), 'SOURCE_SIZE')
            require(hashlib.sha256(data).hexdigest() == entry['sha256'], 'SOURCE_BYTES')
            files[target] = data
        require(len(files) == len(self.manifest), 'SOURCE_DUPLICATE')
        return self.inputs,files,self.manifest,commits

def trusted_open(path, *, directory=False):
    """Linux openat walk. Hold every parent FD until the next verified open."""
    require(sys.platform == 'linux' and type(path) is str and path.startswith('/'), 'TRUSTED_PATH')
    parts = path.split('/')[1:]
    require(parts and all(re.fullmatch(r'[A-Za-z0-9_.-]+',part) and part not in ('.','..')
                          for part in parts), 'TRUSTED_PATH')
    fd = os.open('/',os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for index, part in enumerate(parts):
            parent = os.fstat(fd)
            require(stat.S_ISDIR(parent.st_mode) and parent.st_uid == 0
                    and not parent.st_mode & 0o022, 'TRUSTED_PARENT')
            is_dir = index < len(parts)-1 or directory
            flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
            if is_dir: flags |= os.O_DIRECTORY
            child = os.open(part,flags,dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        require(info.st_uid == 0 and not info.st_mode & 0o022
                and (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)),
                'TRUSTED_OBJECT')
        return fd
    except Exception:
        os.close(fd)
        raise

def trusted_read(path, maximum, *, private=False):
    require(type(maximum) is int and 0 < maximum <= 268435456, 'READ_LIMIT')
    fd = trusted_open(path)
    try:
        before = os.fstat(fd)
        require(before.st_size <= maximum and before.st_nlink == 1
                and (not private or stat.S_IMODE(before.st_mode) == 0o400), 'TRUSTED_FILE')
        chunks, count = [], 0
        while True:
            data = os.read(fd,min(65536,maximum+1-count))
            if not data: break
            chunks.append(data); count += len(data)
            require(count <= maximum, 'READ_LIMIT')
        after = os.fstat(fd)
        require((before.st_dev,before.st_ino,before.st_size,before.st_mtime_ns,before.st_ctime_ns) ==
                (after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns)
                and count == before.st_size, 'READ_CHANGED')
        return b''.join(chunks)
    finally:
        os.close(fd)

class PrivateEvidence:
    """Pinned private directory; child names are derived only from validated IDs."""
    def __init__(self, run_id, attempt, root='/var/lib/opscue-acceptance/evidence'):
        require(type(run_id) is str and re.fullmatch(r'[1-9][0-9]{0,19}',run_id)
                and type(attempt) is int and attempt == 1, 'EVIDENCE_ID')
        self.parent = trusted_open(root,directory=True)
        self.fd = None
        try:
            require(stat.S_IMODE(os.fstat(self.parent).st_mode) == 0o700, 'EVIDENCE_PRIVATE')
            name = 'run-'+run_id+'-attempt-1'
            os.mkdir(name,0o700,dir_fd=self.parent)
            self.fd = os.open(name,os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,dir_fd=self.parent)
            os.fsync(self.parent)
        except Exception:
            self.close()
            raise

    def write(self, name, value):
        require(name in ('started','result','failure','cleanup','disposal'), 'EVIDENCE_NAME')
        data = json.dumps(value,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
        require(len(data) <= 65536, 'EVIDENCE_SIZE')
        fd = os.open(name+'.json',os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600,dir_fd=self.fd)
        try:
            offset = 0
            while offset < len(data):
                count = os.write(fd,data[offset:])
                require(count > 0, 'EVIDENCE_WRITE')
                offset += count
            os.fsync(fd)
        finally:
            os.close(fd)
        os.fsync(self.fd)

    def close(self):
        if self.fd is not None: os.close(self.fd); self.fd = None
        if self.parent is not None: os.close(self.parent); self.parent = None
