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
