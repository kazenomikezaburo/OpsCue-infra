"""Trusted runtime guard; no candidate program starts before this succeeds."""
import errno
import os
from pathlib import Path
import re
import socket
from .approval import require

def validate_snapshot(uid, status, interfaces, exposed):
    require(type(uid) is int and uid != 0, 'ROOT_RUNTIME')
    require(re.search(r'^NoNewPrivs:\s+1$', status, re.M), 'PRIVILEGES')
    for name in ('CapInh', 'CapPrm', 'CapEff', 'CapBnd', 'CapAmb'):
        require(re.search('^' + name + r':\s+0+$', status, re.M), 'PRIVILEGES')
    require(interfaces == {'lo'}, 'NETWORK_BOUNDARY')
    require(not exposed, 'FILE_BOUNDARY')

def guard():
    status = Path('/proc/self/status').read_text()
    interfaces = {line.split(':', 1)[0].strip() for line in Path('/proc/net/dev').read_text().splitlines()[2:]}
    exposed = any(os.path.lexists(path) for path in ('/host-canary', '/home/runner', '/run/docker.sock', '/var/run/docker.sock'))
    validate_snapshot(os.getuid(), status, interfaces, exposed)
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.settimeout(1)
    with listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen(1)
        with socket.create_connection(listener.getsockname(), timeout=1):
            pass
    for family, address in ((socket.AF_INET, ('192.0.2.1', 443)), (socket.AF_INET6, ('2001:db8::1', 443))):
        with socket.socket(family, socket.SOCK_STREAM) as probe:
            probe.settimeout(1)
            try:
                probe.connect(address)
            except OSError as error:
                require(error.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH), 'EGRESS_OBSERVATION')
            else:
                require(False, 'EGRESS')
    # Resolver transport cannot reach the synthetic external DNS endpoint either.
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as dns:
        try:
            dns.connect(('192.0.2.53', 53))
        except OSError as error:
            require(error.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH), 'DNS_OBSERVATION')
        else:
            require(False, 'DNS_ROUTE')

if __name__ == '__main__':
    guard()
