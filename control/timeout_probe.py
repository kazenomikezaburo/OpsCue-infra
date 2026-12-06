"""Trusted synthetic parent, detached child/grandchild and loopback listener."""
import os
import signal
import socket
import sys
import time

def main():
    mode = os.environ.get('CONTROL_MODE')
    if mode not in ('forced','os-forced','os-normal'):
        raise SystemExit(64)
    signal.signal(signal.SIGTERM, lambda *_: None)
    child = os.fork()
    if child == 0:
        os.setsid()
        grandchild = os.fork()
        if grandchild == 0:
            while True: time.sleep(1)
        with socket.socket() as server:
            server.bind(('127.0.0.1',5178 if mode == 'os-normal' else 5179))
            server.listen(1)
            while True: time.sleep(1)
    if mode == 'os-normal':
        if sys.stdin.buffer.read(1) != b'1':
            raise SystemExit(74)
        return
    while True: time.sleep(1)

if __name__ == '__main__':
    main()
