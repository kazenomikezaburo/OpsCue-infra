"""Trusted long-running parent, detached child/grandchild and listener fixture."""
import os
import signal
import socket
import time

def main():
    signal.signal(signal.SIGTERM, lambda *_: None)
    child = os.fork()
    if child == 0:
        os.setsid()
        grandchild = os.fork()
        if grandchild == 0:
            while True:
                time.sleep(1)
        with socket.socket() as server:
            server.bind(('127.0.0.1', 5179))
            server.listen(1)
            while True:
                time.sleep(1)
    while True:
        time.sleep(1)

if __name__ == '__main__':
    main()
