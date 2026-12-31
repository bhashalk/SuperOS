#!/usr/bin/env python3
"""Send keys to a QEMU human-monitor unix socket.

Usage: sendkeys.py <socket> <key> [<key> ...]

Waits for the monitor greeting/prompt, then sends
`sendkey <key>` per key with a short delay, draining output
until each prompt returns. Used by the boot tests (M28) to
type `poweroff` into the guest Terminal and end the
interactive session with an ACPI S5 power-off.
"""

import socket
import sys
import time


def read_until_prompt(sock: socket.socket) -> bytes:
    sock.settimeout(15)
    buf = b""
    while b"(qemu) " not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
    return buf


def main() -> None:
    path = sys.argv[1]
    keys = sys.argv[2:]
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.connect(path)
    read_until_prompt(sock)
    for key in keys:
        sock.sendall(f"sendkey {key}\n".encode())
        read_until_prompt(sock)
        time.sleep(0.2)
    sock.close()


if __name__ == "__main__":
    main()
