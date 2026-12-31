#!/usr/bin/env python3
"""M43 host client for the ring-3 UDP server boot proof.

QEMU SLIRP forwards UDP 127.0.0.1:10012 to the guest, where
the M43 parked app listens via SYS_UDP_SERVER_ECHO. This
client sends the probe datagram, waits for the guest echo,
verifies it byte-for-byte, and repeats — one verified
exchange per boot (install run and installed-disk run).
Every verified echo is appended to the log file named by
argv[1] and flushed immediately, so boot-test.sh can gate
on the count after each boot.
"""

import socket
import sys
import time

PAYLOAD = b"SuperOS M43 UDP server!\n"
PORT = 10012
DEADLINE_S = 900


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: m43_host_client.py <logfile>", file=sys.stderr)
        return 2
    log = open(sys.argv[1], "a", buffering=1)
    print("M43HOST: client started", file=log, flush=True)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(2)
    end = time.time() + DEADLINE_S
    while time.time() < end:
        try:
            sock.sendto(PAYLOAD, ("127.0.0.1", PORT))
            got, _addr = sock.recvfrom(1024)
            if got == PAYLOAD:
                print(f"M43HOST: udp echo verified ({len(got)} bytes)",
                      file=log, flush=True)
            else:
                print(f"M43HOST: udp echo mismatch got={got!r}",
                      file=log, flush=True)
        except OSError as exc:
            print(f"M43HOST: exchange error {exc}", file=log, flush=True)
        time.sleep(0.5)
    print("M43HOST: client done", file=log, flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
