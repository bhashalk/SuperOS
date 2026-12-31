#!/usr/bin/env python3
"""M34 host client for the ring-3 TCP server boot proof.

QEMU SLIRP forwards 127.0.0.1:10009 to the guest, where the
M34 parked app listens via SYS_TCP_SERVER_ECHO. This client
retries connecting (the guest listener only exists during
the integration phase of each boot), sends the probe,
verifies the guest echoes it byte-for-byte, closes, and
repeats — one verified exchange per boot (install run and
installed-disk run). Every verified echo is appended to the
log file named by argv[1] and flushed immediately, so
boot-test.sh can gate on the count after each boot.
"""

import socket
import sys
import time

PAYLOAD = b"SuperOS M34 TCP server!\n"
PORT = 10009
DEADLINE_S = 900


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: m34_host_client.py <logfile>", file=sys.stderr)
        return 2
    log = open(sys.argv[1], "a", buffering=1)
    print("M34HOST: client started", file=log, flush=True)
    end = time.time() + DEADLINE_S
    while time.time() < end:
        try:
            sock = socket.create_connection(("127.0.0.1", PORT), timeout=2)
        except OSError:
            time.sleep(0.3)
            continue
        try:
            sock.settimeout(45)
            sock.sendall(PAYLOAD)
            got = b""
            while len(got) < len(PAYLOAD):
                chunk = sock.recv(1024)
                if not chunk:
                    break
                got += chunk
            if got == PAYLOAD:
                print(f"M34HOST: echo verified ({len(got)} bytes)",
                      file=log, flush=True)
            else:
                print(f"M34HOST: echo mismatch got={got!r}",
                      file=log, flush=True)
        except OSError as exc:
            print(f"M34HOST: exchange error {exc}", file=log, flush=True)
        finally:
            sock.close()
        time.sleep(0.5)
    print("M34HOST: client done", file=log, flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
