#!/usr/bin/env python3
"""M38 host client for the ring-3 TCP HTTP server proof.

QEMU SLIRP forwards 127.0.0.1:10010 to the guest, where the
M38 parked app serves one HTTP/1.0 request per connection
via SYS_TCP_SERVE_HTTP. This client retries connecting
(the guest listener only exists during the integration
phase of each boot), sends a minimal GET request, reads the
response until EOF, and verifies the status line and body.
Every verified response is appended to the log file named
by argv[1] and flushed immediately, so boot-test.sh can
gate on the count after each boot.
"""

import socket
import sys
import time

REQUEST = b"GET / HTTP/1.0\r\n\r\n"
PORT = 10010
DEADLINE_S = 900


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: m38_http_client.py <logfile>", file=sys.stderr)
        return 2
    log = open(sys.argv[1], "a", buffering=1)
    print("M38HOST: client started", file=log, flush=True)
    end = time.time() + DEADLINE_S
    while time.time() < end:
        try:
            sock = socket.create_connection(("127.0.0.1", PORT), timeout=2)
        except OSError:
            time.sleep(0.3)
            continue
        try:
            sock.settimeout(45)
            sock.sendall(REQUEST)
            got = b""
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                got += chunk
            if got.startswith(b"HTTP/1.0 200 OK") and b"SuperOS M38 HTTP server!" in got:
                print(f"M38HOST: http verified ({len(got)} bytes)",
                      file=log, flush=True)
            else:
                print(f"M38HOST: http mismatch got={got!r}",
                      file=log, flush=True)
        except OSError as exc:
            print(f"M38HOST: exchange error {exc}", file=log, flush=True)
        finally:
            sock.close()
        time.sleep(0.5)
    print("M38HOST: client done", file=log, flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
