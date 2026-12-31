#!/usr/bin/env python3
"""M41 host HTTP server for the ring-3 HTTP client proof.

QEMU SLIRP maps guest connections to 10.0.2.2 onto the host
loopback, so the guest HTTP client reaches this server at
10.0.2.2:10011. It reads one HTTP request per connection
(until the blank line) and replies with a fixed, byte-exact
HTTP/1.0 response, then closes. The expected bytes are
mirrored in lib.rs (M41_EXPECTED_RESPONSE) and in the guest
app (user/m41_app.s); all three must agree byte-for-byte.
"""

import socket

RESPONSE = (
    b"HTTP/1.0 200 OK\r\n"
    b"Content-Type: text/plain\r\n"
    b"Content-Length: 25\r\n"
    b"\r\n"
    b"SuperOS M41 HTTP client!\n"
)
PORT = 10011


def main() -> int:
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", PORT))
    srv.listen(8)
    print("M41SRV: listening on 10011", flush=True)
    while True:
        try:
            conn, _addr = srv.accept()
        except OSError:
            continue
        try:
            conn.settimeout(5)
            buf = b""
            while b"\r\n\r\n" not in buf and len(buf) < 4096:
                chunk = conn.recv(1024)
                if not chunk:
                    break
                buf += chunk
            if buf:
                conn.sendall(RESPONSE)
        except OSError:
            pass
        finally:
            conn.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
