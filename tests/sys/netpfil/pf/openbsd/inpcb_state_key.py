# SPDX-License-Identifier: BSD-2-Clause
# Copyright (c) 2026 Kory Heard
"""Helper for inpcb_state_key_test: one unconnected UDP echo socket (or one
TCP echo listener) in a jail, and one-shot clients in peer jails."""
import socket
import sys

PORT = 5000


def serve_udp(count):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("0.0.0.0", PORT))
        print("ready", flush=True)
        s.settimeout(20)
        for _ in range(count):
            data, peer = s.recvfrom(1500)
            # Unconnected reply path: the same socket answers every peer.
            s.sendto(data, peer)


def serve_udp_batch(count):
    """Receive from every peer first, then answer them in arrival order: the
    socket's cached state key is that of the last peer heard, so the first
    answer goes to a different flow."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("0.0.0.0", PORT))
        print("ready", flush=True)
        s.settimeout(20)
        got = [s.recvfrom(1500) for _ in range(count)]
        for data, peer in got:
            s.sendto(data, peer)


def serve_tcp(count):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", PORT))
        s.listen(4)
        print("ready", flush=True)
        s.settimeout(20)
        for _ in range(count):
            c, _peer = s.accept()
            with c:
                c.settimeout(5)
                c.sendall(c.recv(1500))


def client(kind, server, token):
    payload = token.encode()
    kindtype = socket.SOCK_DGRAM if kind == "udp" else socket.SOCK_STREAM
    with socket.socket(socket.AF_INET, kindtype) as s:
        s.settimeout(10)
        if kind == "udp":
            s.sendto(payload, (server, PORT))
            data, _peer = s.recvfrom(1500)
        else:
            s.connect((server, PORT))
            s.sendall(payload)
            data = s.recv(1500)
    if data != payload:
        sys.exit("reply mismatch")


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "serve-udp":
        serve_udp(int(sys.argv[2]))
    elif mode == "serve-udp-batch":
        serve_udp_batch(int(sys.argv[2]))
    elif mode == "serve-tcp":
        serve_tcp(int(sys.argv[2]))
    else:
        client(mode, sys.argv[2], sys.argv[3])
