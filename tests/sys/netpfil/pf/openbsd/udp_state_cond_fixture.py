#!/usr/local/bin/python3.12
"""Bounded echo fixture for disposable VNET conditional-state ATF tests only."""
import pathlib
import select
import socket
import sys
import time

mode = sys.argv[1]
lifetime = int(__import__("os").environ.get("PF_UDP_FIXTURE_LIFETIME", "1200"))
if not 60 <= lifetime <= 3600:
    raise SystemExit("fixture lifetime must be 60..3600 seconds")
end = time.monotonic() + lifetime
if mode == 'server':
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp.bind(('0.0.0.0', 5353))
    tcp = socket.socket(); tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    tcp.bind(('0.0.0.0', 5353)); tcp.listen()
    sockets = [udp, tcp]
    pathlib.Path(sys.argv[2]).touch()
    while time.monotonic() < end:
        ready, _, _ = select.select(sockets, [], [], .25)
        for s in ready:
            if s is udp:
                data, peer = s.recvfrom(1024); s.sendto(data, peer)
            elif s is tcp:
                c, _ = tcp.accept(); sockets.append(c)
            else:
                data = s.recv(1024)
                if data: s.sendall(data)
                else: sockets.remove(s); s.close()
elif mode == 'churn':
    # Sixteen fresh state tuples per round, four rounds; bounded load.
    ready, done = map(pathlib.Path, sys.argv[2:4])
    successful = 0
    for round_number in range(4):
        for index in range(16):
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.bind(('192.0.2.1', 43000 + round_number * 16 + index))
                s.settimeout(30)
                token = f'churn-{round_number}-{index}'.encode()
                s.sendto(token, ('192.0.2.100', 5353))
                data, peer = s.recvfrom(1024)
                if data != token or peer != ('192.0.2.100', 5353):
                    raise RuntimeError('fresh creation echo/source mismatch')
                successful += 1
                if successful == 1: ready.touch()
            time.sleep(.1)
            if time.monotonic() >= end:
                raise SystemExit('creation fixture lifetime exhausted')
    done.write_text(str(successful))
    print(f'creation PASS: {successful} fresh tuples')
    raise SystemExit(0)
elif mode == 'client':
    ready = pathlib.Path(sys.argv[2])
    stop = pathlib.Path(sys.argv[3])
    streams = []
    for port, destination in [(41000, '192.0.2.100'), (41001, '192.0.2.2'), (41002, '192.0.2.101')]:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind(('192.0.2.1', port)); s.settimeout(30)
        streams.append((s, destination))
    tcp = socket.create_connection(('192.0.2.100', 5353), timeout=30, source_address=('192.0.2.1', 42000))
    token = b'conditional-state-control'
    while time.monotonic() < end:
        for index, (s, destination) in enumerate(streams):
            if index == 0 and stop.exists(): continue
            s.sendto(token, (destination, 5353))
            data, _ = s.recvfrom(1024)
            if data != token: raise RuntimeError('UDP echo mismatch')
        tcp.sendall(token)
        data = b''
        while len(data) < len(token):
            part = tcp.recv(len(token)-len(data))
            if not part: raise RuntimeError('TCP control closed')
            data += part
        if data != token: raise RuntimeError('TCP echo mismatch')
        temporary = ready.with_suffix('.tmp')
        temporary.write_text(str(time.monotonic()))
        temporary.replace(ready)
        if stop.exists():
            stop.with_suffix('.ack').touch()
        time.sleep(.25)
else:
    raise SystemExit('server|client required')
raise SystemExit('fixture lifetime exhausted before test cleanup')
