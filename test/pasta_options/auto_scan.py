#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-or-later
"""Exercise bidirectional auto forwarding in disposable user/network namespaces."""
import argparse
import contextlib
import json
import os
from pathlib import Path
import select
import socket
import subprocess
import sys
import threading
import time

class Endpoint:
    def __init__(self, family):
        self.family = socket.AF_INET if family == 4 else socket.AF_INET6
        self.address = '127.0.0.1' if family == 4 else '::1'
        self.sockets = {}
        self.threads = []
        self.stop = threading.Event()

    def sock(self, proto):
        s = socket.socket(self.family, socket.SOCK_STREAM if proto == 'tcp' else socket.SOCK_DGRAM)
        if self.family == socket.AF_INET6:
            s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        return s

    def serve(self, s, proto):
        while not self.stop.is_set():
            try:
                if proto == 'udp':
                    data, addr = s.recvfrom(4096)
                    s.sendto(data, addr)
                else:
                    c, addr = s.accept()
                    with c:
                        c.settimeout(1)
                        data = b''
                        while len(data) < 256:
                            part = c.recv(256 - len(data))
                            if not part:
                                break
                            data += part
                        if data:
                            c.sendall(data)
            except socket.timeout:
                continue
            except OSError:
                return

    def call(self, op, proto='tcp', port=0):
        key = (proto, port)
        if op == 'listen':
            s = self.sock(proto)
            if proto == 'tcp':
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(('0.0.0.0' if self.family == socket.AF_INET else '::', port))
            if proto == 'tcp':
                s.listen()
            s.settimeout(.1)
            self.sockets[key] = s
            t = threading.Thread(target=self.serve, args=(s, proto), daemon=True)
            t.start()
            self.threads.append(t)
            return True
        if op == 'close':
            self.sockets.pop(key).close()
            return True
        if op == 'bound':
            with self.sock(proto) as s:
                if proto == 'tcp':
                    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                try:
                    s.bind((self.address, port))
                    return False
                except OSError as e:
                    import errno
                    if e.errno != errno.EADDRINUSE:
                        raise
                    return True
        if op == 'own_inode':
            return os.fstat(self.sockets[key].fileno()).st_ino
        if op in ('listening', 'listener_inodes'):
            suffix = '' if self.family == socket.AF_INET else '6'
            inodes = []
            with open('/proc/net/' + proto + suffix) as f:
                for line in list(f)[1:]:
                    fields = line.split()
                    state = '0A' if proto == 'tcp' else '07'
                    if (int(fields[1].split(':')[1], 16) == port
                            and fields[3] == state):
                        inodes.append(int(fields[9]))
            return bool(inodes) if op == 'listening' else sorted(inodes)
        if op == 'probe':
            with self.sock(proto) as s:
                s.settimeout(2)
                s.connect((self.address, port))
                payload = os.urandom(256)
                if proto == 'tcp':
                    s.sendall(payload[:31])
                    time.sleep(.001)
                    s.sendall(payload[31:])
                else:
                    s.sendall(payload)
                data = b''
                while len(data) < len(payload):
                    part = s.recv(4096)
                    if not part:
                        break
                    data += part
                assert data == payload, (proto, port, len(data))
            return True
        if op == 'shutdown':
            self.stop.set()
            for s in self.sockets.values():
                s.close()
            for t in self.threads:
                t.join(1)
            return True
        raise ValueError(op)

def worker(family):
    endpoint = Endpoint(family)
    for proto in ['tcp', 'udp']:
        endpoint.call('listen', proto, 45030)
    print(json.dumps({'ready': True}), flush=True)
    try:
        for line in sys.stdin:
            request = json.loads(line)
            try:
                result = {'result': endpoint.call(**request)}
            except Exception as e:
                result = {'error': repr(e)}
            print(json.dumps(result), flush=True)
            if request['op'] == 'shutdown':
                break
    finally:
        endpoint.call('shutdown')

class Remote:
    def __init__(self, p):
        self.p = p
        assert self.read() == {'ready': True}
    def read(self):
        ready, _, _ = select.select([self.p.stdout], [], [], 10)
        if not ready:
            raise TimeoutError('namespace worker response')
        line = self.p.stdout.readline()
        if not line:
            raise RuntimeError('namespace worker exited')
        return json.loads(line)
    def call(self, op, proto='tcp', port=0):
        self.p.stdin.write(json.dumps(dict(op=op, proto=proto, port=port)) + '\n')
        self.p.stdin.flush()
        result = self.read()
        if 'error' in result:
            raise RuntimeError(result['error'])
        return result['result']

def wait_bound(endpoint, proto, port, expected):
    start = time.monotonic()
    while time.monotonic() - start < 8:
        if endpoint.call('listening', proto, port) == expected:
            return time.monotonic() - start
        time.sleep(.05)
    raise AssertionError(('forwarding timeout', proto, port, expected))

def assert_absent(endpoint, listeners):
    # Observe several 1000 ms scan periods, not just one instant after a sleep.
    deadline = time.monotonic() + 3
    while True:
        for proto, port in listeners:
            assert not endpoint.call('bound', proto, port), (proto, port, 'unexpected forward')
        if time.monotonic() >= deadline:
            return
        time.sleep(.05)

def assert_owned_listeners(endpoints, port):
    expected = [(ep, proto, [ep.call('own_inode', proto, port)])
                for ep in endpoints for proto in ['tcp', 'udp']]
    deadline = time.monotonic() + 3
    while True:
        for endpoint, proto, inodes in expected:
            actual = endpoint.call('listener_inodes', proto, port)
            assert actual == inodes, (proto, port, 'listener ownership', actual, inodes)
        if time.monotonic() >= deadline:
            return
        time.sleep(.05)

def run(binary, family, mode):
    host = Endpoint(family)
    for proto in ['tcp', 'udp']:
        host.call('listen', proto, 45030)
    # Ports 45000+ are inside the default ephemeral interval on our test host.
    ports = {'in': 45000, 'out': 45010}
    excluded = 45020
    tcp = bool(mode & 1)
    udp = bool(mode & 2)
    trule = f'auto,~{excluded},~{excluded+20}' if tcp else 'none'
    urule = f'auto,~{excluded+1},~{excluded+21}' if udp else 'none'
    args = [binary, '--netns-only', '--config-net', '--interface', 'dummy0',
            '--ipv4-only' if family == 4 else '--ipv6-only',
            '-t', trule, '-u', urule, '-T', trule, '-U', urule]
    p = subprocess.Popen(['unshare', '-n', sys.executable, str(Path(__file__).resolve()), '--worker', str(family)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    pasta = None
    guest = None
    cases = []
    try:
        guest = Remote(p)
        pasta = subprocess.Popen(args + ['--foreground', '--netns', f'/proc/{p.pid}/ns/net'], stdout=subprocess.DEVNULL)
        time.sleep(.3)
        assert pasta.poll() is None, 'pasta exited'
        # Test each direction with both protocols active and with disabled maps.
        for direction, origin, peer in [('in', guest, host), ('out', host, guest)]:
            port = ports[direction]
            for proto, enabled in [('tcp', tcp), ('udp', udp)]:
                origin.call('listen', proto, port)
                if enabled:
                    wait_bound(peer, proto, port, True)
                    peer.call('probe', proto, port)
                else:
                    assert_absent(peer, [(proto, port)])
                cases.append(f'{direction}-{proto}')
            # Remove both: discovery must expire, not bounce between namespaces.
            for proto in ['tcp', 'udp']:
                origin.call('close', proto, port)
            for proto in ['tcp', 'udp']:
                wait_bound(peer, proto, port, False)
            cases.append(direction + '-expiry')
        # Only the applications' listener inodes should be present on either side.
        # This checks successful sockets, not bind attempts that the kernel rejects.
        assert_owned_listeners([host, guest], 45030)
        for endpoint in [host, guest]:
            for proto in ['tcp', 'udp']:
                endpoint.call('probe', proto, 45030)
                endpoint.call('close', proto, 45030)
        cases.append('overlapping-real-listeners')
        # TCP-only listeners must still produce UDP companion forwards.
        for direction, origin, peer in [('in', guest, host), ('out', host, guest)]:
            port = ports[direction] + 2
            origin.call('listen', 'tcp', port)
            if udp:
                wait_bound(peer, 'udp', port, True)
            if tcp:
                wait_bound(peer, 'tcp', port, True)
                peer.call('probe', 'tcp', port)
            disabled = [(proto, port) for proto, enabled in
                        [('tcp', tcp), ('udp', udp)] if not enabled]
            if disabled:
                assert_absent(peer, disabled)
            origin.call('close', 'tcp', port)
            for proto in ['tcp', 'udp']:
                wait_bound(peer, proto, port, False)
            cases.append(direction + '-tcp-companion')
        # Different protocol exclusions cannot contaminate one another.
        for direction, origin, peer in [('in', guest, host), ('out', host, guest)]:
            ep = excluded + (20 if direction == 'out' else 0)
            for port in [ep, ep+1]:
                origin.call('listen', 'tcp', port)
                origin.call('listen', 'udp', port)
            assert_absent(peer, [('tcp', ep), ('udp', ep+1)])
            if udp:
                wait_bound(peer, 'udp', ep, True)
                peer.call('probe', 'udp', ep)
            if tcp:
                wait_bound(peer, 'tcp', ep+1, True)
                peer.call('probe', 'tcp', ep+1)
            for port in [ep, ep+1]:
                for proto in ['tcp', 'udp']:
                    origin.call('close', proto, port)
            for port in [ep, ep+1]:
                for proto in ['tcp', 'udp']:
                    wait_bound(peer, proto, port, False)
            cases.append(direction + '-separate-exclusions')
        print(json.dumps(dict(binary=binary, family=family, mode=mode, cases=cases, status='PASS')), flush=True)
    finally:
        if pasta:
            pasta.terminate()
            pasta.wait(timeout=5)
        host.call('shutdown')
        if guest:
            with contextlib.suppress(Exception):
                guest.call('shutdown')
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.terminate()
            p.wait(timeout=5)

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--worker', type=int)
    parser.add_argument('--outer', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--binary')
    parser.add_argument('--family', type=int, choices=[4, 6], default=4)
    parser.add_argument('--mode', type=int, choices=range(4), default=3)
    args = parser.parse_args()
    if args.worker:
        worker(args.worker)
    elif args.outer:
        commands = [
            ['ip', 'link', 'set', 'lo', 'up'],
            ['ip', 'link', 'add', 'dummy0', 'type', 'dummy'],
            ['ip', 'link', 'set', 'dummy0', 'up'],
            ['ip', 'addr', 'add', '192.0.2.10/24', 'dev', 'dummy0'],
            ['ip', 'route', 'add', 'default', 'via', '192.0.2.1', 'dev', 'dummy0'],
            ['ip', '-6', 'addr', 'add', 'fd00:face::10/64', 'dev', 'dummy0', 'nodad'],
            ['ip', '-6', 'addr', 'add', 'fe80::10/64', 'dev', 'dummy0', 'nodad'],
            ['ip', '-6', 'route', 'add', 'default', 'via', 'fd00:face::1', 'dev', 'dummy0'],
        ]
        for command in commands:
            subprocess.run(command, check=True)
        # Make the high-port condition deterministic, inside this namespace only.
        Path('/proc/sys/net/ipv4/ip_local_port_range').write_text('40000 60999\n')
        run(os.path.abspath(args.binary), args.family, args.mode)
    else:
        subprocess.run(['unshare', '--map-root-user', '--net', sys.executable,
                        str(Path(__file__).resolve()), '--outer',
                        *sys.argv[1:]], check=True)
