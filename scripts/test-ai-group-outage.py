#!/usr/bin/env python3
"""Exercise all four AI routes with an isolated, intermittently silent DoT server.
Run on Linux: unshare -n python3 scripts/test-ai-group-outage.py PATH_TO_BINARY
Repeat with --resilience for four DoT endpoints, stale answers and coalescing.
Use --recovery for slow handshakes, temporary and protected DNS failures.
Use --flapping for alternating timeouts and successes on a ready route.
Use --warm for first failover with four slow TLS handshakes.
Use --priority for a burst of stalled reverse lookups with live cache and AI clients.
Use --ptr-proxy PATH_TO_TEST_DOT_RELAY to repeat an EDNS PTR through the local DoT relay.
Use --tls-errors to check the probe log, runtime and manual DNS diagnostics.
"""
import concurrent.futures
from collections import Counter
import contextlib
import json
import os
from pathlib import Path
import socket
import socketserver
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

# The AI transport requires a public address. This namespace has only loopback.
IP = '11.22.33.44'
GROUPS = {'chatgpt': 1, 'claude': 2, 'gemini': 4, 'grok': 40}
silent = threading.Event()
slow = threading.Event()
partial = set()
slow_reply = threading.Event()


def question(name, kind):
    labels = b''.join(bytes([len(label)]) + label.encode() for label in name.split('.'))
    return struct.pack('!6H', 123, 256, 1, 0, 0, 0) + labels + b'\0' + struct.pack('!HH', kind, 1)


def reply(q):
    kind = int.from_bytes(q[-4:-2], 'big')
    answer = b'\xc0\x0c' + struct.pack('!HHIH', 1, 1, 0, 4) + socket.inet_aton(IP) if kind == 1 else b''
    return q[:2] + struct.pack('!5H', 0x8180, 1, bool(answer), 0, 0) + q[12:] + answer


class Bootstrap(socketserver.BaseRequestHandler):
    def handle(self):
        q, sock = self.request
        sock.sendto(reply(q), self.client_address)


class Resolver(socketserver.BaseRequestHandler):
    def handle(self):
        if getattr(self.server, 'handshake_delay', 0):
            if hasattr(self.server, 'started'):
                self.server.started.set()
            time.sleep(self.server.handshake_delay)
        with contextlib.suppress(OSError), self.server.context.wrap_socket(self.request, server_side=True) as conn:
            with conn.makefile('rb') as stream:
                while header := stream.read(2):
                    if header == b'PO':
                        assert stream.readline() == b'ST /dns-query HTTP/1.1\r\n'
                        length = 0
                        while line := stream.readline().strip():
                            if line.lower().startswith(b'content-length:'):
                                length = int(line.split(b':')[1])
                        q = stream.read(length)
                        self.server.sessions.append(self.client_address)
                        data = reply(q)[:-4] + socket.inet_aton(self.server.ip)
                        conn.sendall(b'HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n'
                                     b'Content-Length: ' + str(len(data)).encode() + b'\r\n\r\n' + data)
                        continue
                    q = stream.read(int.from_bytes(header, 'big'))
                    if hasattr(self.server, 'reverse') and b'\x07in-addr\x04arpa' in q.lower():
                        self.server.reverse += 1
                        if hasattr(self.server, 'ptr_gate'):
                            self.server.ptr_started.set()
                            self.server.ptr_gate.wait(1)
                        end = q.index(b'\x00', 12)+5
                        # Echo the question, not the proxy's padding or cookie.
                        mode = getattr(self.server, 'ptr_mode', 'failure')
                        ede = struct.pack('!HHH', 15, 2, 6) if mode=='bogus' else b''
                        opt = b'\0'+struct.pack('!HHIH', 41, 1232, 0x8000, len(ede))+ede
                        flags = 0x8180 if mode=='nodata' else 0x8182
                        data = q[:2]+struct.pack('!5H', flags, 1, 0, 0, 1)+q[12:end]+opt
                        conn.sendall(len(data).to_bytes(2, 'big')+data)
                        continue
                    if hasattr(self.server, 'gate'):
                        self.server.hits[q[2:]] += 1
                        if q[-4:-2] == b'\x00\x0c' or b'\x04hold' in q:
                            self.server.gate.wait(5)
                        elif b'\x06cached' in q:
                            data = reply(q)[:-10] + struct.pack('!IH', 60, 4) + socket.inet_aton(IP)
                            conn.sendall(len(data).to_bytes(2, 'big') + data)
                            continue
                        elif b'\x05delay' in q:
                            continue
                    if hasattr(self.server, 'sessions'):
                        self.server.sessions.append(self.client_address)
                    if hasattr(self.server, 'mode') and b'\x04test\x00' in q:
                        self.server.hits[q[2:]] += 1
                        mode = self.server.mode
                        if mode == 'silent':
                            continue
                        if mode in ('temporary', 'bogus', 'opaque'):
                            # SERVFAIL with EDE Network Error, DNSSEC Bogus, or no EDE.
                            code = 23 if mode == 'temporary' else 6
                            opt = b'' if mode == 'opaque' else b'\0'+struct.pack(
                                '!HHIHHHH', 41, 1232, 0, 6, 15, 2, code)
                            data = q[:2]+struct.pack('!5H', 0x8182, 1, 0, 0, bool(opt))+q[12:]+opt
                        elif mode == 'refused':
                            data = q[:2] + struct.pack('!5H', 0x8185, 1, 0, 0, 0) + q[12:]
                        else:
                            if mode == 'slow':
                                time.sleep(.25)
                            ttl = 0 if mode == 'slow' else 1 if mode == 'short' else 60
                            data = reply(q)[:-10] + struct.pack('!IH', ttl, 4) + socket.inet_aton(self.server.ip)
                        conn.sendall(len(data).to_bytes(2, 'big') + data)
                        continue
                    if silent.is_set():
                        continue
                    if q[12:] in partial:
                        time.sleep(1.6)
                    if slow.is_set():
                        time.sleep(3.2)
                    data = reply(q)
                    conn.sendall(len(data).to_bytes(2, 'big') + data)
                    if slow.is_set():
                        slow_reply.set()


def lookup(group, i, tcp=False):
    q = question(f'q{i}.{group}.test', 28 if i % 2 else 1)
    start = time.monotonic()
    with socket.socket(type=socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
        sock.settimeout(7)
        sock.connect(('127.0.0.1', 5354))
        if tcp:
            sock.sendall(len(q).to_bytes(2, 'big') + q)
            with sock.makefile('rb') as f:
                data = f.read(int.from_bytes(f.read(2), 'big'))
        else:
            sock.send(q)
            data = sock.recv(2048)
    return data[3] & 15, time.monotonic() - start


def control(folder, method, path, payload=None):
    with socket.socket(socket.AF_UNIX) as sock:
        sock.settimeout(3)
        sock.connect(str(folder/'dns.conf.sock'))
        data = json.dumps(payload).encode() if payload is not None else b''
        sock.sendall(f'{method} {path} HTTP/1.0\r\nContent-Length: {len(data)}\r\n\r\n'.encode()+data)
        with sock.makefile('rb') as stream:
            header, body = stream.read().split(b'\r\n\r\n', 1)
    assert b' 200 ' in header, header
    return json.loads(body)


def partial_outage(folder, url):
    state = {p: {'url': url, 'phase': 'ready'} for p in GROUPS.values()}
    path = folder/'hosts.dns-ai.json'
    def apply():
        path.write_text(json.dumps(state))
        control(folder, 'POST', '/ai-health')
        return control(folder, 'GET', '/ai-profiles')['service_failed']

    names = list(GROUPS)
    try:
        for i, name in enumerate(names):
            row = state[GROUPS[name]]
            row.update(phase='retry', reason='checking_failure', failures=1)
            assert not apply()
            row.update(phase='unavailable', reason='no_confirmed_endpoint', failures=2)
            assert apply() == {str(GROUPS[name]): True}
            for n in range(2):
                index = 200+i*10+n
                partial.add(question(f'q{index}.{name}.test', 28 if n else 1)[12:])
                code, elapsed = lookup(name, index, tcp=bool(n))
                print('partial', name, code, round(elapsed, 3), flush=True)
                assert code == 2 and elapsed < .8
                # The same resolver replies successfully for another AI service.
                ok, delay = lookup(names[(i+1) % len(names)], 400+i*10+n)
                assert ok == 0 and delay < .8, (ok, delay)
            row.update(phase='ready', reason='reconfirmed', failures=0)
            assert not apply()
            assert lookup(name, 600+i, True)[0] == 0
    finally:
        partial.clear()


def resilience(folder, primary, url):
    def request(name, ident=456):
        q = struct.pack('!H', ident) + question(name, 1)[2:]
        with socket.socket(type=socket.SOCK_DGRAM) as sock:
            sock.settimeout(6)
            sock.sendto(q, ('127.0.0.1', 5354))
            data = sock.recv(2048)
        assert data[:2] == q[:2]
        if data[3] & 15:
            return data[3] & 15, None
        return socket.inet_ntoa(data[-4:]), int.from_bytes(data[-10:-6], 'big')

    with socketserver.ThreadingTCPServer((IP, 0), Resolver) as reserve:
        reserve.daemon_threads = True
        reserve.context = primary.context
        primary.ip, reserve.ip = '192.0.2.1', '192.0.2.2'
        primary.hits, reserve.hits = Counter(), Counter()
        primary.mode, reserve.mode = 'slow', 'ready'
        threading.Thread(target=reserve.serve_forever, daemon=True).start()
        standby = f'tls://resolver.test:{reserve.server_address[1]}'
        now = int(time.time())
        state = {p: dict(url=url, phase='ready', standby_url=standby, history={
            standby: dict(at=now, successes=1, encrypted_dns_ok=True, service_tls_ok=True,
                          services={name: 'confirmed'})}) for name, p in GROUPS.items()}

        def apply():
            (folder/'hosts.dns-ai.json').write_text(json.dumps(state))
            control(folder,'POST','/ai-health')

        apply()
        # Complete the initial probe before priming the one-second cache entry.
        # Otherwise a refresh can land between a client reply and its assertions.
        time.sleep(3)
        loaded = control(folder,'GET','/ai-profiles')['statistics']
        for p in GROUPS.values():
            assert loaded[str(p)]['available'] == [standby], loaded
        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as clients:
            answers = list(clients.map(lambda i: request('join.chatgpt.test', i), range(20)))
        assert answers == [(primary.ip, 0)] * 20, answers
        assert sum(primary.hits.values()) == 1 and not reserve.hits, primary.hits
        joined = [r for r in control(folder,'GET','/journal') if r['domain']=='join.chatgpt.test']
        assert any(r.get('ai_note')=='coalesced' for r in joined), joined[:2]
        print('20 distinct IDs, TTL 0: one external exchange', flush=True)
        primary.mode = 'short'
        assert request('cached.chatgpt.test') == (primary.ip, 1)
        primary.mode = 'refused'
        for name in GROUPS:
            for attempt in range(4):
                result = request(f'fail{attempt}.{name}.test')
                assert result[0] == reserve.ip, (
                    name, attempt, result, control(folder,'GET','/ai-profiles'),
                    control(folder,'GET','/journal')[:4])
            print(name, 'first refusal uses reserve, repeated failures prefer standby', flush=True)
        assert sum(primary.hits.values()) == 10 and sum(reserve.hits.values()) == 16
        time.sleep(1.05)
        primary.mode = reserve.mode = 'silent'
        start = time.monotonic()
        cached = request('cached.chatgpt.test')
        assert cached == (primary.ip, 0), (cached, control(folder,'GET','/ai-profiles'),
                                            control(folder,'GET','/journal')[:2])
        assert time.monotonic()-start < 1.0
        assert request('missing.chatgpt.test')[0] == 2
        print('reserve silent: stale TTL 0, uncached SERVFAIL', flush=True)
        primary.mode = 'ready'
        # Refresh uses the next regular endpoint probe; there is no new timer.
        end = time.monotonic()+36
        key = question('cached.chatgpt.test',1)[2:]
        # Initial fill and one silent primary attempt after the silent spare.
        assert primary.hits[key] == 2, primary.hits
        while primary.hits[key] < 3 and time.monotonic() < end:
            time.sleep(.1)
        assert primary.hits[key] == 3, primary.hits
        # hits is incremented before the response is sent. Wait for the
        # refresh to be visible, not a fixed 100 ms scheduler allowance.
        end = time.monotonic()+3
        while True:
            address, ttl = request('cached.chatgpt.test')
            if address == primary.ip and ttl > 0:
                break
            assert time.monotonic() < end, (address, ttl, control(folder,'GET','/journal')[:2])
            time.sleep(.05)
        assert primary.hits[key] == 3, primary.hits
        print('scheduled refresh replaced expired answer', flush=True)
        control(folder,'POST','/cache')
        for p in state:
            state[p].update(phase='unavailable', reason='no_confirmed_endpoint', failures=2)
        apply()
        primary.mode = 'silent'
        for name in GROUPS:
            start = time.monotonic()
            assert request('uncached.'+name+'.test')[0] == 2
            assert time.monotonic()-start < 1.0
        reserve.mode = 'ready'
        for p in state:
            state[p]['history'][standby]['at'] = now-7300
        apply()
        assert request('expired.grok.test')[0] == 2
        primary.mode = 'ready'
        for p in state:
            state[p].update(phase='ready', failures=0, probe={'at':int(time.time())})
        apply()
        for name in GROUPS:
            assert request('restored.'+name+'.test')[0] == primary.ip
        print('full outage, expired standby and verified recovery passed', flush=True)
        # A service outage can be confined to just one profile on a
        # responsive server. Its first client must go straight to standby.
        state[1].update(phase='unavailable', reason='no_confirmed_endpoint', failures=2)
        state[1]['history'][standby]['at'] = int(time.time())
        apply()
        assert request('confirmed.chatgpt.test')[0] == reserve.ip
        assert not primary.hits[question('confirmed.chatgpt.test',1)[2:]]
        assert request('confirmed.claude.test')[0] == primary.ip
        assert request('ordinary.test')[0] == primary.ip
        rows = control(folder,'GET','/journal')
        stale = [r for r in rows if r.get('origin') == 'stale']
        assert len(stale) == 1 and stale[0]['domain'] == 'cached.chatgpt.test'
        for name in GROUPS:
            row = next(r for r in rows if r['domain'] == f'fail0.{name}.test')
            assert row['path']=='group' and row['upstream']==standby
            assert [attempt['server'] for attempt in row['attempts']] == [url,standby]
        print('journal, partial service failure and ordinary DNS isolation passed', flush=True)

        control(folder, 'POST', '/journal', {'enabled': False})
        state = {p: dict(url=url, phase='unavailable', reason='no_confirmed_endpoint',
                         failures=2) for p in GROUPS.values()}
        apply()
        for name in GROUPS:
            assert request('responsive.'+name+'.test')[0] == primary.ip
        assert len(control(folder,'GET','/journal')) == len(rows)
        print('service down, DNS responsive without standby: four answers', flush=True)

        with contextlib.ExitStack() as stack:
            backups = [reserve]
            for i in (3, 4):
                server = stack.enter_context(socketserver.ThreadingTCPServer((IP, 0), Resolver))
                server.context, server.daemon_threads = primary.context, True
                server.ip, server.hits = f'192.0.2.{i}', Counter()
                threading.Thread(target=server.serve_forever, daemon=True).start()
                stack.callback(server.shutdown)
                backups.append(server)
            urls = [f'tls://resolver.test:{s.server_address[1]}' for s in backups]
            for name, p in GROUPS.items():
                state[p].update(standby_urls=urls, history={u: dict(at=int(time.time()),
                    successes=1, encrypted_dns_ok=True, service_tls_ok=True,
                    services={name:'confirmed'}) for u in urls})
            apply()
            reserve.mode, backups[1].mode, backups[2].mode = 'slow', 'silent', 'silent'
            for name in GROUPS:
                start = time.monotonic()
                assert request('quarter.'+name+'.test')[0] == reserve.ip
                assert time.monotonic()-start < .85
            print('250 ms first reserve remains usable with three backups', flush=True)
            reserve.mode, backups[1].mode, backups[2].mode = 'silent', 'refused', 'ready'
            for name in GROUPS:
                domain = 'third.'+name+'.test'
                start = time.monotonic()
                assert request(domain)[0] == backups[2].ip
                assert time.monotonic()-start < .85
                key = question(domain, 1)[2:]
                assert all(s.hits[key] == 1 for s in backups) and not primary.hits[key]
            print('four groups reached third standby after timeout and REFUSED', flush=True)
            before = control(folder, 'GET', '/runtime?summary=1')['error_counts']
            for s in [primary]+backups:
                s.mode = 'silent'
            for name, p in GROUPS.items():
                start = time.monotonic()
                assert request('total.'+name+'.test')[0] == 2
                elapsed = time.monotonic()-start
                stats = control(folder,'GET','/ai-profiles')['statistics'][str(p)]
                assert stats['standby'] >= 3 and stats['transport'] and stats['refused']
                assert stats['service'] and stats['exhausted'] and stats['wake_ms']
                assert elapsed < .85, elapsed
                print('total', name, round(elapsed, 3), 'stats without logging OK', flush=True)
            after = control(folder, 'GET', '/runtime?summary=1')['error_counts']
            assert after == dict(before, dns_ai=before['dns_ai']+len(GROUPS)), (before, after)
            assert len(control(folder,'GET','/journal')) == len(rows)
            primary.mode = backups[-1].mode = 'ready'
            state = {p: dict(url=url, phase='ready', probe={'at':int(time.time())})
                     for p in GROUPS.values()}
            apply()
            domains = ['keep.'+name+'.test' for name in [*GROUPS,'ordinary']]
            for domain in domains:
                assert request(domain)[0] == primary.ip
            for name, p in GROUPS.items():
                state[p]['url'] = urls[-1]
                (folder/'hosts.dns-ai.json').write_text(json.dumps(state))
                control(folder,'POST','/ai-routes')
                end = time.monotonic()+3
                while control(folder,'GET','/ai-profiles')[str(p)] != urls[-1]:
                    assert time.monotonic() < end
                    time.sleep(.05)
                for domain in domains:
                    group = GROUPS.get(domain.split('.')[1])
                    switched = group and state[group]['url'] != url
                    assert request(domain)[0] == (backups[-1].ip if switched else primary.ip)
                    key = question(domain,1)[2:]
                    assert primary.hits[key] == 1 and backups[-1].hits[key] == int(bool(switched)), (
                        name, domain, switched, primary.hits[key], backups[-1].hits[key])
            print('all switches preserved cache of other profiles and ordinary DNS', flush=True)
            # All groups now use the same primary. Its transport pause must
            # not prevent a previously healthy group using its own backup.
            state[40].update(standby_urls=[url], history={url:dict(at=int(time.time()),
                successes=1, encrypted_dns_ok=True, service_tls_ok=True,
                services={'grok':'confirmed'})})
            apply()
            backups[-1].mode = 'silent'
            for i in range(3):
                assert request(f'pause{i}.chatgpt.test')[0] == 2
            start = time.monotonic()
            assert request('shared.grok.test')[0] == primary.ip
            assert time.monotonic()-start < .85
            assert not backups[-1].hits[question('shared.grok.test',1)[2:]]
            print('shared transport pause respected, Grok used its own standby', flush=True)
            # A single live client may recheck the primary even during a long
            # profile cooldown if no confirmed backup remains.
            backups[-1].mode = 'ready'
            time.sleep(2.1)
            assert request('return.chatgpt.test')[0] == backups[-1].ip
            assert request('next.chatgpt.test')[0] == backups[-1].ip
            print('primary recovered without standby before the scheduled probe', flush=True)
            backups[-1].mode = 'short'
            for name in GROUPS:
                assert request('stale.'+name+'.test') == (backups[-1].ip, 1)
            time.sleep(1.05)
            backups[-1].mode = 'silent'
            state = {p: dict(url=urls[-1], phase='unavailable', failures=2,
                             reason='no_confirmed_endpoint') for p in GROUPS.values()}
            apply()
            for name in GROUPS:
                domain = 'stale.'+name+'.test'
                result = request(domain)
                assert result == (backups[-1].ip, 0), (domain, result, control(folder,'GET','/ai-profiles'))
                assert not primary.hits[question(domain,1)[2:]], domain
            print('all profiles: stale TTL 0 without fallback to ordinary DNS', flush=True)


def recovery(folder, primary, url):
    """Regression cases from the 0.9.13 router trace. No external traffic."""
    primary.hits, primary.ip = Counter(), '192.0.2.1'
    primary.mode = 'short'
    primary.handshake_delay = .5
    def apply(phase, backup=None):
        state = {}
        for name, profile in GROUPS.items():
            row = dict(url=url, phase=phase, failures=2 if phase!='ready' else 0,
                       probe=dict(at=int(time.time())))
            if backup:
                row.update(standby_urls=[backup], history={backup: dict(at=int(time.time()),
                    successes=1, encrypted_dns_ok=True, service_tls_ok=True,
                    services={name:'confirmed'})})
            state[profile] = row
        (folder/'hosts.dns-ai.json').write_text(json.dumps(state))
        control(folder,'POST','/ai-health')

    def request(name):
        q = question(name+'.test', 1)
        with socket.socket(type=socket.SOCK_DGRAM) as sock:
            sock.settimeout(5)
            sock.sendto(q, ('127.0.0.1',5354))
            r = sock.recv(4096)
        assert r[:2] == q[:2]
        return (r[3]&15, socket.inet_ntoa(r[-4:]) if r[7] else None,
                int.from_bytes(r[-10:-6],'big') if r[7] else None)

    apply('ready')
    for name in GROUPS:
        for tag in ('temporary','refused','bogus','opaque'):
            assert request(tag+'.'+name) == (0, primary.ip, 1)
    apply('unavailable')
    time.sleep(13)
    for name in GROUPS:
        assert request('afteridle.'+name)[0] == 0
    print('slow TLS, all four groups reuse a session after 13 s idle', flush=True)
    primary.handshake_delay = 0
    apply('ready')
    with socketserver.ThreadingTCPServer((IP, 0), Resolver) as reserve:
        reserve.daemon_threads = True
        reserve.context, reserve.hits = primary.context, Counter()
        reserve.ip, reserve.mode = '192.0.2.2', 'ready'
        threading.Thread(target=reserve.serve_forever, daemon=True).start()
        apply('ready', f'tls://resolver.test:{reserve.server_address[1]}')
        for name in GROUPS:
            for tag in ('bogus','opaque'):
                primary.mode = tag
                assert request(tag+'.'+name)[0] == 2
                assert not reserve.hits[question(tag+'.'+name+'.test',1)[2:]]
            primary.mode = 'temporary'
            assert request('network.'+name)[1] == reserve.ip
        reserve.shutdown()
    apply('unavailable')
    for name in GROUPS:
        primary.mode = 'ready'
        assert request('clear.'+name)[0] == 0
        primary.mode = 'temporary'
        assert request('temporary.'+name) == (0, primary.ip, 0)
        primary.mode = 'refused'
        assert request('refused.'+name)[0] == 5
        primary.mode = 'silent'
        assert request('refused.'+name) == (0, primary.ip, 0)
        assert request('bogus.'+name)[0] == 2
        assert request('opaque.'+name)[0] == 2
        # A fourth failed live exchange used to consume the next five seconds.
        assert request('outage.'+name)[0] == 2
        primary.mode = 'ready'
        for i in range(80):
            assert request(f'return{i}.'+name)[1] == primary.ip
        print(name, 'temporary failure, protected refusals, 80/80 after recovery', flush=True)


def flapping(folder, primary, url):
    """Use a unique question on each step. No cache hit may mask the chosen resolver."""
    primary.hits, primary.ip, primary.mode = Counter(), '192.0.2.1', 'ready'
    with socketserver.ThreadingTCPServer((IP, 0), Resolver) as reserve:
        reserve.daemon_threads = True
        reserve.context, reserve.hits = primary.context, Counter()
        reserve.ip, reserve.mode = '192.0.2.2', 'ready'
        threading.Thread(target=reserve.serve_forever, daemon=True).start()
        spare = f'tls://resolver.test:{reserve.server_address[1]}'
        state = {p: dict(url=url, phase='ready') for p in GROUPS.values()}

        def apply():
            (folder/'hosts.dns-ai.json').write_text(json.dumps(state))
            control(folder, 'POST', '/ai-health')

        def check(name, i, mode, expected, first, second):
            primary.mode = mode
            key = question(f'q{i}.{name}.test', 1)[2:]
            code, delay = lookup(name, i, tcp=i in (2, 6))
            hits = primary.hits[key], reserve.hits[key]
            print(name, i, code, round(delay*1000), 'ms', hits, flush=True)
            assert hits == (first, second) and code == expected, (name, i, hits, code)
            # External wall time includes namespace scheduling and socket delivery.
            assert delay < .80, delay
            row = next(r for r in control(folder, 'GET', '/journal')
                       if r['domain']==f'q{i}.{name}.test')
            assert row['milliseconds'] <= 750, row

        apply()
        time.sleep(3)
        for name, profile in GROUPS.items():
            # A silent primary should cost one exchange for identical requests.
            primary.mode = 'silent'
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as clients:
                replies = list(clients.map(lambda _: lookup(name, 0), range(4)))
            worst = max(delay for _, delay in replies)
            print(name, 'joined timeout', round(worst*1000), 'ms', flush=True)
            assert all(code == 2 for code, _ in replies) and worst < .80, replies
            assert primary.hits[question(f'q0.{name}.test', 1)[2:]] == 1
            joined = [r for r in control(folder, 'GET', '/journal') if r['domain']==f'q0.{name}.test']
            assert len(joined)==4 and max(r['milliseconds'] for r in joined)<=750, joined
            assert any(r.get('ai_note')=='coalesced' for r in joined), joined
            check(name, 2, 'ready', 0, 1, 0)
            state[profile].update(standby_urls=[spare], history={spare:dict(
                at=int(time.time()), successes=1, encrypted_dns_ok=True,
                service_tls_ok=True, services={name:'confirmed'})})
            apply()
            check(name, 4, 'silent', 0, 1, 1)
            # A fresh service verdict must not erase client transport history.
            state[profile]['probe'] = dict(at=int(time.time()))
            apply()
            check(name, 6, 'ready', 0, 0, 1)
            reserve.mode = 'silent'
            check(name, 8, 'ready', 0, 1, 1)
            check(name, 10, 'silent', 2, 1, 1)
            reserve.mode = 'ready'
            # Allow the shared transport's retry pause to expire.
            time.sleep(2.1)
        reserve.shutdown()


def warm_standby(folder, primary, url, proc):
    '''Cold TLS setup exceeds a single 350 ms attempt, but fits a background job.'''
    primary.mode, primary.hits, primary.ip = 'ready', Counter(), '192.0.2.1'
    state = {p: dict(url=url, phase='ready') for p in GROUPS.values()}

    def apply():
        (folder/'hosts.dns-ai.json').write_text(json.dumps(state))
        control(folder, 'POST', '/ai-health')

    def resources():
        status = Path(f'/proc/{proc.pid}/status').read_text().splitlines()
        return [r.strip() for r in status if r.startswith(('VmRSS:', 'RssAnon:'))], len(
            list(Path(f'/proc/{proc.pid}/fd').iterdir()))

    with contextlib.ExitStack() as stack:
        backups = []
        for i in range(4):
            s = stack.enter_context(socketserver.ThreadingTCPServer((IP, 0), Resolver))
            s.daemon_threads, s.context, s.handshake_delay = True, primary.context, .55
            s.mode, s.hits, s.ip, s.sessions = 'ready', Counter(), f'192.0.2.{i+2}', []
            threading.Thread(target=s.serve_forever, daemon=True).start()
            stack.callback(s.shutdown)
            backups.append(s)
        urls = [f'https://resolver.test:{s.server_address[1]}/dns-query' if i in (0, 2)
                else f'tls://resolver.test:{s.server_address[1]}' for i, s in enumerate(backups)]

        def assign(name, profile, endpoint, age=0, verdict='confirmed'):
            state[profile].update(standby_urls=[endpoint], history={endpoint:dict(
                at=int(time.time())-age, successes=1, encrypted_dns_ok=True,
                service_tls_ok=True, services={name:verdict})})

        assign('chatgpt', 1, urls[0], age=7300)
        assign('claude', 2, urls[1], verdict='browser_check')
        apply()
        time.sleep(3)
        assert not any(s.sessions for s in backups)
        initial = resources()
        print('expired and unconfirmed skipped', initial, flush=True)
        for (name, profile), endpoint in zip(GROUPS.items(), urls):
            assign(name, profile, endpoint)
        apply()
        time.sleep(6)
        print('prepared', [len(s.sessions) for s in backups], resources(), flush=True)
        assert not control(folder, 'GET', '/journal')
        results = []
        for i, (name, reserve) in enumerate(zip(GROUPS, backups)):
            primary.mode = 'silent'
            code, delay = lookup(name, 100, tcp=bool(i%2))
            row = next(r for r in control(folder, 'GET', '/journal') if r['domain']==f'q100.{name}.test')
            print(name, code, round(delay*1000), row['upstream'], row['answers'], flush=True)
            assert [a['server'] for a in row['attempts']] == [url, urls[i]], row
            results.append(code==0 and reserve.ip in row['answers'] and row['milliseconds']<=750)
            primary.mode = 'ready'
            assert lookup(name, 102)[0]==0
        assert all(results), results
        for s in backups:
            assert len(s.sessions)==2 and s.sessions[0]==s.sessions[1], s.sessions
        # A single common address must not trigger four new connections.
        for name, profile in GROUPS.items():
            assign(name, profile, urls[0])
        apply()
        time.sleep(1.5)
        assert len(backups[0].sessions)==2
        print('shared standby retained', resources(), flush=True)
        for row in state.values():
            row.update(standby_urls=[], history={})
        apply()
        time.sleep(1.5)
        final = resources()
        print('standbys removed', final, flush=True)
        assert final[1] <= initial[1], (initial, final)

        # Remove a standby during TLS. A late reply must not repopulate its slot.
        spare = backups[0]
        spare.started = threading.Event()
        spare.handshake_delay = 1.0
        assign('chatgpt', 1, urls[0])
        apply()
        assert spare.started.wait(6)
        state[1].update(standby_urls=[], history={})
        apply()
        for i in range(12):
            assert lookup('claude', i*2)[0] == 0
        time.sleep(2.5)
        assert len(spare.sessions) == 3
        assert resources()[1] <= initial[1] + 1  # allow a scheduled primary probe
        print('withdrawn during TLS, ordinary lookups passed', flush=True)

        # An unresponsive standby must not hold shutdown for the four-second probe budget.
        spare.started.clear()
        spare.handshake_delay = 6
        assign('chatgpt', 1, urls[0])
        apply()
        assert spare.started.wait(6)
        start = time.monotonic()
        proc.terminate()
        assert proc.wait(timeout=2) == 0
        print('shutdown during TLS', round(time.monotonic()-start, 3), flush=True)


def ptr_proxy(folder, server):
    server.reverse = 0
    relay = Path(sys.argv[sys.argv.index('--ptr-proxy')+1]).resolve()
    proc = subprocess.Popen([relay, '--loopback'], cwd=folder)
    try:
        for _ in range(100):
            try:
                sock = socket.create_connection(('127.0.0.1', 8853), timeout=3)
                break
            except ConnectionRefusedError:
                time.sleep(.05)
        else:
            raise AssertionError('DoT did not start')
        ctx = ssl.create_default_context(cafile=str(folder/'test.pem'))
        with ctx.wrap_socket(sock, server_hostname='sdm-dot.home.arpa') as conn, conn.makefile('rb') as stream:
            for i in range(3):
                name = '10.2.0.192.in-addr.arpa'
                q = question(name.upper() if i == 1 else name, 12)[12:]
                options = struct.pack('!HHHHQHH', 3, 0, 10, 8, i+1, 12, 8*i)+bytes(8*i)
                opt = b'\0'+struct.pack('!HHIH', 41, 1232+i, 0x8000, len(options))+options
                wire = struct.pack('!6H', 100+i, 0x0120, 1, 0, 0, 1)+q+opt
                start = time.monotonic()
                conn.sendall(len(wire).to_bytes(2, 'big')+wire)
                data = stream.read(int.from_bytes(stream.read(2), 'big'))
                elapsed = time.monotonic()-start
                assert data[:12] == struct.pack('!6H', 100+i, 0x8182, 1, 0, 0, 1), data
                assert data[12:-11] == q and data[-2:] == b'\0\0'
                print('PTR via DoT', i, round(elapsed*1000, 2), 'ms, exchanges', server.reverse, flush=True)
                assert server.reverse == (2 if i == 2 else 1)
                if i == 1:
                    assert elapsed < .5
                    time.sleep(5.1)
        rows = [r for r in control(folder, 'GET', '/journal') if r['type']=='PTR']
        assert [r['path'] for r in rows] == ['upstream', 'cache', 'upstream'], rows
        assert rows[1]['origin']=='ptr_failure' and not rows[1].get('attempts')
        assert rows[0]['ptr_cache']==rows[2]['ptr_cache']=='stored'
        assert all(r['ptr_flags']==0x0120 and r['ptr_edns_flags']==0x8000 for r in rows)
        assert all(r['ptr_option_codes']=='3,10,12' for r in rows)
        assert [r['ptr_options_bytes'] for r in rows] == [36,28,20]
        # A proxy can add TCP keepalive to the retry while the first
        # exchange is still pending. Both requests are padded to 128 bytes.
        server.ptr_started, server.ptr_gate = threading.Event(), threading.Event()
        baseline = server.reverse
        def packet(ident, keepalive, subnet=1):
            name = '168.168.228.185.in-addr.arpa'
            q = question(name.upper() if keepalive else name, 12)[12:]
            options = struct.pack('!HHHBB4B', 8, 8, 1, 32, 0, 192, 0, 2, subnet)
            if keepalive:
                options += struct.pack('!HH', 11, 0)
            padding = 128-12-len(q)-11-len(options)-4
            options += struct.pack('!HH', 12, padding)+bytes(padding)
            opt = b'\0'+struct.pack('!HHIH', 41, 1232, 0, len(options))+options
            wire = struct.pack('!6H', ident, 256, 1, 0, 0, 1)+q+opt
            return len(wire).to_bytes(2, 'big')+wire, q
        with ctx.wrap_socket(socket.create_connection(('127.0.0.1',8853), timeout=3),
                             server_hostname='sdm-dot.home.arpa') as conn, conn.makefile('rb') as stream:
            requests = {i: packet(i, i%2, 2 if i==203 else 1) for i in range(200,204)}
            def receive(ids, mode='failure'):
                pending = set(ids)
                while pending:
                    data = stream.read(int.from_bytes(stream.read(2), 'big'))
                    ident = int.from_bytes(data[:2], 'big')
                    pending.remove(ident)
                    flags = b'\x81\x80' if mode=='nodata' else b'\x81\x82'
                    extra = 17 if mode=='bogus' else 11
                    assert data[2:4] == flags and data[12:-extra] == requests[ident][1], data
                    if mode=='bogus':
                        assert data[-6:] == struct.pack('!HHH', 15, 2, 6)
            conn.sendall(requests[200][0])
            assert server.ptr_started.wait(1)
            conn.sendall(requests[201][0])
            time.sleep(.25)
            server.ptr_gate.set()
            receive([200,201])
            conn.sendall(requests[202][0])
            receive([202])
            rows = [r for r in control(folder, 'GET', '/journal') if r['domain'].startswith('168.')]
            print('PTR overlap, exchanges',server.reverse-baseline,
                  [(r.get('ptr_cache'),r.get('origin'),r.get('ptr_option_codes')) for r in rows],flush=True)
            assert server.reverse == baseline+1 and len(rows)==3
            assert sum(r.get('origin')=='ptr_failure' and not r.get('attempts') for r in rows)==2
            conn.sendall(requests[203][0])
            receive([203])
            assert server.reverse == baseline+2, 'another ECS subnet reused the failure'
            # Different wire questions must never inherit the owner's
            # ordinary answer or a protected EDE response.
            for subnet,mode in ((3,'bogus'),(4,'nodata')):
                server.ptr_mode = mode
                server.ptr_started.clear()
                server.ptr_gate.clear()
                baseline = server.reverse
                requests = {i: packet(i, i%2, subnet) for i in (204,205)}
                conn.sendall(requests[204][0])
                assert server.ptr_started.wait(1)
                conn.sendall(requests[205][0])
                time.sleep(.1)
                server.ptr_gate.set()
                receive([204,205],mode)
                assert server.reverse == baseline+2, mode
                print('PTR variants',mode,'independent replies',flush=True)
    finally:
        proc.terminate()
        proc.wait(timeout=5)


def priority(folder, server):
    server.hits, server.gate = Counter(), threading.Event()

    def ask(name, kind, ident, tcp):
        packet = ident.to_bytes(2, 'big') + question(name, kind)[2:]
        start = time.monotonic()
        with socket.socket(type=socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM) as sock:
            sock.settimeout(6)
            sock.connect(('127.0.0.1', 5354))
            if tcp:
                sock.sendall(len(packet).to_bytes(2, 'big') + packet)
                with sock.makefile('rb') as f:
                    data = f.read(int.from_bytes(f.read(2), 'big'))
            else:
                sock.send(packet)
                data = sock.recv(2048)
        assert data[:2] == packet[:2] and data[12:len(packet)] == packet[12:], (name, ident, data)
        if kind == 1 and not name.startswith('delay.'):
            assert data.endswith(socket.inet_aton(IP)), (name, data)
        return data[3] & 15, round(1000*(time.monotonic()-start), 1)

    assert ask('cached.test', 1, 0, False)[0] == 0
    names = [f'{i}.2.0.192.in-addr.arpa' for i in range(1, 7)]
    with concurrent.futures.ThreadPoolExecutor(32) as pool:
        try:
            pending = [pool.submit(ask, name, 12, 10*i+j, bool(j%2))
                       for i, name in enumerate(names) for j in range(3)]
            end = time.monotonic() + 1
            while True:
                active = sum(server.hits[question(n, 12)[2:]] for n in names)
                if active >= 2 or time.monotonic() >= end:
                    break
                time.sleep(.005)
            print('PTR upstream requests while stalled:', active, flush=True)
            assert active == 2, active
            # Fill the third normal slot. The duplicate has a different ID and transport.
            general = [pool.submit(ask, 'hold.test', 1, 600+i, bool(i)) for i in range(2)]
            for _ in range(100):
                if server.hits[question('hold.test', 1)[2:]]:
                    break
                time.sleep(.005)
            assert server.hits[question('hold.test', 1)[2:]] == 1
            # Also leave a partially read frame on a persistent TCP connection.
            stream = socket.create_connection(('127.0.0.1', 5354), timeout=1)
            stream.sendall(b'\x00')
            fast = [pool.submit(ask, 'cached.test', 1, 700+i, bool(i)) for i in range(2)]
            fast += [pool.submit(ask, 'live.'+name+'.test', 1, 710+i, bool(i%2))
                     for i, name in enumerate(GROUPS)]
            timings = [f.result(timeout=1) for f in fast]
            print('cache UDP/TCP, four AI groups (rcode, ms):', timings, flush=True)
            assert all(code == 0 and ms < 750 for code, ms in timings)
            assert server.hits[question('cached.test', 1)[2:]] == 1
            assert not any(f.done() for f in pending + general)
            with stream, stream.makefile('rb') as f:
                # Fragment the header, then alternate cache hits and worker replies.
                for i, name in enumerate(['cached.test', 'fresh.grok.test', 'cached.test']):
                    q = (800+i).to_bytes(2, 'big') + question(name, 1)[2:]
                    stream.sendall((len(q).to_bytes(2, 'big')+q)[1 if i == 0 else 0:])
                    try:
                        data = f.read(int.from_bytes(f.read(2), 'big'))
                    except TimeoutError as err:
                        raise AssertionError((i, name, server.hits[q[2:]])) from err
                    assert data[:2] == q[:2] and data.endswith(socket.inet_aton(IP)), (i, data)
            code, ms = ask('delay.chatgpt.test', 1, 720, True)
            print('silent AI:', code, ms, flush=True)
            assert code == 2 and ms <= 750, (code, ms)
            assert sum(server.hits[question(n, 12)[2:]] for n in names) == 2
            assert not any(f.done() for f in pending + general)
        finally:
            server.gate.set()
        assert all(f.result()[0] == 0 for f in pending+general)
        assert server.hits[question('hold.test', 1)[2:]] == 1
        assert server.hits[question('cached.test', 1)[2:]] == 1
        # TTL zero must not create a new cache entry after the owner has finished.
        assert ask('hold.test', 1, 900, True)[0] == 0
        assert server.hits[question('hold.test', 1)[2:]] == 2
        counts = [server.hits[question(n, 12)[2:]] for n in names]
        print('18 PTR, upstream requests per name:', counts, flush=True)
        assert counts == [1]*len(names)

        # This time the two active reverse lookups never reply. The rest
        # must include queue time in their budget, even with TCP duplicates.
        server.gate.clear()
        try:
            stalled = [pool.submit(ask, n, 12, 1000+3*i+j, bool(j%2))
                       for i, n in enumerate(names) for j in range(3)]
            results = [f.result(timeout=3) for f in stalled]
            print('silent PTR, worst including queue (ms):', max(ms for _, ms in results), flush=True)
            assert all(code == 2 and ms < 1600 for code, ms in results), results
            summary = control(folder, 'GET', '/runtime?summary=1')
            assert summary['error_counts'] == {'dns_ai': 1, 'ptr': len(stalled), 'other': 0}, summary['error_counts']
            assert summary['errors'] == len(stalled)+1
            assert ask('cached.test', 1, 1200, True)[0] == 0
            assert server.hits[question('cached.test', 1)[2:]] == 1
        finally:
            server.gate.set()


def tls_errors(folder, log):
    end = time.monotonic() + 8
    while True:
        rows = control(folder, 'GET', '/runtime')['upstreams']
        if len(rows) == 3 and all(r.get('last_probe_tls_error') for r in rows):
            break
        assert time.monotonic() < end, rows
        time.sleep(.1)
    assert {r['pool'] for r in rows} == {'primary', 'reserve', 'group'}
    lines = log.read_text()
    assert 'private-path' not in lines and 'private-query' not in lines, lines
    for row in rows:
        msg = row['last_probe_tls_error']
        assert row['probe_tls_failed'] and row['last_probe_tls_at']
        assert row['last_error'] == msg and msg in lines
        assert 'SSL_connect' in msg and 'error:' in msg and 'X509=62' in msg, msg
        assert 'probe '+row['pool']+'[' in lines
        print(row['pool'], msg, flush=True)
    event = control(folder, 'POST', '/explain', {'domain':'example.com', 'type':'A'})
    assert event['attempts'] and all('X509=62' in a['error'] for a in event['attempts']), event
    assert not control(folder, 'GET', '/journal'), 'background probes entered client log'


def run(binary, folder):
    cert, key = folder/'cert.pem', folder/'key.pem'
    mismatch = '--tls-errors' in sys.argv
    cn = 'wrong.test' if mismatch else 'resolver.test'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-subj', '/CN='+cn, '-addext', 'subjectAltName=DNS:'+cn,
                    '-out', cert, '-keyout', key], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    with socketserver.UDPServer(('127.0.0.1', 0), Bootstrap) as bootstrap, socketserver.ThreadingTCPServer((IP, 0), Resolver) as tls:
        tls.daemon_threads = True
        tls.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.context.load_cert_chain(cert, key)
        for server in (bootstrap, tls):
            threading.Thread(target=server.serve_forever, daemon=True).start()
        url = f'tls://resolver.test:{tls.server_address[1]}'
        hosts = folder/'hosts'
        hosts.write_text('# smartdns-disable-local\n' + ''.join(
            f'# smartdns-group *.{name}.test {name}\n# smartdns-group-ai {name} {profile}\n'
            for name, profile in GROUPS.items()))
        (folder/'hosts.dns-ai.json').write_text(json.dumps({p: {'url': url} for p in GROUPS.values()}))
        config = folder/'dns.conf'
        if any(m in sys.argv for m in ('--resilience', '--flapping', '--warm', '--ptr-proxy')):
            (folder/'config.json').write_text('{"query_log_enabled":true}')
        config.write_text(f'listen 127.0.0.1:5354\nhosts {hosts}\nbootstrap 127.0.0.1:{bootstrap.server_address[1]}\nca_file {cert}\nupstream {url}\n')
        if mismatch:
            with config.open('a') as f:
                f.write(f'fallback https://resolver.test:{tls.server_address[1]}/private-path?private-query\n')
            (folder/'config.json').write_text('{"query_log_enabled":false}')
        log = folder/'dns.log'
        with contextlib.ExitStack() as stack:
            stderr = stack.enter_context(log.open('w')) if mismatch else None
            proc = subprocess.Popen([binary, '-c', config], stderr=stderr)
        try:
            for _ in range(100):
                if (folder/'dns.conf.sock').exists(): break
                time.sleep(.05)
            if mismatch:
                return tls_errors(folder, log)
            if '--ptr-proxy' in sys.argv:
                return ptr_proxy(folder, tls)
            if '--priority' in sys.argv:
                return priority(folder, tls)
            if '--warm' in sys.argv:
                return warm_standby(folder, tls, url, proc)
            if '--flapping' in sys.argv:
                return flapping(folder, tls, url)
            if '--recovery' in sys.argv:
                return recovery(folder, tls, url)
            if '--resilience' in sys.argv:
                return resilience(folder, tls, url)
            for name in GROUPS:
                assert lookup(name, 0)[0] == 0
            time.sleep(3)  # let the initial health probes finish
            partial_outage(folder, url)
            silent.set()
            for group in ('chatgpt', 'claude'):
                code, elapsed = lookup(group, 1)
                print('detect', group, code, round(elapsed, 3), flush=True)
                assert code == 2 and elapsed < .8, elapsed
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as clients:
                results = list(clients.map(lambda i: lookup(list(GROUPS)[i%4], i+2, i%3==0), range(24)))
            worst = max(elapsed for _, elapsed in results)
            print('shared outage: 24 mixed UDP/TCP requests, maximum seconds:', round(worst, 3), flush=True)
            assert all(code == 2 for code, _ in results) and worst < .80
            silent.clear()
            slow.set()  # only a full-budget background check can restore this route
            assert slow_reply.wait(40), 'background probe lost its long budget'
            slow.clear()  # clients never get the background deadline
            end = time.monotonic() + 12
            while time.monotonic() < end:
                if lookup('gemini', 100)[0] == 0: break
                time.sleep(0.7)
            else: raise AssertionError('slow healthy route never recovered')
            for name in GROUPS:
                assert lookup(name, 102, True)[0] == 0
            print('all four routes restored by background probe', flush=True)
        finally:
            proc.terminate()
            proc.wait(timeout=10)


if __name__ == '__main__':
    if {name for _, name in socket.if_nameindex()} != {'lo'} or os.path.samefile('/proc/self/ns/net', '/proc/1/ns/net'):
        sys.exit('Run in an isolated network namespace with only loopback')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    subprocess.run(['ip', 'address', 'add', IP+'/32', 'dev', 'lo'], check=True)
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(sys.argv[1]).resolve(), Path(tmp))
