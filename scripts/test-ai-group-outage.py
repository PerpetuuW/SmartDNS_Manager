#!/usr/bin/env python3
"""Exercise all four AI routes with an isolated, intermittently silent DoT server.
Run on Linux: unshare -n python3 scripts/test-ai-group-outage.py PATH_TO_BINARY
Repeat with --resilience for four DoT endpoints, stale answers and coalescing.
Use --recovery for slow handshakes, temporary and protected DNS failures.
Use --three-spares for a silent primary and two silent reserves before a delayed reply.
Use --flapping for alternating timeouts and successes on a ready route.
Use --warm for first failover with four slow TLS handshakes.
Use --idle or --idle-fast to compare expensive and cheap first DNS exchanges.
Use --burst-gaps for shared replies across idle periods, --manual-tls for DoT/DoH timing.
Use --priority for a burst of stalled reverse lookups with live cache and AI clients.
Use --mixed-ptr --openrouter for a mixed PTR/A/AAAA/DNS-AI burst and per-class p95.
Use --queue for AI requests with all workers busy, including a split TCP frame.
Use --ptr-proxy PATH_TO_TEST_DOT_RELAY to repeat an EDNS PTR through the local DoT relay.
Use --alpn to verify DoT protocol negotiation.
Use --tls-errors to check the probe log, runtime and manual DNS diagnostics.
"""
import concurrent.futures
from collections import Counter
import contextlib
import json
import os
from pathlib import Path
import re
import socket
import socketserver
import ssl
import statistics
import struct
import subprocess
import sys
import tempfile
import threading
import time

# The AI transport requires a public address. This namespace has only loopback.
LIMIT = int(os.environ.get('SDM_TEST_AI_MS', '1500'))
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
        if hasattr(self.server, 'accepted_at'):
            self.server.accepted_at[self.client_address] = time.monotonic()
        if getattr(self.server, 'handshake_delay', 0):
            if hasattr(self.server, 'started'):
                self.server.started.set()
            time.sleep(self.server.handshake_delay)
        with contextlib.suppress(OSError), self.server.context.wrap_socket(self.request, server_side=True) as conn:
            if hasattr(self.server, 'alpn'):
                self.server.alpn.append(conn.selected_alpn_protocol())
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
                    if getattr(self.server, 'mixed', False):
                        kind = int.from_bytes(q[-4:-2], 'big')
                        payload = {1: socket.inet_aton(IP), 28: socket.inet_pton(socket.AF_INET6, '2001:db8::1'),
                                   12: b'\x03ptr\x04test\0'}[kind]
                        time.sleep(.220 if kind == 12 else .015)
                        rr = struct.pack('!HHHIH', 0xc00c, kind, 1, 0, len(payload)) + payload
                        data = q[:2] + struct.pack('!5H', 0x8180, 1, 1, 0, 0) + q[12:] + rr
                        conn.sendall(len(data).to_bytes(2, 'big') + data)
                        continue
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
                        # Ordinary A/AAAA sends AD upstream. Count by client question, without ID or AD.
                        self.server.hits[q[2:3]+bytes([q[3]&~0x20])+q[4:]] += 1
                        if q[-4:-2] == b'\x00\x0c' or b'\x04hold' in q:
                            self.server.gate.wait(5)
                        elif b'\x06cached' in q:
                            data = reply(q)[:-10] + struct.pack('!IH', 60, 4) + socket.inet_aton(IP)
                            conn.sendall(len(data).to_bytes(2, 'big') + data)
                            continue
                        elif b'\x05delay' in q:
                            continue
                    if hasattr(self.server, 'accepted_at') and q[13:14] == b'q' and b'\x04test\x00' in q[12:]:
                        query_id = int(q[14:13+q[12]])
                        self.server.connection_for[query_id] = self.client_address
                    if hasattr(self.server,'reply_delay'):
                        time.sleep(self.server.reply_delay)
                    if hasattr(self.server, 'sessions'):
                        self.server.sessions.append(self.client_address)
                        if getattr(self.server, 'first_delay', 0) and self.server.sessions.count(self.client_address)==1:
                            time.sleep(self.server.first_delay)
                    if hasattr(self.server, 'mode') and b'\x04test\x00' in q:
                        # Ordinary A/AAAA sends AD upstream. Count by client question, without ID or AD.
                        self.server.hits[q[2:3]+bytes([q[3]&~0x20])+q[4:]] += 1
                        mode = self.server.mode
                        if mode == 'silent':
                            continue
                        if mode == 'burst':
                            time.sleep(.205)
                        if mode == 'late-bogus':
                            time.sleep(.30)
                            mode = 'bogus'
                        if mode in ('temporary', 'bogus', 'opaque'):
                            # SERVFAIL with EDE Network Error, DNSSEC Bogus, or no EDE.
                            code = 23 if mode == 'temporary' else 6
                            opt = b'' if mode == 'opaque' else b'\0'+struct.pack(
                                '!HHIHHHH', 41, 1232, 0, 6, 15, 2, code)
                            data = q[:2]+struct.pack('!5H', 0x8182, 1, 0, 0, bool(opt))+q[12:]+opt
                        elif mode == 'notimp':
                            data = q[:2] + struct.pack('!5H', 0x8184, 1, 0, 0, 0) + q[12:]
                        elif mode == 'formerr':
                            data = q[:2] + struct.pack('!5H', 0x8181, 1, 0, 0, 0) + q[12:]
                        elif mode == 'refused':
                            data = q[:2] + struct.pack('!5H', 0x8185, 1, 0, 0, 0) + q[12:]
                        else:
                            if mode == 'slow':
                                time.sleep(.25)
                            elif mode == 'delayed':
                                time.sleep(.100)
                            ttl = 0 if mode == 'slow' else 1 if mode == 'short' else 60
                            data = reply(q)
                            if q[-4:-2]==b'\x00\x01':
                                data = data[:-10] + struct.pack('!IH', ttl, 4) + socket.inet_aton(self.server.ip)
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


def lookup(group, i, tcp=False, ident=123):
    q = ident.to_bytes(2, 'big') + question(f'q{i}.{group}.test', 28 if i % 2 else 1)[2:]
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
    assert data[:2] == q[:2]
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
                assert code == 2 and elapsed < LIMIT/1000
                # The same resolver replies successfully for another AI service.
                ok, delay = lookup(names[(i+1) % len(names)], 400+i*10+n)
                assert ok == 0 and delay < LIMIT/1000, (ok, delay)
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
        assert sum(primary.hits.values()) == 1 and sum(reserve.hits.values()) <= 1, primary.hits
        joined = [r for r in control(folder,'GET','/journal') if r['domain']=='join.chatgpt.test']
        assert any(r.get('ai_note')=='coalesced' for r in joined), joined[:2]
        reserve.hits.clear()
        print('20 distinct IDs, TTL 0: one owner, at most one hedge', flush=True)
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
        assert sum(primary.hits.values()) == 2 + 2*len(GROUPS) and sum(reserve.hits.values()) == 4*len(GROUPS)
        time.sleep(1.05)
        primary.mode = reserve.mode = 'silent'
        start = time.monotonic()
        cached = request('cached.chatgpt.test')
        assert cached == (primary.ip, 0), (cached, control(folder,'GET','/ai-profiles'),
                                            control(folder,'GET','/journal')[:2])
        assert time.monotonic()-start < LIMIT/1000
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
            assert time.monotonic()-start < LIMIT/1000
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
                assert time.monotonic()-start < LIMIT/1000
            print('250 ms first reserve remains usable with three backups', flush=True)
            reserve.mode, backups[1].mode, backups[2].mode = 'silent', 'refused', 'ready'
            for name in GROUPS:
                domain = 'third.'+name+'.test'
                start = time.monotonic()
                assert request(domain)[0] == backups[2].ip
                assert time.monotonic()-start < LIMIT/1000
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
                assert elapsed < LIMIT/1000, elapsed
                print('total', name, round(elapsed, 3), 'stats without logging OK', flush=True)
            report = control(folder, 'GET', '/runtime?summary=1')
            after = report['error_counts']
            assert sum(report['dns_ai_errors'].values()) == after['dns_ai'], report['dns_ai_errors']
            assert report['dns_ai_errors']['attempted'] >= len(GROUPS)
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
            assert time.monotonic()-start < LIMIT/1000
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

    def request(name, recursive=True):
        q = question(name+'.test', 1)
        if not recursive:
            q = q[:2] + b'\0' + q[3:]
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
        primary.mode = 'notimp'
        assert request('norecurse.chatgpt', recursive=False)[0] == 4
        for name in GROUPS:
            result = request('unsupported.'+name)
            assert result[1] == reserve.ip, (name, result)
            assert primary.hits[question('unsupported.'+name+'.test',1)[2:]]
        for name in GROUPS:
            for tag in ('bogus','opaque'):
                primary.mode = tag
                assert request(tag+'.'+name)[0] == 2
                assert not reserve.hits[question(tag+'.'+name+'.test',1)[2:]]
            primary.mode = 'temporary'
            assert request('network.'+name)[1] == reserve.ip
            primary.mode = 'formerr'
            assert request('format.'+name)[1] == reserve.ip
            assert primary.hits[question('format.'+name+'.test',1)[2:]]
        print('all four groups: FORMERR uses standby, protected SERVFAIL stays local', flush=True)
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

    # One live retry owns the paused profile. Its duplicate should get the
    # same TTL-zero answer, while another name can use its own last good IP.
    primary.mode='short'
    assert request('last.chatgpt')==(0,primary.ip,1)
    primary.mode='silent'
    for i in range(3):
        assert request(f'lost{i}.chatgpt')[0]==2
    stats=control(folder,'GET','/ai-profiles')['statistics']['1']
    assert stats['pause_seconds'] and not stats['available'],stats
    primary.mode='slow'
    key=question('owner.chatgpt.test',1)[2:]
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as clients:
        owner=clients.submit(request,'owner.chatgpt')
        end=time.monotonic()+1
        while not primary.hits[key] and time.monotonic()<end:
            time.sleep(.005)
        assert primary.hits[key]==1
        duplicate=clients.submit(request,'owner.chatgpt')
        assert request('last.chatgpt')==(0,primary.ip,0)
        assert not owner.done()
        assert duplicate.result()==owner.result()==(0,primary.ip,0)
        assert primary.hits[key]==primary.hits[question('last.chatgpt.test',1)[2:]]==1
    print('one recovery exchange, TTL 0 shared, stale address served before recovery',flush=True)


def queue_deadline(folder, primary):
    """Keep normal workers busy, then interleave retries and fresh AI traffic."""
    primary.hits, primary.mode = Counter(), 'silent'
    # Saturate the expanded pool, leaving the reserved AI slot.
    with concurrent.futures.ThreadPoolExecutor(max_workers=40) as clients:
        ordinary = [clients.submit(lookup, 'ordinary', i) for i in range(11)]
        end = time.monotonic() + 1
        while sum(primary.hits.values()) < 11 and time.monotonic() < end:
            time.sleep(.005)
        assert sum(primary.hits.values()) == 11, primary.hits
        # A partial frame starts its clock first but enters the queue last.
        # This client must finish before the only AI worker exits the later I/O.
        with socket.create_connection(('127.0.0.1',5354),timeout=2) as sock:
            packet=question('split.chatgpt.test',1)
            started=time.monotonic()
            sock.sendall(len(packet).to_bytes(2,'big'))
            time.sleep(.20)
            first = [clients.submit(lookup, name, 12, tcp)
                     for name in GROUPS for tcp in (False, True)]
            time.sleep(.05)
            sock.sendall(packet)
            time.sleep(.23)
            second = [clients.submit(lookup, name, 20+i, bool(i%2))
                      for name in GROUPS for i in range(4)]
            with sock.makefile('rb') as f:
                data=f.read(int.from_bytes(f.read(2),'big'))
            elapsed=time.monotonic()-started
            print('split TCP ms:',round(elapsed*1000,1),flush=True)
            assert data[:2]==packet[:2] and data[3]&15==2 and elapsed<=LIMIT/1000, elapsed
        times = [f.result() for f in first+second]
        rows = [r for r in control(folder, 'GET', '/journal') if r.get('dns_ai')]
        assert len(rows)==len(times)+1, (len(rows), times)
        split=next(r for r in rows if r['domain']=='split.chatgpt.test')
        assert split['ai_note']=='queue_timeout' and LIMIT-450<split['queue_ms']<LIMIT-150, split
        assert not primary.hits[packet[2:]]
        stats=control(folder,'GET','/ai-profiles')['statistics'][str(GROUPS['chatgpt'])]
        assert stats['queue_expired']>=1, stats
        report=control(folder,'GET','/runtime?summary=1')
        causes=report['dns_ai_errors']
        assert causes['queued'] and causes['attempted'] and sum(causes.values())==report['error_counts']['dns_ai'], causes
        print('client errors', causes, flush=True)
        assert all(code==2 and delay<=LIMIT/1000 for code,delay in times), times
        assert max(r['milliseconds'] for r in rows)<= LIMIT, rows
        assert all(any(r['group']==name for r in rows) for name in GROUPS)
        assert any(r.get('queue_ms',0)>500 for r in rows)
        print('queued AI UDP/TCP, wall max ms:',round(max(t for _,t in times)*1000,1),
              'queue max ms:',max(r['queue_ms'] for r in rows),flush=True)
        for f in ordinary:
            f.result()


def budget_burst(folder, primary, url):
    # One ready socket, three cold connections, two clients per wire question.
    with socketserver.ThreadingTCPServer((IP, 0), Resolver) as reserve:
        reserve.daemon_threads = True
        reserve.context, reserve.hits = primary.context, Counter()
        reserve.ip, reserve.mode, reserve.handshake_delay = '192.0.2.2', 'burst', .315
        primary.mode, primary.hits = 'silent', Counter()
        threading.Thread(target=reserve.serve_forever, daemon=True).start()
        spare = f'tls://resolver.test:{reserve.server_address[1]}'
        state = {p: dict(url=url, phase='ready', standby_urls=[spare], history={
            spare:dict(at=int(time.time()), successes=1, encrypted_dns_ok=True,
                       service_tls_ok=True, services={name:'confirmed'})})
                 for name,p in GROUPS.items()}
        (folder/'hosts.dns-ai.json').write_text(json.dumps(state))
        control(folder,'POST','/ai-health')
        time.sleep(3)
        gate=threading.Barrier(8)
        def client(i):
            gate.wait()
            return lookup('chatgpt', i//2+10, bool(i%2))
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as clients:
            replies=list(clients.map(client,range(8)))
        rows=[r for r in control(folder,'GET','/journal') if r.get('dns_ai')]
        owners=[r for r in rows if r['attempts']]
        print('budget',LIMIT,'success',sum(rc==0 for rc,_ in replies),'of 8, ms',
              sorted(round(t*1000) for _,t in replies),'attempts',
              [[a['milliseconds'] for a in r['attempts']] for r in owners],flush=True)
        assert len(rows)==8 and len(owners)==4 and sum(primary.hits.values())==4, rows
        assert max(t for _,t in replies)<=LIMIT/1000
        assert all(len(r['attempts'])==2 for r in owners)
        if LIMIT==1500:
            assert all(rc==0 for rc,_ in replies)
            assert all(r['milliseconds'] < sum(a['milliseconds'] for a in r['attempts']) for r in owners)
        else:
            assert any(a.get('budget_limited') for r in owners for a in r['attempts'])
        reserve.mode='ready'
        primary.mode='late-bogus'
        time.sleep(2.1)
        assert lookup('claude',42)[0]==2, 'protected SERVFAIL bypassed'


def three_spares(folder, primary, url):
    """Grok incident: primary and first two standbys consume their entire slots."""
    with contextlib.ExitStack() as stack:
        urls = []
        for i in range(3):
            s = stack.enter_context(socketserver.ThreadingTCPServer((IP, 0), Resolver))
            s.daemon_threads, s.context, s.hits = True, primary.context, Counter()
            s.mode, s.ip = 'silent' if i < 2 else 'delayed', f'192.0.2.{i+2}'
            threading.Thread(target=s.serve_forever, daemon=True).start()
            stack.callback(s.shutdown)
            urls.append(f'tls://resolver.test:{s.server_address[1]}')
        primary.mode, primary.hits = 'silent', Counter()
        state = {p: dict(url=url, phase='ready', standby_urls=urls, history={
            u: dict(at=int(time.time()), successes=1, encrypted_dns_ok=True,
                    service_tls_ok=True, services={name:'confirmed'}) for u in urls})
            for name, p in GROUPS.items()}
        (folder/'hosts.dns-ai.json').write_text(json.dumps(state))
        control(folder, 'POST', '/ai-health')
        time.sleep(3)
        for name in ('grok', 'chatgpt', 'claude', 'gemini'):
            code, _ = lookup(name, 2, tcp=name in ('chatgpt', 'gemini'))
            row = next(r for r in control(folder, 'GET', '/journal')
                       if r['domain']==f'q2.{name}.test')
            attempts = row['attempts']
            print(name, [x['milliseconds'] for x in attempts], row['milliseconds'], row['rcode'], flush=True)
            path=[x['server'] for x in attempts]
            assert path[0]==url and path[-1]==urls[-1] and len(set(path))==len(path), attempts
            if name=='grok':
                assert path==[url]+urls, attempts
            assert all(x.get('failure')=='timeout' for x in attempts[:-1]), attempts
            assert code==0 and attempts[-1]['state']=='success' and row['milliseconds']<= LIMIT
            time.sleep(2.1)  # let shared endpoint backoff expire between groups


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
            assert delay < LIMIT/1000, delay
            row = next(r for r in control(folder, 'GET', '/journal')
                       if r['domain']==f'q{i}.{name}.test')
            assert row['milliseconds'] <= LIMIT, row

        apply()
        time.sleep(3)
        for name, profile in GROUPS.items():
            # A silent primary should cost one exchange for identical requests.
            primary.mode = 'silent'
            with concurrent.futures.ThreadPoolExecutor(max_workers=4) as clients:
                replies = list(clients.map(lambda _: lookup(name, 0), range(4)))
            worst = max(delay for _, delay in replies)
            print(name, 'joined timeout', round(worst*1000), 'ms', flush=True)
            assert all(code == 2 for code, _ in replies) and worst < LIMIT/1000, replies
            assert primary.hits[question(f'q0.{name}.test', 1)[2:]] == 1
            joined = [r for r in control(folder, 'GET', '/journal') if r['domain']==f'q0.{name}.test']
            assert len(joined)==4 and max(r['milliseconds'] for r in joined)<= LIMIT, joined
            assert any(r.get('ai_note')=='coalesced' for r in joined), joined
            causes=control(folder,'GET','/runtime?summary=1')['dns_ai_errors']
            assert causes['attempted'] and causes['coalesced']>=3, causes
            check(name, 2, 'ready', 0, 1, 0)
            state[profile].update(standby_urls=[spare], history={spare:dict(
                at=int(time.time()), successes=1, encrypted_dns_ok=True,
                service_tls_ok=True, services={name:'confirmed'})})
            apply()
            check(name, 4, 'silent', 0, 1, 1)
            stats = control(folder,'GET','/ai-profiles')['statistics'][str(profile)]
            assert stats['unstable'] and stats['standby'] and stats.get('wake_ms'), stats
            assert stats['slow_transport'] and stats['timeouts']>=2, stats
            assert (stats['client_exchanges'],stats['client_timeouts'])==(3,2), stats
            # A fresh service verdict must not erase client transport history.
            state[profile]['probe'] = dict(at=int(time.time()))
            apply()
            check(name, 6, 'ready', 0, 0, 1)
            stats = control(folder,'GET','/ai-profiles')['statistics'][str(profile)]
            assert (stats['client_exchanges'],stats['client_timeouts'])==(3,2), stats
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
        assign('claude', 2, urls[1], verdict='cloudflare_challenge')
        apply()
        time.sleep(3)
        assert not any(s.sessions for s in backups)
        initial = resources()
        print('expired and unconfirmed skipped', initial, flush=True)
        for (name, profile), endpoint in zip(GROUPS.items(), urls):
            # A confirmed region followed by a login challenge is conditional.
            assign(name, profile, endpoint, verdict='browser_check' if name=='claude' else 'confirmed')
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
            results.append(code==0 and reserve.ip in row['answers'] and row['milliseconds']<= LIMIT)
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
        # With one shared first choice the next confirmed spare can be warm too.
        state[1]['standby_urls'].append(urls[1])
        state[1]['history'][urls[1]]=dict(state[1]['history'][urls[0]])
        apply()
        time.sleep(3)
        assert len(backups[1].sessions)==3 and len(backups[0].sessions)==2
        print('second standby prepared', resources(), flush=True)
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


def mixed_ptr(folder):
    """Unique cold queries; both builds get the same arrivals and upstream delays."""
    jobs = []
    def ask(name, kind):
        wire = question(name, kind)
        with socket.socket(type=socket.SOCK_DGRAM) as sock:
            sock.settimeout(4)
            start = time.monotonic()
            sock.sendto(wire, ('127.0.0.1', 5354))
            data = sock.recv(2048)
        elapsed = (time.monotonic()-start)*1000
        assert data[:2] == wire[:2] and data[12:len(wire)] == wire[12:]
        code = data[3] & 15
        assert code in (0, 2) and (code or int.from_bytes(data[6:8], 'big') == 1)
        return code, elapsed

    samples = []
    with concurrent.futures.ThreadPoolExecutor(48) as clients:
        for i in range(24):
            name = f'{i+1}.8.8.8.in-addr.arpa'
            jobs.append(('PTR', name, clients.submit(ask, name, 12)))
        start = time.monotonic()
        for i in range(16):
            for label, group, kind in [('A','ordinary',1),('AAAA','ordinary',28),
                                       ('DNS-AI', list(GROUPS)[i%len(GROUPS)],1)]:
                name = f'm{i}-{kind}.{group}.test'
                jobs.append((label, name, clients.submit(ask, name, kind)))
            samples.append(control(folder, 'GET', '/runtime?summary=1')['worker_pool'])
            time.sleep(max(0, start+(i+1)*.040-time.monotonic()))
    rows = {r['domain']:r for r in control(folder, 'GET', '/journal')}
    for label in ('PTR','A','AAAA','DNS-AI'):
        batch = [(rows[n], f.result()) for group,n,f in jobs if group==label]
        queue = sorted(r['queue_ms'] for r,_ in batch)
        wall = sorted(t for _,(_,t) in batch)
        fails = sum(code == 2 for _,(code,_) in batch)
        pos = len(batch)*95//100
        print(f'{label} n={len(batch)} queue_p95={queue[pos]} latency_p95={wall[pos]:.1f} '
              f'max={max(wall):.1f} servfail={fails}', flush=True)
        if label == 'DNS-AI':
            assert all(r.get('dns_ai') for r,_ in batch)
        if '--baseline' not in sys.argv:
            assert not fails and max(wall) < (1500 if label=='PTR' else 500), label
    if '--baseline' not in sys.argv:
        assert max(p['ptr_ready'] for p in samples)>0 and max(p['ptr_oldest_ms'] for p in samples)>0
        assert max(p['ptr_busy'] for p in samples)>2
        assert all(p['ptr_busy'] <= p['workers']//2 for p in samples)
        assert control(folder,'GET','/runtime?summary=1')['worker_pool']['ptr_ready']==0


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
            assert 2 <= active <= len(names), active
            # Start ordinary traffic alongside the blocked PTRs. The duplicate has a different ID and transport.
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
            assert all(server.hits[question(n, 12)[2:]] <= 1 for n in names)
            assert not any(f.done() for f in pending + general)
        finally:
            server.gate.set()
        assert all(f.result()[0] == 0 for f in pending+general)
        # The PTR deadline is now as short as the AI limit. Release the PTR gate first.
        code, ms = ask('delay.chatgpt.test', 1, 720, True)
        print('silent AI:', code, ms, flush=True)
        assert code == 2 and ms <= LIMIT, (code, ms)

        assert server.hits[question('hold.test', 1)[2:]] == 1
        assert server.hits[question('cached.test', 1)[2:]] == 1
        # TTL zero must not create a new cache entry after the owner has finished.
        assert ask('hold.test', 1, 900, True)[0] == 0
        assert server.hits[question('hold.test', 1)[2:]] == 2
        counts = [server.hits[question(n, 12)[2:]] for n in names]
        print('18 PTR, upstream requests per name:', counts, flush=True)
        assert counts == [1]*len(names)

        # This time the active reverse lookups never reply. The rest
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


def tls_errors(folder, log, port):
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
    # Each failed handshake should identify the peer and print OpenSSL's
    # function and source location without losing the panel diagnostic.
    prefix = f'smartdns: SSL_connect host=resolver.test ip={IP} port={port} '
    failures = re.findall(
        re.escape(prefix) + r'result=-?\d+ ssl_error=1 errno=\d+\n'
        r'[^\n]*:error:[0-9A-Fa-f]+:SSL routines:[^:\n]+:certificate verify failed:[^:\n]+\.c:\d+:',
        lines)
    assert len(failures) >= len(rows), lines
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


class LoadEndpoint(socketserver.ThreadingTCPServer):
    request_queue_size=64


def full_pool_routes(stack, context):
    servers={}
    for group in GROUPS:
        server=stack.enter_context(LoadEndpoint((IP, 0), Resolver))
        server.context,server.daemon_threads=context,True
        server.accepted_at = {}
        server.connection_for = {}
        server.handshake_delay,server.reply_delay=.20,.04
        threading.Thread(target=server.serve_forever,daemon=True).start()
        stack.callback(server.shutdown)
        servers[group]=server
    return servers


def full_pool_load(servers, pid):
    width = int(os.environ.get('SDM_TEST_CONCURRENCY', '4'))
    hot = 'chatgpt'
    warmup, batches = 4, 16
    elapsed, rss, anonymous = [], [], []
    handshakes = Counter()
    errors = 0

    def request(group, index):
        start = time.monotonic()
        rc, seconds = lookup(group, index)
        server = servers[group]
        peer = server.connection_for.get(index)
        cold = peer is not None and server.accepted_at[peer] >= start
        return rc, seconds * 1000, cold

    for name in servers:
        assert request(name, 0)[0] == 0
    with concurrent.futures.ThreadPoolExecutor(width) as clients:
        for i in range(batches):
            replies = list(clients.map(lambda n: request(hot, n), range(1+i*width, 1+(i+1)*width)))
            errors += sum(rc != 0 for rc, _, _ in replies)
            if i >= warmup:
                elapsed.extend(ms for _, ms, _ in replies)
                handshakes[hot] += sum(cold for _, _, cold in replies)
            for name in servers:
                if name != hot:
                    rc, _, cold = request(name, i+1)
                    assert rc == 0
                    if i >= warmup:
                        handshakes[name] += cold
            memory = Path(f'/proc/{pid}/smaps_rollup').read_text()
            anonymous.append(int(re.search(r'^Anonymous:\s+(\d+)', memory, re.M)[1]))
            rss.append(int(re.search(r'^Rss:\s+(\d+)', memory, re.M)[1]))
    p95 = sorted(elapsed)[int(.95*(len(elapsed)-1))]
    print(json.dumps(dict(width=width, measured=len(elapsed), errors=errors,
          mean_ms=round(statistics.mean(elapsed), 1), p95_ms=round(p95, 1),
          rss_kib=statistics.median(rss[warmup:]), anon_kib=statistics.median(anonymous[warmup:]),
          sampled_peak_kib=max(rss), client_handshakes=handshakes)), flush=True)
    assert not errors
    assert len(servers[hot].connection_for) == 1 + width*batches
    if '--baseline' not in sys.argv:
        assert handshakes[hot] <= width-1, handshakes
        assert p95 < servers[hot].handshake_delay * 1000, p95

    if '--rotate' in sys.argv:
        # Fill the burst slots for another address, then shift demand back.
        with concurrent.futures.ThreadPoolExecutor(width) as clients:
            for turn, name in enumerate(('claude', hot)):
                for batch in range(8):
                    start = 10000 + (turn*8 + batch)*width
                    replies = list(clients.map(lambda n: request(name, n), range(start, start+width)))
                    assert all(rc == 0 for rc, _, _ in replies)
                    if batch >= 4:
                        assert all(not cold for _, _, cold in replies), (name, batch)

        def open_sessions():
            ports = {server.server_address[1] for server in servers.values()}
            rows = (line.split() for line in Path('/proc/net/tcp').read_text().splitlines()[1:])
            return sum(row[3] == '01' and int(row[2].split(':')[1], 16) in ports for row in rows)

        active = open_sessions()
        until = time.monotonic() + 50
        while open_sessions() > len(servers) and time.monotonic() < until:
            time.sleep(.25)
        remaining = open_sessions()
        print(f'Established DoT sessions: after rotation {active}, after idle {remaining}', flush=True)
        assert active > len(servers) and remaining <= len(servers)



def burst_gaps(folder, tls, pid):
    """Four simultaneous misses with two followers each, separated by router-like quiet periods."""
    baseline = '--baseline' in sys.argv
    with concurrent.futures.ThreadPoolExecutor(12) as clients:
        def batch(index):
            names = [2*(4*index+i) for i in range(4)]
            gate = threading.Barrier(12)
            def query(i):
                gate.wait(timeout=5)
                return lookup('chatgpt', names[i%4], ident=100+i)
            replies = list(clients.map(query, range(12)))
            assert all(rc == 0 for rc, _ in replies)
            domains = {f'q{n}.chatgpt.test' for n in names}
            rows = [r for r in control(folder, 'GET', '/journal') if r['domain'] in domains]
            attempts = [a for r in rows for a in r.get('attempts', [])]
            assert len(rows) == 12 and len(attempts) == 4, (len(rows), len(attempts))
            wait = [r['deferred_ms'] for r in rows if r.get('deferred_ms')]
            assert wait
            if not baseline:
                assert all(r.get('waited_for_reply') for r in rows if r.get('deferred_ms'))
            rss = int(re.search(r'^Rss:\s+(\d+)', Path(f'/proc/{pid}/smaps_rollup').read_text(), re.M)[1])
            return dict(new=sum(not a['reused'] for a in attempts), followers=len(wait),
                        wait_ms=round(statistics.mean(wait),1),
                        mean_ms=round(statistics.mean(t for _,t in replies)*1000,1), rss_kib=rss)
        for index in range(4):
            batch(index)
        for index, gap in enumerate((16,38,47), start=4):
            previous = set(tls.connection_for.values())
            time.sleep(gap)
            # A background probe can create another socket while clients are idle.
            if gap == 47:
                rows = (line.split() for line in Path('/proc/net/tcp').read_text().splitlines()[1:])
                port = tls.server_address[1]
                established = {int(row[2].split(':')[1],16) for row in rows
                               if row[3]=='01' and int(row[1].split(':')[1],16)==port}
                assert not any(peer[1] in established for peer in previous), established
            idle_rss = int(re.search(r'^Rss:\s+(\d+)', Path(f'/proc/{pid}/smaps_rollup').read_text(), re.M)[1])
            result = batch(index)
            result['idle_rss_kib'] = idle_rss
            print('Quiet period', gap, json.dumps(result), flush=True)
            if not baseline and gap < 45:
                assert result['new'] < 4, result


def manual_tls(folder, tls):
    for group in ('manual-dot', 'manual-doh'):
        for i in range(20):
            assert lookup(group, 1000+2*i)[0] == 0
        rows = [r for r in control(folder, 'GET', '/journal') if r.get('group') == group]
        attempts = [a for r in rows for a in r.get('attempts', [])]
        assert len(attempts) == 20
        assert {a['reused'] for a in attempts} == {True, False}
        assert all(a['connect_ms'] == 0 if a['reused'] else a['connect_ms'] > 0 for a in attempts)
        assert all('exchange_ms' in a for a in attempts)
        print(group, 'reused', sum(a['reused'] for a in attempts), 'of', len(attempts), flush=True)
        if group == 'manual-dot':
            tls.mode = 'refused'
            try:
                for i in range(8):
                    lookup(group, 1100+2*i)
                    row = control(folder, 'GET', '/journal')[0]
                    opened = [t for a in row.get('attempts', []) for t in a.get('address_attempts', [])
                              if t['already_open']]
                    if opened:
                        t = opened[0]
                        assert t['ip'] == IP and t['tcp_ms'] == t['tls_ms'] == 0 and t['exchange_ms'] >= 35, t
                        print('open connection on refusal', t, flush=True)
                        break
                else:
                    raise AssertionError('no failed attempt on an open connection')
            finally:
                tls.mode = 'healthy'



def run(binary, folder):
    cert, key = folder/'cert.pem', folder/'key.pem'
    mismatch = '--tls-errors' in sys.argv
    cn = 'wrong.test' if mismatch else 'resolver.test'
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
                    '-subj', '/CN='+cn, '-addext', 'subjectAltName=DNS:'+cn,
                    '-out', cert, '-keyout', key], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    with contextlib.ExitStack() as fixtures, socketserver.UDPServer(('127.0.0.1', 0), Bootstrap) as bootstrap, socketserver.ThreadingTCPServer((IP, 0), Resolver) as tls:
        tls.daemon_threads = True
        tls.mixed = '--mixed-ptr' in sys.argv
        tls.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.context.load_cert_chain(cert, key)
        if '--alpn' in sys.argv:
            tls.alpn = []
            tls.context.set_alpn_protocols(['dot'])
        for server in (bootstrap, tls):
            threading.Thread(target=server.serve_forever, daemon=True).start()
        idle='--idle' in sys.argv or '--idle-fast' in sys.argv
        if '--burst-gaps' in sys.argv:
            tls.accepted_at, tls.connection_for = {}, {}
        if '--manual-tls' in sys.argv or '--burst-gaps' in sys.argv:
            tls.mode, tls.hits, tls.ip = 'healthy', Counter(), IP
        if any(flag in sys.argv for flag in ('--paired', '--burst-gaps', '--manual-tls')):
            tls.sessions,tls.handshake_delay,tls.reply_delay=[],.20,.04
        if idle:
            tls.sessions, tls.handshake_delay = [], .20
            tls.first_delay = .25 if '--idle' in sys.argv else 0
        url = f'tls://resolver.test:{tls.server_address[1]}'
        hosts = folder/'hosts'
        hosts.write_text('# smartdns-disable-local\n' + ''.join(
            f'# smartdns-group *.{name}.test {name}\n# smartdns-group-ai {name} {profile}\n'
            for name, profile in GROUPS.items()))
        if '--manual-tls' in sys.argv:
            with hosts.open('a') as f:
                for group, endpoint in [('manual-dot', url), ('manual-doh', f'https://resolver.test:{tls.server_address[1]}/dns-query')]:
                    f.write(f'# smartdns-group *.{group}.test {group}\n# smartdns-group-dns {group} {endpoint}\n')
        full=full_pool_routes(fixtures,tls.context) if '--full-pool' in sys.argv else {}
        routes={profile:{'url': f'tls://resolver.test:{full[name].server_address[1]}' if full else url}
                for name,profile in GROUPS.items()}
        (folder/'hosts.dns-ai.json').write_text(json.dumps(routes))
        config = folder/'dns.conf'
        if any(m in sys.argv for m in ('--mixed-ptr', '--budget-burst', '--resilience', '--three-spares', '--flapping', '--warm', '--ptr-proxy', '--queue', '--burst-gaps', '--manual-tls')):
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
            if '--burst-gaps' in sys.argv:
                return burst_gaps(folder, tls, proc.pid)
            if '--manual-tls' in sys.argv:
                return manual_tls(folder, tls)
            if full:
                return full_pool_load(full,proc.pid)
            if '--paired' in sys.argv:
                durations=[]
                with concurrent.futures.ThreadPoolExecutor(2) as pool:
                    for batch in range(10):
                        replies=list(pool.map(lambda i:lookup('chatgpt',i),range(batch*2,batch*2+2)))
                        assert all(rc==0 for rc,_ in replies)
                        if batch:durations.extend(t for _,t in replies)
                print('Paired requests: mean %.1f ms, TLS sessions %d' %
                      (1000*sum(durations)/len(durations),len(set(tls.sessions))),flush=True)
                if '--baseline' not in sys.argv:assert len(set(tls.sessions))<=3
                return
            if '--alpn' in sys.argv:
                for name in GROUPS:
                    assert lookup(name, 0)[0] == 0
                assert tls.alpn and set(tls.alpn) == {'dot'}, tls.alpn
                print('DoT ALPN verified', tls.alpn)
                return
            if mismatch:
                return tls_errors(folder, log, tls.server_address[1])
            if idle:
                # Let the initial health probes finish before recording the
                # client socket. The next probe is not due for 30 seconds.
                time.sleep(3)
                assert lookup('chatgpt', 0)[0]==0
                session=tls.sessions[-1]
                time.sleep(13)
                assert lookup('chatgpt', 1)[0]==0
                reused=tls.sessions[-1]==session
                print('after 13 s idle, first DNS delay', tls.first_delay, 'reused', reused, flush=True)
                assert reused==bool(tls.first_delay), tls.sessions
                return
            if '--ptr-proxy' in sys.argv:
                return ptr_proxy(folder, tls)
            if tls.mixed:
                return mixed_ptr(folder)
            if '--priority' in sys.argv:
                return priority(folder, tls)
            if '--queue' in sys.argv:
                return queue_deadline(folder,tls)
            if '--warm' in sys.argv:
                return warm_standby(folder, tls, url, proc)
            if '--budget-burst' in sys.argv:
                return budget_burst(folder,tls,url)
            if '--three-spares' in sys.argv:
                return three_spares(folder, tls, url)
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
                assert code == 2 and elapsed < LIMIT/1000, elapsed
            with concurrent.futures.ThreadPoolExecutor(max_workers=8) as clients:
                results = list(clients.map(lambda i: lookup(list(GROUPS)[i%4], i+2, i%3==0), range(24)))
            worst = max(elapsed for _, elapsed in results)
            print('shared outage: 24 mixed UDP/TCP requests, maximum seconds:', round(worst, 3), flush=True)
            assert all(code == 2 for code, _ in results) and worst < LIMIT/1000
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
    if '--openrouter' in sys.argv:
        GROUPS['openrouter']=80
    if {name for _, name in socket.if_nameindex()} != {'lo'} or os.path.samefile('/proc/self/ns/net', '/proc/1/ns/net'):
        sys.exit('Run in an isolated network namespace with only loopback')
    subprocess.run(['ip', 'link', 'set', 'lo', 'up'], check=True)
    subprocess.run(['ip', 'address', 'add', IP+'/32', 'dev', 'lo'], check=True)
    with tempfile.TemporaryDirectory() as tmp:
        run(Path(sys.argv[1]).resolve(), Path(tmp))
