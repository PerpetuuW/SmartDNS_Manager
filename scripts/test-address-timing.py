#!/usr/bin/env python3
"""Exercise failed address races via a real DNS request and journal export on Linux."""
from pathlib import Path
import runpy
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time

helpers = runpy.run_path(str(Path(__file__).with_name('test-ai-group-outage.py')))


class Bootstrap(socketserver.BaseRequestHandler):
    def handle(self):
        q, sock = self.request
        kind = int.from_bytes(q[-4:-2], 'big')
        ip = socket.inet_pton(socket.AF_INET, '127.0.0.1') if kind == 1 else socket.inet_pton(socket.AF_INET6, '::1')
        rr = b'\xc0\x0c' + struct.pack('!HHIH', kind, 1, 60, len(ip)) + ip
        sock.sendto(q[:2] + struct.pack('!5H', 0x8180, 1, 1, 0, 0) + q[12:] + rr, self.client_address)


def run(binary):
    with tempfile.TemporaryDirectory() as tmp, socket.socket() as v4, socket.socket(socket.AF_INET6) as v6, socketserver.UDPServer(('127.0.0.1', 0), Bootstrap) as bootstrap:
        threading.Thread(target=bootstrap.serve_forever, daemon=True).start()
        v4.bind(('127.0.0.1', 0))
        port = v4.getsockname()[1]
        v6.bind(('::1', port))
        folder = Path(tmp)
        (folder/'hosts').touch()
        (folder/'config.json').write_text('{"query_log_enabled":true}')
        config = folder/'dns.conf'
        config.write_text(f'listen 127.0.0.1:5354\nhosts {folder}/hosts\nbootstrap 127.0.0.1:{bootstrap.server_address[1]}\nupstream tls://resolver.test:{port}\n')
        proc = subprocess.Popen([binary, '-c', config])
        try:
            for _ in range(100):
                if (folder/'dns.conf.sock').exists(): break
                time.sleep(.02)
            for i, stalled in enumerate((False, True)):
                if stalled:
                    # TCP completes on both addresses, neither peer answers ClientHello.
                    v4.listen()
                    v6.listen()
                code, _ = helpers['lookup']('timings', i)
                assert code == 2, code
                row = next(r for r in helpers['control'](folder, 'GET', '/journal') if r['domain']==f'q{i}.timings.test')
                attempt = row['attempts'][0]
                addresses = attempt['address_attempts']
                assert {(a['ip'],a['family']) for a in addresses} == {('127.0.0.1','IPv4'),('::1','IPv6')}, attempt
                for a in addresses:
                    assert 0 < a['timeout_ms'] <= attempt['timeout_ms'], attempt
                    assert not a['already_open'] and a['exchange_ms']==0 and a['tcp_ms']>=0, attempt
                    assert (a['tls_ms']>=100 if stalled else a['tls_ms']==0), attempt
                print('stalled TLS' if stalled else 'refused TCP', addresses)
        finally:
            proc.terminate()
            proc.wait(timeout=10)


if __name__ == '__main__':
    run(str(Path(sys.argv[1]).resolve()))
