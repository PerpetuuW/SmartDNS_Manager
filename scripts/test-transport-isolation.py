"""Adversarial bootstrap, local PTR and SO_MARK regression in a private namespace."""
import ipaddress
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time


BINARY, AI_TEST = (str(Path(arg).resolve()) for arg in sys.argv[1:3])
PLATFORM = sys.argv[3]
UNPRIVILEGED = ["setpriv", "--reuid=65534", "--regid=65534",
                "--clear-groups", "--no-new-privs"]


def name_wire(name):
    return b"".join(bytes([len(label)]) + label.encode() for label in name.split(".")) + b"\0"


def question(name, qtype):
    return struct.pack("!6H", 54321, 0x100, 1, 0, 0, 0) + name_wire(name) + struct.pack("!HH", qtype, 1)


def request(port, name, qtype=1):
    with socket.socket(type=socket.SOCK_DGRAM) as sock:
        sock.settimeout(5)
        sock.sendto(question(name, qtype), ("127.0.0.1", port))
        return sock.recv(65535)[3] & 15


def record(owner, rtype, data, rclass=1):
    return owner + struct.pack("!HHIH", rtype, rclass, 60, len(data)) + data


class Fixture:
    def __init__(self, address, protocol="tcp", port=0, response=None):
        family = socket.AF_INET6 if ":" in address else socket.AF_INET
        self.tcp = protocol == "tcp"
        self.socket = socket.socket(family, socket.SOCK_STREAM if self.tcp else socket.SOCK_DGRAM)
        self.socket.bind((address, port))
        if self.tcp:
            self.socket.listen(16)
        self.socket.settimeout(0.1)
        self.port = self.socket.getsockname()[1]
        self.response = response
        self.count = 0
        self.running = True
        self.thread = threading.Thread(target=self.serve, daemon=True)
        self.thread.start()

    def serve(self):
        while self.running:
            try:
                if self.tcp:
                    conn, _ = self.socket.accept()
                    self.count += 1
                    with conn:
                        if self.response:
                            conn.settimeout(0.5)
                            with conn.makefile("rb") as stream:
                                header = stream.read(2)
                                if len(header) == 2:
                                    reply = self.response(stream.read(struct.unpack("!H", header)[0]))
                                    conn.sendall(struct.pack("!H", len(reply)) + reply)
                else:
                    query, peer = self.socket.recvfrom(65535)
                    self.count += 1
                    if self.response:
                        self.socket.sendto(self.response(query), peer)
            except (TimeoutError, ConnectionError):
                continue
            except OSError:
                if self.running:
                    raise
                return

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.running = False
        self.socket.close()
        self.thread.join(1)


def run_core(endpoint, queries, bootstrap=None, unprivileged=False):
    with tempfile.TemporaryDirectory(prefix="sdm-transport-") as directory:
        root = Path(directory)
        root.chmod(0o777)
        hosts = root / "hosts"
        hosts.write_text("127.0.0.1 marker.example\n")
        with socket.socket(type=socket.SOCK_DGRAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        config = root / "dns.conf"
        config.write_text(f"listen 127.0.0.1:{port}\nhosts {hosts}\nupstream {endpoint}\ncache_size 256\n"
                          + (f"bootstrap {bootstrap}\n" if bootstrap else ""))
        command = [BINARY, "dns", "-c", str(config)]
        if unprivileged:
            command = UNPRIVILEGED + command
        with (root / "log").open("w+") as log:
            child = subprocess.Popen(command, stdout=log, stderr=log,
                                     env={**os.environ, "SDM_NO_NETWORK_PROBES": "1"})
            try:
                time.sleep(0.2)
                assert child.poll() is None, "core exited"
                result = [request(port, name, qtype) for name, qtype in queries]
            finally:
                if child.poll() is None:
                    child.terminate()
                try:
                    child.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
                log.seek(0)
                details = log.read()
            return result, details


def endpoint(protocol, address, port):
    host = f"[{address}]" if ":" in address else address
    path = "/dns-query" if protocol in ("https", "h3") else ""
    return f"{protocol}://{host}:{port}{path}"


def bootstrap_case(label, boot_ip, target_ip, make_records, expected, tcp_only=False):
    def response(query):
        qtype = struct.unpack_from("!H", query, len(query) - 4)[0]
        records = make_records(qtype)
        return query[:2] + struct.pack("!5H", 0x8180, 1, len(records), 0, 0) + query[12:] + b"".join(records)

    protocol = "tcp" if tcp_only else "udp"
    with Fixture(target_ip) as target, Fixture(boot_ip, protocol, response=response) as bootstrap:
        host = f"[{boot_ip}]" if ":" in boot_ip else boot_ip
        result, log = run_core(f"tls://victim.example:{target.port}", [("client.example", 1)],
                               f"{host}:{bootstrap.port}")
        assert bootstrap.count > 0, (label, log)
        assert (target.count > 0) == expected, (label, target.count, result, log)
        print(f"bootstrap {label}: {target.count} target connections, expected {'some' if expected else 'zero'}", flush=True)


def bootstrap_tests():
    owner = b"\xc0\x0c"  # compressed pointer to the question owner
    other = name_wire("unrelated.example")
    alias = name_wire("alias.example")
    loopback = socket.inet_pton(socket.AF_INET, "127.0.0.1")
    public = socket.inet_pton(socket.AF_INET, "1.1.1.1")
    for tcp_only in (False, True):
        mode = "TCP" if tcp_only else "UDP"
        bootstrap_case(mode + " wrong owner", "127.0.0.1", "127.0.0.1",
                       lambda qt: [record(other, 1, loopback)] if qt == 1 else [], False, tcp_only)
        bootstrap_case(mode + " wrong class", "127.0.0.1", "127.0.0.1",
                       lambda qt: [record(owner, 1, loopback, 3)] if qt == 1 else [], False, tcp_only)
        bootstrap_case(mode + " wrong type", "127.0.0.1", "127.0.0.1",
                       lambda qt: [record(owner, 1, loopback)] if qt == 28 else [], False, tcp_only)
        bootstrap_case(mode + " public to private IPv4", "8.8.8.8", "127.0.0.1",
                       lambda qt: [record(owner, 1, loopback)] if qt == 1 else [], False, tcp_only)
        bootstrap_case(mode + " public to private IPv6", "8.8.8.8", "::1",
                       lambda qt: [record(owner, 28, socket.inet_pton(socket.AF_INET6, "::1"))] if qt == 28 else [],
                       False, tcp_only)
        bootstrap_case(mode + " cyclic CNAME", "127.0.0.1", "127.0.0.1",
                       lambda qt: [record(owner, 5, alias), record(alias, 5, owner),
                                   record(other, 1, loopback)] if qt == 1 else [], False, tcp_only)
        bootstrap_case(mode + " public CNAME to private", "8.8.8.8", "127.0.0.1",
                       lambda qt: [record(owner, 5, alias), record(alias, 1, loopback)] if qt == 1 else [],
                       False, tcp_only)
        bootstrap_case(mode + " valid CNAME public", "8.8.8.8", "1.1.1.1",
                       lambda qt: [record(alias, 1, public), record(other, 1, loopback),
                                   record(owner, 5, alias)] if qt == 1 else [], True, tcp_only)
        bootstrap_case(mode + " trusted local CNAME", "127.0.0.1", "127.0.0.1",
                       lambda qt: [record(alias, 1, loopback), record(owner, 5, alias)] if qt == 1 else [],
                       True, tcp_only)


def ptr_tests():
    addresses = ("10.1.2.3", "192.168.1.5", "172.16.0.1", "fd00::1", "127.0.0.1",
                 "127.255.255.254", "169.254.1.2", "fe80::1", "fe90::1", "fea0::1", "febf::1", "::1")
    queries = [(ipaddress.ip_address(ip).reverse_pointer, 12) for ip in addresses]
    with Fixture("127.0.0.1") as upstream:
        codes, log = run_core(endpoint("tls", "127.0.0.1", upstream.port), queries)
        assert codes == [3] * len(queries) and upstream.count == 0, (codes, upstream.count, log)
        public = [(ipaddress.ip_address("8.8.8.8").reverse_pointer, 12)]
        run_core(endpoint("tls", "127.0.0.1", upstream.port), public)
        assert upstream.count > 0, "public PTR was blocked"
    print(f"PTR: {len(queries)} local addresses NXDOMAIN, zero upstream connections; public PTR forwarded", flush=True)


def mark_tests():
    flags = Path("/opt/var/run" if PLATFORM == "keenetic" else "/var/run")
    flags.mkdir(parents=True, exist_ok=True)
    flags.chmod(0o777)
    for ip, family in (("8.8.8.8", 4), ("2001:4860:4860::8888", 6)):
        flag = flags / f"smartdns-dns-isolated.{family}"
        failed = flag.with_suffix(flag.suffix + ".failed")
        flag.write_text("0x01000000\n")
        for protocol, socket_type in (("tls", "tcp"), ("https", "tcp"), ("quic", "udp"), ("h3", "udp")):
            failed.unlink(missing_ok=True)
            with Fixture(ip, socket_type) as upstream:
                codes, log = run_core(endpoint(protocol, ip, upstream.port), [("client.example", 1)],
                                       unprivileged=True)
                assert codes == [2] and upstream.count == 0 and failed.exists(), (protocol, codes, log)
                assert "SO_MARK failed" in log, log
        failed.unlink(missing_ok=True)
        with Fixture(ip, port=443) as https:
            subprocess.run(UNPRIVILEGED + [AI_TEST, "--isolation-failure", ip], check=True, timeout=5)
            assert https.count == 0 and failed.exists(), (ip, https.count)
        with Fixture(ip, "udp") as bootstrap, Fixture(ip, port=bootstrap.port) as tcp:
            host = f"[{ip}]" if family == 6 else ip
            codes, log = run_core("tls://victim.example:443", [("client.example", 1)],
                                   f"{host}:{bootstrap.port}", unprivileged=True)
            assert codes == [2] and bootstrap.count == tcp.count == 0 and failed.exists(), log
        if family == 4:
            with Fixture(ip) as mapped:
                codes, log = run_core(endpoint("tls", f"::ffff:{ip}", mapped.port),
                                       [("client.example", 1)], unprivileged=True)
                assert codes == [2] and mapped.count == 0 and failed.exists(), log
        # A local DNS remains usable and does not clear a public isolation failure.
        local_ip = "127.0.0.1" if family == 4 else "::1"
        with Fixture(local_ip) as local:
            run_core(endpoint("tls", local_ip, local.port), [("client.example", 1)], unprivileged=True)
            assert local.count > 0 and failed.exists(), (local_ip, local.count)
        # A privileged process can install the mark and clear the failure.
        with Fixture(ip) as recovered:
            _, log = run_core(endpoint("tls", ip, recovered.port), [("client.example", 1)])
            assert recovered.count > 0 and not failed.exists(), log
        assert "SO_MARK restored" in log, log
        flag.unlink()
        print(f"{PLATFORM} IPv{family}: DoT/DoH/DoQ/DoH3, bootstrap and HTTPS refused before network I/O; "
              "manual local DNS and mark recovery connected",
              flush=True)


if PLATFORM == "keenetic":
    bootstrap_tests()
    ptr_tests()
mark_tests()
