#!/bin/sh
# SPDX-License-Identifier: MIT
# Run as root under Linux. Never operate on the host network namespace.
set -eu
if [ "${1:-}" != --isolated ]; then
 exec unshare -m -n --propagation private sh "$0" --isolated "$(readlink /proc/self/ns/net)" "$(readlink /proc/self/ns/mnt)"
fi
test "$(readlink /proc/self/ns/net)" != "$2"
test "$(readlink /proc/self/ns/mnt)" != "$3"
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
mkdir -p "$root/etc/smartdns-manager" "$root/var/run"
sed "s|/opt/|$root/|g;s/\[ -f \"\$wanted\" \] \&\& alive/[ -f \"\$wanted\" ]/" packaging/keenetic/smartdns-dns > "$root/init"
run() { sh "$root/init" "isolation-$1"; }
active=$root/var/run/smartdns-dns-isolated
export XTABLES_LOCKFILE="$root/xtables.lock"
iptables() { iptables-legacy "$@"; }
ip6tables() { ip6tables-legacy "$@"; }
ip link set lo up
ip addr add 198.18.0.1/32 dev lo
ip -6 addr add 2001:db8::1/128 dev lo nodad
# Model a stopped installation. Fake opkg never touches real package lists.
mkdir -p "$root/etc/init.d" "$root/d2k" "$root/bin"
export root
cat > "$root/bin/logger" <<'EOF'
#!/bin/sh
echo "$*" >>"$root/events"
EOF
chmod +x "$root/bin/logger"
cat > "$root/bin/opkg" <<'EOF'
#!/bin/sh
echo "$*" >>"$root/requests"
case "$1" in
 update) test ! -f "$root/offline";;
 install) test ! -f "$root/broken" && touch "$root/installed";;
 *) exit 99;;
esac
EOF
chmod +x "$root/bin/opkg"
test "$(run status)" = absent
if run on; then exit 1; fi
test ! -e "$root/requests"
touch "$root/etc/init.d/S99d2k"
test "$(run status)" = stopped
echo "FW_BACKEND='nft'" > "$root/d2k/config"
test "$(run status)" = nft
if run on; then exit 1; fi
rm "$root/d2k/config"
for tool in flock ip iptables ip6tables; do
 real=$(command -v "$tool")
 case "$tool" in *tables) real=$(command -v "$tool-legacy");; esac
 printf '#!/bin/sh\ntest -f "$root/installed" || exit 1\nexec "%s" "$@"\n' "$real" > "$root/bin/$tool"
 if [ "$tool" = ip6tables ]; then
   sed -i '2i if [ -f "$root/noinsert" ]; then case " $* " in *" -I "*) echo "insert failed" >\&2; exit 2;; esac; fi' "$root/bin/$tool"
   sed -i '2i if [ -f "$root/busy6" ]; then case "$1" in --help) echo "-w --wait"; exit 0;; -t) echo "$*" >>"$root/tries"; echo "Another app is currently holding the xtables lock" >\&2; exit 4;; esac; fi' "$root/bin/$tool"
 elif [ "$tool" = ip ]; then
   sed -i '2i if [ -f "$root/policy6" ] \&\& [ "$1" = -6 ]; then echo "route read failed" >\&2; exit 1; fi' "$root/bin/$tool"
 fi
 chmod +x "$root/bin/$tool"
done
test "$(run status)" = "missing:flock ip-full iptables"
test ! -e "$root/requests"
touch "$root/offline"
test "$(run on || :)" = feed
test ! -e "$root/etc/smartdns-manager/dns-isolation.enabled"
rm "$root/offline"
touch "$root/broken"
test "$(run on || :)" = "install:flock ip-full iptables"
rm "$root/broken" "$root/requests"
test "$(run on || :)" = stopped
test "$(cat "$root/requests")" = "$(printf 'update\ninstall flock ip-full iptables')"
test "$(run status)" = stopped
test ! -e "$active.4"
test ! -e "$active.6"
for fw in iptables ip6tables; do
 "$fw" -t mangle -N D2K_OUT
 "$fw" -t mangle -N D2K_IN
 "$fw" -t mangle -A POSTROUTING -j D2K_OUT
 "$fw" -t mangle -A INPUT -j D2K_IN
done
# Keenetic IPv4 only: an exact policy lookup is not a MARK writer.
ip -4 rule add priority 10 fwmark 0xffffa00 lookup main
ip -4 rule show | grep -q 'fwmark 0xffffa00 lookup main'
test "$(run status)" = ready
# Keenetic policy values contain bit 24 but do not select our socket mark.
for family in 4 6; do
 ip "-$family" rule add fwmark 0xffffaaa table 205
 ip "-$family" rule add fwmark 0x3000000/0x3000000 table 205
done
test "$(run status)" = ready
run sync
test -e "$active.4"
test -e "$active.6"
test "$(run status)" = active
test "$(run details | tail -1)" = "active active"
run on
test "$(wc -l < "$root/requests")" = 2
run sync
python3 - <<'PY'
import socket as s
for family,addr in [(s.AF_INET,"198.18.0.1"),(s.AF_INET6,"2001:db8::1")]:
    with s.socket(family,s.SOCK_DGRAM) as srv:
        srv.bind((addr,8443))
        srv.settimeout(1)
        for mark in [0,1<<24]:
            with s.socket(family,s.SOCK_DGRAM) as c:
                c.settimeout(1)
                c.setsockopt(s.SOL_SOCKET,s.SO_MARK,mark)
                c.sendto(b"test",srv.getsockname())
                data,client=srv.recvfrom(128)
                srv.sendto(data,client)
                assert c.recv(128)==b"test"
PY
for fw in iptables ip6tables; do
 "$fw" -t mangle -nvxL | awk '/sdm-dns-/ {print; n++; if ($1!=1) exit 1} END {if(n!=3) exit 1}'
done
iptables -t mangle -D D2K_OUT 1
run sync
grep -Fq 'IPv4 lost expected sdm-dns-save at D2K_OUT[1]' "$root/events"
grep -q 'IPv4 restored after lost' "$root/events"
test "$(iptables -t mangle -S | grep -c sdm-dns-)" = 3
ip6tables -t mangle -D D2K_IN 1
touch "$root/noinsert"
run sync
test -f "$active.4"
test ! -f "$active.6"
test "$(ip6tables -t mangle -S | grep -c sdm-dns-)" = 2
grep -q 'IPv6 deferred:rules ip6tables -I rc=2 insert failed' "$root/events"
rm "$root/noinsert"
run sync
test -f "$active.6"
grep -q 'IPv6 restored after deferred:rules' "$root/events"
# Bind a test-only /opt and present all service names on local TLS endpoints.
# No interfaces except loopback exist in this network namespace.
ip addr add 1.0.0.1/32 dev lo
ip -6 addr add 2606:4700:4700::1001/128 dev lo nodad
mount --bind "$root" /opt
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
 -subj '/CN=sdm-test' -addext 'subjectAltName=DNS:chatgpt.com,DNS:claude.ai,DNS:gemini.google.com,DNS:generativelanguage.googleapis.com,DNS:grok.com,DNS:openrouter.ai' \
 -keyout "$root/key.pem" -out "$root/var/run/sdm-test-cert.pem" 2>/dev/null
for fw in iptables ip6tables; do
 "$fw" -A OUTPUT -p tcp --syn --dport 443 -m mark --mark 0x1000000/0x1000000 -j ACCEPT
 "$fw" -A OUTPUT -p tcp --syn --dport 443 -j ACCEPT
done
check_probes() {
 for fw in iptables ip6tables; do "$fw" -Z OUTPUT; done
 python3 - <<'PY'
import os, ssl, threading, socket, http.server, subprocess, collections
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        host=self.headers['Host'].split(':')[0]
        requests[host] += 1
        body=b'{}'
        if host=='gemini.google.com':
            body=b'<base href="https://gemini.google.com/"><meta name="application-name" content="Gemini"><link rel="manifest" href="_/BardChatUi/manifest.json"><script>window.WIZ_global_data={};</script>'
        self.send_response(200)
        self.send_header('Content-Length',str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def do_POST(self):
        host=self.headers['Host'].split(':')[0]
        assert host=='gemini.google.com' and 'K4WWud' in self.path
        assert self.headers['Content-Type']=='application/x-www-form-urlencoded;charset=UTF-8'
        assert b'K4WWud' in self.rfile.read(int(self.headers['Content-Length']))
        requests[host]+=1
        frame=b'[["wrb.fr","K4WWud","[[\\"Germany\\",\\"SWML_DESCRIPTION_FROM_YOUR_INTERNET_ADDRESS\\",false]]"]]'
        body=b")]}'\n\n"+str(len(frame)+2).encode()+b'\n'+frame+b'\n'
        self.send_response(200)
        self.send_header('Content-Length',str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self,*args): pass
class V6(http.server.HTTPServer):
    address_family=socket.AF_INET6
requests=collections.Counter()
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain('/opt/var/run/sdm-test-cert.pem','/opt/key.pem')
servers=[http.server.HTTPServer(('1.0.0.1',443),Handler),V6(('2606:4700:4700::1001',443),Handler)]
for srv in servers:
    srv.socket=ctx.wrap_socket(srv.socket,server_side=True)
    threading.Thread(target=srv.serve_forever,daemon=True).start()
subprocess.run([os.getenv('SDM_AI_TEST','work/build/amd64/test_ai_dns'),'--isolation'],timeout=20,check=True)
assert requests=={'chatgpt.com':5,'claude.ai':4,'gemini.google.com':4,'generativelanguage.googleapis.com':2,'grok.com':4,'openrouter.ai':4},requests
PY
 for fw in iptables ip6tables; do
  if [ "$fw" = iptables ]; then expected=$1; total=12; else expected=$2; total=11; fi
   counts=$("$fw" -nvxL OUTPUT | awk '$3=="ACCEPT"{print $1}' | xargs)
   echo "$fw HTTPS marked/unmarked: $counts"
   test "$counts" = "$expected $((total-expected))"
 done
}
touch "$active.6.failed"
test "$(run details | tail -1)" = 'active socket'
check_probes 11 11
test ! -e "$active.6.failed"
test "$(run details | tail -1)" = 'active active'

# Busy IPv6 must not roll back IPv4 or reset either family's packet counters.
before4=$(iptables -t mangle -nvxL | grep sdm-dns-)
before6=$(ip6tables -t mangle -nvxL | grep sdm-dns-)
touch "$root/busy6"
run sync
test "$(grep -cx -- '-t mangle -S' "$root/tries")" = 3
test "$(run details | tail -1)" = 'active held_busy'
test -f "$active.4"
test -f "$active.6"
test "$before4" = "$(iptables -t mangle -nvxL | grep sdm-dns-)"
test "$before6" = "$(ip6tables -t mangle -nvxL | grep sdm-dns-)"
test "$(grep -c 'IPv6 deferred:busy.*xtables lock' "$root/events")" = 1
rm "$root/busy6"
run sync
grep -q 'IPv6 restored after deferred:busy' "$root/events"

touch "$root/policy6"
run sync
test "$(run details)" = "$(printf 'partial\nactive held_policy')"
test "$before4" = "$(iptables -t mangle -nvxL | grep sdm-dns-)"
test "$before6" = "$(ip6tables -t mangle -nvxL | grep sdm-dns-)"
grep -q 'IPv6 deferred:policy ip -6 rule show rc=1 route read failed' "$root/events"
rm "$root/policy6"
run sync
grep -q 'IPv6 restored after deferred:policy' "$root/events"

# A real xtables lock on the private test lockfile is released during retry.
(
 flock -x 9
 touch "$root/locked"
 sleep 1.4
) 9>"$XTABLES_LOCKFILE" &
locker=$!
while [ ! -f "$root/locked" ]; do sleep 0.02; done
if flock -n "$XTABLES_LOCKFILE" true; then echo 'expected legacy lock contention'; exit 1; fi
run sync
wait "$locker"
test "$(run status)" = active
test "$before4" = "$(iptables -t mangle -nvxL | grep sdm-dns-)"
test "$before6" = "$(ip6tables -t mangle -nvxL | grep sdm-dns-)"

# Hold both families past the retry budget. Neither flags nor rules may change.
(
 flock -x 9
 test "$(timeout 9 sh "$root/init" isolation-sync 9>&- || :)" = held_busy
) 9>"$XTABLES_LOCKFILE"
test -f "$active.4"
test -f "$active.6"
test "$before4" = "$(iptables -t mangle -nvxL | grep sdm-dns-)"
test "$before6" = "$(ip6tables -t mangle -nvxL | grep sdm-dns-)"
run sync
grep -q 'IPv4 restored after deferred:busy' "$root/events"

# A conflict on one family triggers a common alternative. Details are read-only.
for fw in iptables ip6tables; do
 "$fw" -t mangle -N mark_test
done
ip -6 rule add fwmark 0x1000000/0x3000000 table 205
run details >/dev/null
test "$(cat "$active.6")" = 0x01000000
run sync
test "$(run details | tail -1)" = 'active active'
for family in 4 6; do test "$(cat "$active.$family")" = 0x02000000; done
for fw in iptables ip6tables; do
 "$fw" -R OUTPUT 1 -p tcp --syn --dport 443 -m mark --mark 0x2000000 -j ACCEPT
 test "$("$fw" -t mangle -S | grep -c sdm-dns-)" = 3
done
check_probes 11 11
ip -6 rule del fwmark 0x1000000/0x3000000 table 205
# Simulate a restart with only persistent settings left.
for fw in iptables ip6tables; do
 "$fw" -t mangle -F D2K_OUT
 "$fw" -t mangle -F D2K_IN
done
rm "$active.4" "$active.6"
run sync
check_probes 11 11
# Only bit 24 free for IPv4, only bit 25 free for IPv6.
iptables -t mangle -A mark_test -j MARK --or-mark 0xfeffffff
ip6tables -t mangle -A mark_test -j MARK --or-mark 0xfdffffff
run sync
test "$(cat "$active.4")" = 0x01000000
test "$(cat "$active.6")" = 0x02000000
iptables -R OUTPUT 1 -p tcp --syn --dport 443 -m mark --mark 0x1000000 -j ACCEPT
check_probes 11 11
ip -6 rule add fwmark 0x2000000 lookup 205
run sync
test "$(run details | tail -1)" = 'active conflict'
test ! -e "$active.6"
check_probes 11 0
ip -6 rule del fwmark 0x2000000 lookup 205
run sync
grep -q 'IPv6 restored after lost:conflict' "$root/events"
iptables -t mangle -A mark_test -j MARK --set-mark 0xffffaaa
run sync
test "$(run details | tail -1)" = 'conflict active'
check_probes 0 11
iptables -t mangle -D mark_test -j MARK --set-mark 0xffffaaa
run sync
check_probes 11 11
# Exercise restart without launching a daemon. A busy firewall must not block DNS.
sed '/^start() {$/a\
 echo started; return 0' "$root/init" > "$root/restart"
(
 flock -x 9
 test "$(timeout 9 sh "$root/restart" restart 9>&-)" = started
 if timeout 9 sh "$root/init" isolation-off 9>&-; then exit 1; else test "$?" = 1; fi
) 9>"$XTABLES_LOCKFILE"
test -f "$root/etc/smartdns-manager/dns-isolation.enabled"
test -f "$active.4"
test -f "$active.6"
test "$(run status)" = active
run off
test ! -e "$root/etc/smartdns-manager/dns-isolation.enabled"
run off
test ! -e "$active.4"
test ! -e "$active.6"
check_probes 0 0
for fw in iptables ip6tables; do
 if "$fw" -t mangle -S | grep -q sdm-dns-; then exit 1; fi
done
echo 'isolation ok'
