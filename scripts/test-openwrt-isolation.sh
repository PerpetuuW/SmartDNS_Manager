#!/bin/sh
# SPDX-License-Identifier: MIT
set -eu
if [ "$#" = 0 ]; then
 exec unshare -n sh "$0" "$(readlink /proc/self/ns/net)"
fi
test "$(readlink /proc/self/ns/net)" != "$1"
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
export XTABLES_LOCKFILE="$root/xtables.lock"
mkdir -p "$root/etc/smartdns-manager" "$root/etc/init.d" "$root/var/run"
sed "s|/etc/|$root/etc/|g;s|/var/run/|$root/var/run/|g;s|/opt/|$root/opt/|g;s|/usr/bin/apk|$root/apk|g;s|/bin/opkg|$root/opkg|g" packaging/openwrt/smartdns-dns > "$root/init"
extra_command() { :; }
. "$root/init"
run() ( set +eu; isolation "$1" )
state() { run details | head -1; }
# Simulate an interrupted old release and a concurrent owner of the new lock.
active_test=$root/var/run/smartdns-dns-isolated
mkdir "$active_test.lock"
mkfifo "$root/hold"
(
 iso_detect() {
   read -r owner rest < /proc/self/stat
   echo "$owner" > "$root/owner"
   read -r ignored < "$root/hold"
 }
 run on
) &
holder=$!
for n in 1 2 3 4 5; do [ ! -s "$root/owner" ] || break; sleep 1; done
test -s "$root/owner"
if run sync; then exit 1; fi
if run off; then exit 1; fi
kill -KILL "$(cat "$root/owner")"
wait "$holder" || :
run sync
ip link set lo up
for family in 4 6; do
 ip "-$family" rule add fwmark 0xffffaaa lookup 82
 ip "-$family" rule add fwmark 0x3000000/0x3000000 lookup 82
done
ip addr add 198.18.0.1/32 dev lo
test "$(state)" = absent
if run on; then exit 1; fi
touch "$root/etc/init.d/d2k"
test "$(state)" = stopped
# Simulate missing ip rule and both native package managers, without network.
(
 export root
 ip() { [ -f "$root/installed" ] && command ip "$@"; }
 test "$(state)" = no_pm:ip-full
 for tool in apk opkg; do
   cat > "$root/$tool" <<'EOF'
#!/bin/sh
echo "$*" >> "$root/requests"
case "$1" in
 update) test ! -f "$root/offline";;
 add|install) test "$2" = ip-full && touch "$root/installed";;
 *) exit 1;;
esac
EOF
   chmod +x "$root/$tool"
   test "$(state)" = missing:ip-full
   test ! -e "$root/requests"
   touch "$root/offline"
   if run on; then exit 1; fi
   rm "$root/offline"
   run on
   if [ "$tool" = apk ]; then verb=add; else verb=install; fi
   test "$(tail -1 "$root/requests")" = "$verb ip-full"
   test "$(state)" = stopped
   rm "$root/installed" "$root/requests"
   if run sync; then exit 1; fi
   test ! -e "$root/requests"
   run off
   rm "$root/$tool"
 done
)
run on
nft -f - <<'EOF'
table inet d2k {
 chain out {
  type filter hook postrouting priority mangle; policy accept;
  udp dport 5533 counter comment "other-out"
 }
 chain in_input {
  type filter hook input priority mangle; policy accept;
  udp sport 5533 counter comment "other-in"
 }
}
EOF
# Enabled before these chains appeared. The panel must identify the missing rule.
test "$(run details | tail -1)" = "missing_in missing_in nft"
run sync
run sync
test "$(state)" = active
test "$(nft list table inet d2k | grep -c sdm-dns)" = 2
traffic() {
 python3 - <<'PY'
import socket
s=socket.socket(type=socket.SOCK_DGRAM)
s.bind(('198.18.0.1',5533))
for mark in (0x1000000,0):
 with socket.socket(type=socket.SOCK_DGRAM) as c:
  c.settimeout(1)
  c.setsockopt(socket.SOL_SOCKET,socket.SO_MARK,mark)
  c.sendto(b'q',s.getsockname())
  data,addr=s.recvfrom(16)
  s.sendto(data,addr)
  assert c.recv(16)==data
PY
}
traffic
nft list table inet d2k
test "$(nft list table inet d2k | grep 'counter packets 1 ' | grep -c other-)" = 2
nft add chain inet d2k mark_test
nft 'add rule inet d2k mark_test meta mark 0xffffaaa return'
test "$(state)" = active
nft 'add rule inet d2k mark_test meta mark & 0x03000000 == 0x01000000 return'
active=$root/var/run/smartdns-dns-isolated
run sync
test "$(cat "$active.4")" = 0x02000000
test "$(cat "$active.6")" = 0x02000000
test "$(state)" = active
nft flush chain inet d2k mark_test
nft 'add rule inet d2k mark_test meta mark set 0xffffaaa'
run sync
test "$(cat "$active.4")" = 0x10000000
nft flush chain inet d2k mark_test
nft 'add rule inet d2k mark_test meta nfproto ipv4 meta mark set 0xfeffffff'
nft 'add rule inet d2k mark_test meta nfproto ipv6 meta mark set 0xfdffffff'
run sync
test "$(state)" = active
test "$(cat "$active.4")" = 0x01000000
test "$(cat "$active.6")" = 0x02000000
test "$(nft list table inet d2k | grep -c sdm-dns)" = 4
ip -4 rule add fwmark 0x1000000 lookup 81
run sync
test "$(state)" = partial
test ! -e "$active.4"
test -e "$active.6"
ip -6 rule add fwmark 0x2000000 lookup 81
if run sync; then exit 1; fi
test "$(state)" = conflict
! nft list table inet d2k | grep -q sdm-dns
ip -4 rule del fwmark 0x1000000 lookup 81
ip -6 rule del fwmark 0x2000000 lookup 81
nft flush chain inet d2k mark_test
run sync
test "$(state)" = active
nft flush chain inet d2k out
run sync
test "$(state)" = active
run off
! nft list table inet d2k | grep -q sdm-dns
nft list table inet d2k | grep -q other-in
nft delete table inet d2k
for fw in iptables ip6tables; do
 "$fw" -t mangle -N D2K_OUT
 "$fw" -t mangle -N D2K_IN
 "$fw" -t mangle -A POSTROUTING -j D2K_OUT
 "$fw" -t mangle -A INPUT -j D2K_IN
 "$fw" -t mangle -A D2K_OUT -p udp --dport 5533 -m comment --comment other-out -j RETURN
 "$fw" -t mangle -A D2K_IN -p udp --sport 5533 -m comment --comment other-in -j RETURN
done
test "$(state)" = ready
run on
run sync
test "$(state)" = active
traffic
iptables -t mangle -nvL | grep other-
test "$(iptables -t mangle -nvL | awk '/other-/ && $1==1 {n++} END {print n}')" = 2
ip -4 rule add fwmark 0x1000000 lookup 81
run sync
test "$(state)" = active
test "$(cat "$active.4")" = 0x02000000
test "$(cat "$active.6")" = 0x02000000
iptables -t mangle -A D2K_OUT -j MARK --or-mark 0xffffffff
run sync
test "$(state)" = partial
! iptables -t mangle -S | grep -q sdm-dns
iptables -t mangle -D D2K_OUT -j MARK --or-mark 0xffffffff
ip -4 rule del fwmark 0x1000000 lookup 81
run sync
test "$(state)" = active
(
 iptables() { return 4; }
 ip6tables() { return 4; }
 test "$(state)" = busy
 if run sync; then exit 1; fi
 test -f "$root/var/run/smartdns-dns-isolated.4"
)
test "$(state)" = active
run off
for fw in iptables ip6tables; do
 ! "$fw" -t mangle -S | grep -q sdm-dns
 "$fw" -t mangle -S | grep -q other-in
done
echo "OpenWrt isolation OK"
