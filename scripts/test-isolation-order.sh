#!/bin/sh
# SPDX-License-Identifier: MIT
# No daemon, host firewall, package installation or router required.
set -eu
if [ "${1:-}" != --isolated ]; then
 exec unshare -m -n --propagation private sh "$0" --isolated "$(readlink /proc/self/ns/net)"
fi
test "$(readlink /proc/self/ns/net)" != "$2"
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
export XTABLES_LOCKFILE="$root/xtables.lock"
mkdir -p "$root/etc/smartdns-manager" "$root/var/run" "$root/bin" "$root/var/log"
touch "$root/etc/smartdns-manager/dns-isolation.enabled"
active=$root/var/run/smartdns-dns-isolated
ln -s /bin/true "$root/bin/logger"
for tool in iptables ip6tables; do ln -s "$(command -v "$tool-legacy")" "$root/bin/$tool"; done
export PATH="$root/bin:$PATH"
sed "s|/opt/|$root/|g;s/\[ -f \"\$wanted\" \] \&\& alive/[ -f \"\$wanted\" ]/" packaging/keenetic/smartdns-dns > "$root/init"
sed -n '/^iso_detect() {$/,$p' packaging/openwrt/smartdns-dns | sed "s|/etc/smartdns-manager/|$root/etc/smartdns-manager/|g;s|/var/run/smartdns-dns-|$root/var/run/smartdns-dns-|g" > "$root/wrt"
echo 'isolation "$1"' >> "$root/wrt"
run() {
 if [ "$platform" = keenetic ]; then sh "$root/init" "isolation-$1"; else sh "$root/wrt" "$1"; fi
}
for platform in keenetic openwrt; do
 for fw in iptables ip6tables; do
   "$fw" -t mangle -N D2K_IN
   "$fw" -t mangle -N D2K_OUT
 done
 run sync
 for proto in tcp udp; do
   iptables -t mangle -I D2K_IN -s 127.0.0.1 -p "$proto" --sport 8853 -j RETURN
   iptables -t mangle -I D2K_OUT -d 127.0.0.1 -p "$proto" --dport 8853 -m mark ! --mark 0x2e -j RETURN
 done
 before=$(iptables -t mangle -S)
 run details | grep -qx active
 rm "$active.4"
 run sync
 test -f "$active.4"
 test "$before" = "$(iptables -t mangle -S)"
 iptables -t mangle -D D2K_OUT 4
 run details | grep -q '^missing_out active'
 run sync
 run details | grep -qx active
 for chain in D2K_IN D2K_OUT; do
   iptables -t mangle -I "$chain" -p tcp --dport 443 -j RETURN
   before=$(iptables -t mangle -S)
   run details | grep -q "^order_$(echo "${chain#D2K_}" | tr A-Z a-z) active"
   test "$before" = "$(iptables -t mangle -S)"
   run sync
   run details | grep -qx active
   test "$(iptables -t mangle -S | grep -c sdm-dns-)" = 3
   test "$(iptables -t mangle -S | grep -v sdm-dns-)" = "$(echo "$before" | grep -v sdm-dns-)"
 done
 # Swap both directions at once, including a non-loopback port 8853.
 iptables -t mangle -I D2K_IN -p tcp --sport 8853 -j RETURN
 iptables -t mangle -I D2K_OUT -p tcp --dport 8853 -j RETURN
 run details | grep -q '^order_both active'
 run sync
 run details | grep -qx active
 test "$(iptables -t mangle -S | grep -c sdm-dns-)" = 3
 run off
 for fw in iptables ip6tables; do
   "$fw" -t mangle -F D2K_IN
   "$fw" -t mangle -F D2K_OUT
   "$fw" -t mangle -X D2K_IN
   "$fw" -t mangle -X D2K_OUT
 done
 touch "$root/etc/smartdns-manager/dns-isolation.enabled"
 echo "$platform xtables OK"
done
nft add table inet d2k
nft add chain inet d2k out
nft add chain inet d2k in_input
run sync
nft insert rule inet d2k out ip daddr 127.0.0.1 tcp dport 8853 return
nft insert rule inet d2k in_input ip saddr 127.0.0.1 tcp sport 8853 return
before=$(nft -a list table inet d2k)
run sync
test "$before" = "$(nft -a list table inet d2k)"
nft insert rule inet d2k out tcp dport 443 return
run details | grep -q '^order_out order_out nft'
nft insert rule inet d2k in_input tcp sport 443 return
run details | grep -q '^order_both order_both nft'
run sync
run details | grep -qx active
test "$(nft list table inet d2k | grep -c sdm-dns-)" = 2
nft list table inet d2k | grep -q 'tcp dport 443 return'
echo 'openwrt nftables OK'
