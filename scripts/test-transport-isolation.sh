#!/bin/sh
# SPDX-License-Identifier: MIT
# Run from the repository root as root under Linux.
set -eu
if [ "${1:-}" != --isolated ]; then
    exec unshare -m -n --propagation private sh "$0" --isolated \
        "$(readlink /proc/self/ns/mnt)" "$(readlink /proc/self/ns/net)" \
        "${1:-work/build/amd64/cmake/smartdns-core}" \
        "${2:-work/build/amd64/cmake/test_ai_dns}"
fi
test "$(readlink /proc/self/ns/mnt)" != "$2"
test "$(readlink /proc/self/ns/net)" != "$3"
mount -t tmpfs -o mode=755 tmpfs /opt
mount -t tmpfs -o mode=755 tmpfs /run
ip link set lo up
ip addr add 8.8.8.8/32 dev lo
ip addr add 1.1.1.1/32 dev lo
ip -6 addr add 2001:4860:4860::8888/128 dev lo nodad
python3 scripts/test-transport-isolation.py "$4" "$5" keenetic
# Exercise the exact OpenWrt paths without creating files in the host /etc.
mount -t tmpfs -o mode=755 tmpfs /etc
touch /etc/openwrt_release
python3 scripts/test-transport-isolation.py "$4" "$5" openwrt
