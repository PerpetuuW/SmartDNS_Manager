/* SPDX-License-Identifier: MIT */
#ifndef SMARTDNS_DEFAULT_UPSTREAMS_H
#define SMARTDNS_DEFAULT_UPSTREAMS_H
#define SDM_DEFAULT_UPSTREAM "quic://dns.quad9.net"
static const char *const sdm_default_fallbacks[] = {
    /* Keep both TCP reserves within the first request attempt budget. */
    "tls://one.one.one.one", "tls://dns.google",
    "https://dns.google/dns-query",
    "quic://p0.freedns.controld.com", "quic://dns.nextdns.io",
    "quic://dns.comss.one", "quic://dns.adguard-dns.com",
    "quic://dns.alidns.com:853", "quic://doq.ffmuc.net"
};
#endif
