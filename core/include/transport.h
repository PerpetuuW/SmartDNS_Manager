/* SPDX-License-Identifier: MIT */
#ifndef SMARTDNS_TRANSPORT_H
#define SMARTDNS_TRANSPORT_H
#include "core.h"
#include <openssl/ssl.h>
#include <time.h>
#include <arpa/inet.h>

/* Keep numeric evidence only. Render it when writing a log or an API reply. */
struct tls_failure {
    const char *stage;
    unsigned long code;
    long verify;
    int category, system;
    unsigned alert;
};
struct tls_failure tls_failure_capture(SSL *,const char *,int,int,unsigned);
const char *tls_failure_text(const struct tls_failure *,char *,size_t);

struct upstream_health {
    struct tls_failure tls_error, probe_error;
    time_t probe_error_at;
    bool probe_error_active;
    uint64_t checks, failures, latency_ms, timeouts;
    unsigned connect_ms, probe_average_ms;
    uint8_t probe_samples, faster_probes;
    bool timed_out, reused, connected, certificate_error;
    time_t checked, last_success, last_failure;
    bool failed;
};
struct upstream {
    char url[2048], host[256], port[6], path[1536];
    enum { DNS_DOQ, DNS_DOT, DNS_DOH, DNS_DOH3 } protocol;
    SSL *tls;
    int fd;
    void *quic;
    char addresses[16][INET6_ADDRSTRLEN];
    size_t address_count;
    uint64_t address_expires, last_used;
    struct upstream_health health;
    bool short_idle, public_only;
};
struct pool_choice {
    size_t index;
    uint64_t switched_ms;
    const char *reason;
};
void upstream_select(struct pool_choice *choice, struct upstream *servers, size_t count,
                     size_t measured, uint64_t now);
struct bootstrap_servers {
    const char **addresses;
    size_t count;
};
int upstream_init(struct upstream *server, const char *url);
void upstream_free(struct upstream *server);
void upstream_disconnect(struct upstream *server);
int transport_init(const char *cafile);
void transport_cleanup(void);
SSL_CTX *transport_tls_context(void);
uint64_t dns_now_ms(void);
int dns_wait(int fd, short events, uint64_t deadline);
bool dns_cancelled(void);
/* A validated SERVFAIL/REFUSED reply is available in answer. Other nonzero
 * returns denote a failed transport or invalid packet, with no usable reply. */
enum { UPSTREAM_DNS_ERROR = 1 };
bool dns_unsigned_reply(struct upstream *server, const struct bootstrap_servers *bootstrap,
                        const char *cafile, uint8_t *answer, size_t length,
                        unsigned *probes, uint64_t deadline);
int upstream_exchange(struct upstream *server, const struct bootstrap_servers *bootstrap,
                      const char *cafile, const uint8_t *query, size_t length,
                      uint8_t answer[DNS_MAX_PACKET], size_t *answer_length,
                      uint64_t deadline);
int bootstrap_exchange(const char *server, const uint8_t *query, size_t length,
                       uint8_t answer[DNS_MAX_PACKET], size_t *answer_length);
int bootstrap_exchange_udp(const char *server, const uint8_t *query, size_t length,
                       uint8_t answer[DNS_MAX_PACKET], size_t *answer_length);
int quic_exchange(struct upstream *server, const char *ip,
                 const uint8_t *query, size_t length,
                 uint8_t *answer, size_t *answer_length, uint64_t deadline);
void quic_close(void *state);
void quic_maintain(struct upstream *server);
#endif
