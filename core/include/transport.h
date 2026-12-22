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

enum dnssec_status { DNSSEC_UNKNOWN, DNSSEC_VALIDATING, DNSSEC_REJECTED, DNSSEC_LOCAL };

struct upstream_health {
    struct tls_failure tls_error, probe_error;
    time_t probe_error_at;
    bool probe_error_active;
    uint8_t http_version, probe_http_version;
    uint64_t watchdog_until_ms;
    bool watchdog_ok;
    uint64_t checks, failures, latency_ms, timeouts;
    unsigned connect_ms, exchange_ms, probe_average_ms, success_ms;
    uint8_t probe_samples, faster_probes;
    bool timed_out, reused, connected, certificate_error;
    time_t checked, last_success, last_failure;
    bool failed;
    enum dnssec_status dnssec;
    uint64_t dnssec_until, dnssec_retry;
};
static inline enum dnssec_status upstream_dnssec_status(const struct upstream_health *h,uint64_t now) {
    return now<h->dnssec_until ? h->dnssec : DNSSEC_UNKNOWN;
}
struct address_timing {
    char ip[INET6_ADDRSTRLEN];
    unsigned timeout_ms, tcp_ms, tls_ms, exchange_ms;
    bool open, cancelled;
};
struct exchange_trace {
    /* 16 bootstrap addresses, a reused connection and one fresh retry. */
    struct address_timing addresses[18];
    unsigned count, timeout_ms;
};
struct upstream {
    struct exchange_trace *trace; /* borrowed for one journalled request */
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
    uint8_t ai_tls_uses;
    unsigned isolation_mark;
};
/* Only a client exchange on an already open DNS-AI TLS socket earns the
 * longer burst window. One-off sessions keep their short idle timeout. */
static inline unsigned upstream_idle_ms(const struct upstream *s, bool extra_slot) {
    if (!extra_slot && !s->short_idle) return 90000U;
    return s->ai_tls_uses>=2 ? 45000U : 12000U;
}
#define SDM_ISOLATION_BIT 0x01000000U
#define SDM_ISOLATION_ACTIVE "/opt/var/run/smartdns-dns-isolated"
#define SDM_ISOLATION_V4 SDM_ISOLATION_ACTIVE ".4"
#define SDM_ISOLATION_V6 SDM_ISOLATION_ACTIVE ".6"
unsigned dns_isolation_mark(bool v6);
int dns_mark_upstream(int fd, const char *ip, unsigned *applied_mark);
bool dns_answer_addresses(const uint8_t *wire,size_t size,
                          char found[16][INET6_ADDRSTRLEN],size_t *count,uint32_t *ttl,
                          bool public_only);
struct pool_choice {
    size_t index;
    uint64_t switched_ms;
    const char *reason;
};
void upstream_select_health(struct pool_choice *choice, struct upstream_health **samples,
                            size_t count, size_t measured, uint64_t now);
void upstream_select(struct pool_choice *choice, struct upstream *servers, size_t count,
                     size_t measured, uint64_t now);
struct bootstrap_servers {
    const char **addresses;
    size_t count;
};
void upstream_key(const struct upstream *, char key[2048]);
int upstream_init(struct upstream *server, const char *url);
void upstream_free(struct upstream *server);
void upstream_disconnect(struct upstream *server);
int transport_init(const char *cafile);
void transport_cleanup(void);
SSL_CTX *transport_tls_context(void);
uint64_t dns_now_ms(void);
int dns_wait(int fd, short events, uint64_t deadline);
void dns_on_wait(uint64_t at,void (*callback)(void *),void *arg);
uint64_t dns_wait_slice(uint64_t now,uint64_t remaining);
void dns_set_cancel_fd(int fd);
bool dns_cancelled(void);
/* A validated SERVFAIL/REFUSED reply is available in answer. Other nonzero
 * returns denote a failed transport or invalid packet, with no usable reply. */
enum { UPSTREAM_DNS_ERROR = 1, UPSTREAM_PEER_CLOSED = -3, UPSTREAM_STREAM_REJECTED = -4 };
bool upstream_recovery_probe(struct upstream *,const struct bootstrap_servers *,
                             uint8_t answer[DNS_MAX_PACKET],uint64_t deadline);
bool dns_unsigned_reply(struct upstream *server, const struct bootstrap_servers *bootstrap,
                        const char *cafile, uint8_t *answer, size_t length,
                        unsigned *probes, uint64_t deadline);
enum dnssec_status dnssec_probe(struct upstream *,const struct bootstrap_servers *,
                               const char *,uint64_t);
int upstream_exchange(struct upstream *server, const struct bootstrap_servers *bootstrap,
                      const char *cafile, const uint8_t *query, size_t length,
                      uint8_t answer[DNS_MAX_PACKET], size_t *answer_length,
                      uint64_t deadline);
int bootstrap_exchange(const char *server, const uint8_t *query, size_t length,
                       uint8_t answer[DNS_MAX_PACKET], size_t *answer_length, uint64_t deadline);
int bootstrap_exchange_udp(const char *server, const uint8_t *query, size_t length,
                       uint8_t answer[DNS_MAX_PACKET], size_t *answer_length);
int quic_exchange(struct upstream *server, const char *ip,
                 const uint8_t *query, size_t length,
                 uint8_t *answer, size_t *answer_length, uint64_t deadline);
void quic_close(void *state);
void quic_maintain(struct upstream *server);
#endif
