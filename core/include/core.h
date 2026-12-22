/* SPDX-License-Identifier: MIT */
#ifndef SMARTDNS_CORE_H
#define SMARTDNS_CORE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DNS_MAX_PACKET 65535
#define DNS_REQUEST_TIMEOUT_MS 8000
#define DNS_MAX_NAME 254
#define DNS_AI_SERVICE_COUNT 5U
#define DNS_AI_OPENROUTER (1U << 4)
#define DNS_AI_GEMINI (1U << 2)
#define DNS_AI_GROK (1U << 3)
#define DNS_AI_SERVICE_MASK ((1U << DNS_AI_SERVICE_COUNT) - 1U)
#define DNS_AI_LEGACY_PROFILE_COUNT 40U
#define DNS_AI_PROFILE_COUNT (4U * DNS_AI_LEGACY_PROFILE_COUNT)
#define DNS_AI_STATE_LIMIT (512U << 10)
#ifndef AI_RECOVERY_CLIENT_MS
#define AI_RECOVERY_CLIENT_MS 1500U
#endif
#define AI_HEDGE_MS 225U
#define AI_COLD_MIN_MS 450U
#define AI_WARM_MIN_MS 150U
#define REPLY_MARGIN_MS 50U
#define AI_EXCHANGE_MS (AI_RECOVERY_CLIENT_MS - REPLY_MARGIN_MS)
#define AI_STANDBYS 3U
unsigned dns_ai_profile(const char *text);

/* Preserve the legacy IDs written to snapshots and to the resolver state. */
static inline unsigned dns_ai_profile_id(unsigned services, unsigned transport) {
    return (services & (DNS_AI_GROK - 1U)) + DNS_AI_GROK * transport +
           (services / DNS_AI_GROK) * DNS_AI_LEGACY_PROFILE_COUNT;
}
static inline unsigned dns_ai_services(unsigned profile) {
    return (profile % DNS_AI_GROK) | ((profile / DNS_AI_LEGACY_PROFILE_COUNT) * DNS_AI_GROK);
}
static inline unsigned dns_ai_transport(unsigned profile) {
    return profile % DNS_AI_LEGACY_PROFILE_COUNT / DNS_AI_GROK;
}

struct dns_ai_profiles { uint64_t legacy, grok, openrouter, mixed; };
static inline bool dns_ai_profiles_any(struct dns_ai_profiles p) {
    return p.legacy || p.grok || p.openrouter || p.mixed;
}
static inline bool dns_ai_profiles_have(struct dns_ai_profiles p, unsigned id) {
    const uint64_t banks[]={p.legacy,p.grok,p.openrouter,p.mixed};
    return id<DNS_AI_PROFILE_COUNT &&
        (banks[id/DNS_AI_LEGACY_PROFILE_COUNT] & (UINT64_C(1) << (id % DNS_AI_LEGACY_PROFILE_COUNT)));
}
static inline void dns_ai_profiles_add(struct dns_ai_profiles *p, unsigned id) {
    uint64_t *banks[]={&p->legacy,&p->grok,&p->openrouter,&p->mixed};
    if(id<DNS_AI_PROFILE_COUNT)
        *banks[id/DNS_AI_LEGACY_PROFILE_COUNT] |= UINT64_C(1) << (id % DNS_AI_LEGACY_PROFILE_COUNT);
}

struct dns_question {
    char name[DNS_MAX_NAME];
    uint16_t type, class_id;
    size_t end;
};
uint16_t dns_u16(const uint8_t *p);
uint32_t dns_u32(const uint8_t *p);
void dns_put16(uint8_t *p, uint16_t n);
void dns_put32(uint8_t *p, uint32_t n);
/* With no output buffer, validate the wire name without converting its labels to text. */
int dns_name(const uint8_t *packet, size_t length, size_t *offset,
             char name[DNS_MAX_NAME]);
int dns_question(const uint8_t *packet, size_t length, struct dns_question *q);
size_t dns_make_question(uint8_t packet[512], const char *name, uint16_t type, uint16_t id);
int dns_age(uint8_t *packet, size_t length, uint32_t age, uint32_t *ttl);
int dns_validate(const uint8_t *packet,size_t length);
size_t dns_udp_limit(const uint8_t *packet,size_t length);
/* A second resolver can implement an ordinary recursive QUERY that the first declined. */
static inline bool dns_retry_notimp(const uint8_t *query,unsigned rcode) {
    return rcode==4 && (query[2]&0x79)==1; /* opcode QUERY, RD set */
}
enum dns_failure_kind { DNS_FAILURE_STOP, DNS_FAILURE_OPAQUE, DNS_FAILURE_TEMPORARY };
enum dns_failure_kind dns_classify_servfail(const uint8_t *packet, size_t length);
unsigned dns_validation_ede(const uint8_t *packet, size_t length);
bool dns_service_marker(const char *name);
bool dns_public_address(const char *address);

struct host_row {
    char *name;
    uint8_t address[16];
    uint8_t family;
};
struct host_meta {
    char *name, *value;
    char kind;
};
struct host_table {
    struct host_row *rows;
    size_t count;
    struct host_meta *meta;
    size_t meta_count, fragment_count;
    bool has_inclusive;
    char *text;
    bool local_disabled, has_group_routes;
    struct dns_ai_profiles ai_profiles;
    char *ai_routes[DNS_AI_PROFILE_COUNT];
    char *ai_standby[DNS_AI_PROFILE_COUNT][AI_STANDBYS];
    int64_t ai_standby_until[DNS_AI_PROFILE_COUNT][AI_STANDBYS];
    int64_t ai_verified[DNS_AI_PROFILE_COUNT];
    bool ai_service_failed[DNS_AI_PROFILE_COUNT];
};
int hosts_load(const char *path, struct host_table *out, char *error, size_t capacity);
void hosts_free(struct host_table *table);
/* 1 = local reply, 0 = upstream required, -1 = malformed packet or no space. */
int hosts_answer(const struct host_table *table, const uint8_t *query, size_t length,
                 uint8_t *reply, size_t capacity, size_t *reply_length,
                 const char **rule, const char **exclusion);
const char *hosts_metadata(const struct host_table *table, const char *name, char kind);
const char *hosts_exclusion(const struct host_table *table,const char *name);
bool hosts_pattern_matches(const char *pattern, const char *name);
const char *hosts_route(const struct host_table *table, const char *name, const char **group);
#endif
