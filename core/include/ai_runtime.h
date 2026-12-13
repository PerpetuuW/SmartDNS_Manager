/* SPDX-License-Identifier: MIT */
#ifndef SMARTDNS_AI_RUNTIME_H
#define SMARTDNS_AI_RUNTIME_H
#include "core.h"

/* Owned by the DNS process. All calls are serialized by cache_lock. */
struct ai_circuit {
    uint64_t until;
    unsigned failures;
};
/* Only completed primary exchanges are sampled, under cache_lock. */
struct ai_window {
    uint64_t at[8];
    unsigned next, count, errors;
};
void ai_sample(struct ai_window *,bool,uint64_t);
bool ai_unstable(const struct ai_window *,uint64_t);
struct ai_runtime {
    struct ai_window recent;
    struct ai_circuit primary, reserve[AI_STANDBYS];
    uint64_t retry_at;
    uint64_t revision;
};
bool ai_blocked(const struct ai_circuit *,uint64_t);
void ai_outcome(struct ai_circuit *,bool,uint64_t);

struct dns_flight {
    struct dns_flight *next;
    uint64_t generation;
    unsigned profile, refs;
    bool done;
    size_t size, length, ptr_key_size;
    uint8_t *reply;
    const char *path, *origin;
    char *upstream;
    uint8_t query[];
};
bool flight_exact(const struct dns_flight *,const uint8_t *,size_t);
struct dns_flight *flight_join(unsigned,uint64_t,const uint8_t *,size_t,const uint8_t *,size_t,bool *);
void flight_finish(struct dns_flight *,const uint8_t *,size_t,const char *,const char *,const char *);
void flight_release(struct dns_flight *);
#endif
