/* SPDX-License-Identifier: MIT */
#ifndef SMARTDNS_AI_RUNTIME_H
#define SMARTDNS_AI_RUNTIME_H
#include "core.h"
#include <stdatomic.h>

/* Owned by the DNS process. All calls are serialized by cache_lock. */
struct ai_circuit {
    uint64_t until;
    unsigned failures;
    uint8_t recent_errors;
};
/* Only completed primary exchanges are sampled, under cache_lock. */
struct ai_window {
    uint64_t at[8];
    unsigned next, count, errors, timeouts;
};
void ai_sample(struct ai_window *,bool,bool,uint64_t);
bool ai_slow_transport(const struct ai_window *,uint64_t);
bool ai_unstable(const struct ai_window *,uint64_t);
/* Separately from the eight exchanges used for routing, keep the current
 * 30-second interval and nine preceding ones for the active primary. */
struct ai_interval { uint32_t tick, exchanges, timeouts; };
struct ai_quality { struct ai_interval slots[10]; };
void ai_record_client(struct ai_quality *,bool,uint64_t);
struct ai_interval ai_client_totals(const struct ai_quality *,uint64_t);
struct ai_runtime {
    struct ai_window recent;
    struct ai_circuit primary, reserve[AI_STANDBYS];
    bool transport_failed;
    uint64_t retry_at;
    uint64_t revision;
};
uint64_t ai_attempt_deadline(uint64_t now,uint64_t deadline,unsigned pos,unsigned count);
bool ai_blocked(const struct ai_circuit *,uint64_t);
unsigned ai_penalty(const struct ai_circuit *);
void ai_outcome(struct ai_circuit *,bool,uint64_t);

struct dns_flight {
    struct dns_flight *next;
    uint64_t generation;
    unsigned profile, refs;
    atomic_bool done;
    uint64_t completed_ms;
    size_t size, length, ptr_key_size;
    uint8_t *reply;
    const char *path, *origin;
    char *upstream;
    uint8_t query[];
};
bool flight_exact(const struct dns_flight *,const uint8_t *,size_t);
/* A null owner joins an existing question only. */
struct dns_flight *flight_join(unsigned,uint64_t,const uint8_t *,size_t,const uint8_t *,size_t,bool *);
void flight_finish(struct dns_flight *,const uint8_t *,size_t,const char *,const char *,const char *);
void flight_release(struct dns_flight *);
#endif
