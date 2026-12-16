/* SPDX-License-Identifier: MIT */
#ifndef SMARTDNS_CACHE_H
#define SMARTDNS_CACHE_H
#include "core.h"
#include <time.h>
struct cache_item {
    uint8_t *wire;
    size_t size, key_size;
    uint64_t hash;
    time_t created, expires;
    char *upstream;
    const char *origin;
    unsigned ai_profile;
    bool refresh, normal_stale;
    uint8_t owner_profile; /* Includes HTTPS, negative and DNSSEC entries in route invalidation. */
};
struct dns_cache {
    struct cache_item *items;
    size_t capacity, cursor, used;
};
int cache_init(struct dns_cache *cache, size_t capacity);
void cache_clear_ai(struct dns_cache *,unsigned);
void cache_clear(struct dns_cache *cache);
void cache_free(struct dns_cache *cache);
void cache_prune(struct dns_cache *cache,time_t now);
void cache_mark_normal(struct dns_cache *,const uint8_t *,size_t);
int cache_stale_normal(struct dns_cache *,const uint8_t *,size_t,uint8_t *,size_t *,time_t);
const char *cache_stale_miss(struct dns_cache *,const uint8_t *,size_t,time_t);
void cache_mark_ai(struct dns_cache *,const uint8_t *,size_t,unsigned);
int cache_stale_ai(struct dns_cache *,const uint8_t *,size_t,unsigned,uint8_t *,size_t *,time_t);
size_t cache_refresh_ai(struct dns_cache *,unsigned,uint8_t [512],time_t);
void cache_forget(struct dns_cache *,const uint8_t *,size_t);
void cache_set_trace(struct dns_cache *cache,const uint8_t *query,size_t length,
                     const char *origin,const char *upstream);
void cache_get_trace(struct dns_cache *cache,const uint8_t *query,size_t length,
                     const char **origin,const char **upstream);
int cache_get(struct dns_cache *cache, const uint8_t *query, size_t length,
              uint8_t *answer, size_t *answer_length, time_t now);
int cache_store(struct dns_cache *cache, const uint8_t *query, size_t length,
                const uint8_t *answer, size_t answer_length, time_t now, uint32_t max_ttl);
enum { PTR_KEY_CAP=512 };
size_t cache_ptr_key(const struct dns_question *,const uint8_t *,size_t,uint8_t [PTR_KEY_CAP]);
/* 1 stored, 2 already live (TTL unchanged), 0 ineligible, -1 out of memory. */
int cache_ptr_failure(struct dns_cache *,const uint8_t *,size_t,const uint8_t *,size_t,time_t,uint32_t,const char *);
int cache_client_reply(struct dns_cache *,const struct dns_question *,const uint8_t *,size_t,
                       uint8_t *,size_t *,time_t,const char **,const char **);
#endif
