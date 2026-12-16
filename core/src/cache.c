/* SPDX-License-Identifier: MIT */
#include "cache.h"
#include <stdlib.h>
#include <string.h>

/* Keep short-lived failure markers out of the four-way answer table.
 * The tail is shared by all clients and never holds a reply packet. */
enum { PTR_SLOTS=16 };
static size_t slots(const struct dns_cache *cache) {
    return cache->capacity ? cache->capacity+PTR_SLOTS : 0;
}

/* Ignore the transaction ID, retain all other question flags and EDNS options. */
static uint64_t key_hash(const uint8_t *data, size_t length) {
    uint64_t hash = UINT64_C(14695981039346656037);
    for (size_t i = 2; i < length; i++) {
        hash ^= data[i]; hash *= UINT64_C(1099511628211);
    }
    return hash;
}
int cache_init(struct dns_cache *cache, size_t capacity) {
    memset(cache, 0, sizeof(*cache));
    if (!capacity) return 0;
    if (capacity > 1000000) return -1;
    cache->items = calloc(capacity+PTR_SLOTS, sizeof(*cache->items));
    if (!cache->items) return -1;
    cache->capacity = capacity;
    return 0;
}
void cache_clear(struct dns_cache *cache) {
    for (size_t i = 0; i < slots(cache); i++) {
        free(cache->items[i].wire);
        free(cache->items[i].upstream);
        memset(&cache->items[i], 0, sizeof(cache->items[i]));
    }
    cache->used = cache->cursor = 0;
}
void cache_clear_ai(struct dns_cache *cache,unsigned profile) {
    if (!profile) return;
    for (size_t i=0;i<cache->capacity;i++) {
        struct cache_item *item=&cache->items[i];
        if (!item->wire || item->owner_profile!=profile) continue;
        free(item->wire);
        free(item->upstream);
        memset(item,0,sizeof(*item));
        cache->used--;
    }
}
static bool discard_expired(const struct cache_item *item,time_t now) {
    unsigned grace=item->ai_profile ? 600 : item->normal_stale ? 60 : 0;
    return now>=item->expires && now-item->expires>=grace;
}
void cache_prune(struct dns_cache *cache,time_t now) {
    for (size_t i=0;i<slots(cache);i++) {
        struct cache_item *item=&cache->items[i];
        if (item->wire && (now<item->created ||
            discard_expired(item,now))) {
            free(item->wire); free(item->upstream);
            memset(item,0,sizeof(*item));
            if (i<cache->capacity) cache->used--;
        }
    }
}
void cache_free(struct dns_cache *cache) {
    cache_clear(cache); free(cache->items); memset(cache, 0, sizeof(*cache));
}
static struct cache_item *find(struct dns_cache *cache, const uint8_t *query,
                               size_t size, uint64_t hash) {
    if (!cache->capacity || size < 12) return NULL;
    /* Four-way bounded lookup avoids linear scans at the default 4096 entries. */
    for (size_t i = 0; i < 4 && i < cache->capacity; i++) {
        struct cache_item *item = &cache->items[(hash+i)%cache->capacity];
        if (item->wire && item->hash == hash && item->key_size == size &&
            !memcmp(item->wire+2, query+2, size-2)) return item;
    }
    return NULL;
}
void cache_forget(struct dns_cache *cache,const uint8_t *query,size_t length) {
    struct cache_item *item=find(cache,query,length,key_hash(query,length));
    if (!item) return;
    free(item->wire);
    free(item->upstream);
    memset(item,0,sizeof(*item));
    cache->used--;
}

/* Reuse existing bounded cache slots. Never extend signed answers, CD/DO
 * requests, negative results, or messages with client-specific EDNS options. */
static void mark_address(struct dns_cache *cache,const uint8_t *query,size_t length,unsigned profile) {
    struct cache_item *item=find(cache,query,length,key_hash(query,length));
    if (item) {
        item->owner_profile=(uint8_t)profile;
        item->normal_stale=false;
        item->ai_profile=0;
    }
    if (!item || length>512 || (query[3]&16)) return;
    struct dns_question q;
    if (dns_question(query,length,&q) || q.class_id!=1 || (q.type!=1 && q.type!=28)) return;
    if (length!=q.end && (length!=q.end+11 || query[q.end] || dns_u16(query+q.end+1)!=41 ||
        dns_u32(query+q.end+5) || dns_u16(query+q.end+9))) return;
    const uint8_t *r=item->wire+length;
    size_t n=item->size-length;
    if ((r[3]&63) || !dns_u16(r+6) || dns_question(r,n,&q)) return;
    size_t pos=q.end;
    bool address=false;
    unsigned count=dns_u16(r+6)+dns_u16(r+8)+dns_u16(r+10);
    for (unsigned i=0;i<count;i++) {
        if (dns_name(r,n,&pos,NULL) || pos+10>n) return;
        unsigned type=dns_u16(r+pos);
        if (type==41) {
            if (dns_u32(r+pos+4) || dns_u16(r+pos+8)) return;
        } else if (type!=1 && type!=28 && type!=5 && type!=2) return;
        if (i<dns_u16(r+6) && type==q.type) address=true;
        pos+=10+dns_u16(r+pos+8);
    }
    if (address) {
        item->ai_profile=profile;
        item->normal_stale=!profile;
    }
}
void cache_mark_ai(struct dns_cache *cache,const uint8_t *query,size_t length,unsigned profile) {
    if (profile) mark_address(cache,query,length,profile);
}
void cache_mark_normal(struct dns_cache *cache,const uint8_t *query,size_t length) {
    if (length>=12 && !(query[3]&0x30)) mark_address(cache,query,length,0);
}

static int stale_address(struct dns_cache *cache,const uint8_t *query,size_t size,unsigned profile,
                   uint8_t *answer,size_t *length,time_t now) {
    struct cache_item *item=find(cache,query,size,key_hash(query,size));
    if (!item || item->ai_profile!=profile || (!profile && !item->normal_stale) ||
        now<item->expires || discard_expired(item,now)) return 0;
    *length=item->size-size;
    memcpy(answer,item->wire+size,*length);
    uint32_t ttl;
    if (dns_age(answer,*length,UINT32_MAX,&ttl)) return 0;
    dns_put16(answer,dns_u16(query));
    item->refresh=profile!=0;
    return 1;
}

int cache_stale_ai(struct dns_cache *cache,const uint8_t *query,size_t size,unsigned profile,
                   uint8_t *answer,size_t *length,time_t now) {
    return profile && stale_address(cache,query,size,profile,answer,length,now);
}
const char *cache_stale_miss(struct dns_cache *cache,const uint8_t *query,size_t size,time_t now) {
    struct dns_question q;
    if (!cache->capacity) return "disabled";
    if (dns_question(query,size,&q) || (q.type!=1 && q.type!=28)) return "type";
    struct cache_item *item=find(cache,query,size,key_hash(query,size));
    if (!item) return "missing";
    if (!item->normal_stale) return "ineligible";
    return discard_expired(item,now) ? "expired" : "unusable";
}

int cache_stale_normal(struct dns_cache *cache,const uint8_t *query,size_t size,
                       uint8_t *answer,size_t *length,time_t now) {
    return stale_address(cache,query,size,0,answer,length,now);
}

size_t cache_refresh_ai(struct dns_cache *cache,unsigned profile,uint8_t query[512],time_t now) {
    for (size_t i=0;i<cache->capacity;i++) {
        struct cache_item *item=&cache->items[i];
        if (item->refresh && item->ai_profile==profile && now>=item->expires &&
            now-item->expires<600 && item->key_size<=512) {
            item->refresh=false;
            memcpy(query,item->wire,item->key_size);
            return item->key_size;
        }
    }
    return 0;
}

void cache_set_trace(struct dns_cache *cache,const uint8_t *query,size_t length,
                     const char *origin,const char *upstream) {
    struct cache_item *item=find(cache,query,length,key_hash(query,length));
    if (!item) return;
    free(item->upstream);
    item->upstream=strdup(upstream ? upstream : "");
    item->origin=origin;
}
void cache_get_trace(struct dns_cache *cache,const uint8_t *query,size_t length,
                     const char **origin,const char **upstream) {
    struct cache_item *item=find(cache,query,length,key_hash(query,length));
    *origin=item && item->origin ? item->origin : "";
    *upstream=item && item->upstream ? item->upstream : "";
}
int cache_get(struct dns_cache *cache, const uint8_t *query, size_t length,
              uint8_t *answer, size_t *answer_length, time_t now) {
    struct cache_item *item = find(cache, query, length, key_hash(query, length));
    if (!item || now < item->created || now >= item->expires) return 0;
    size_t size = item->size-item->key_size;
    memcpy(answer, item->wire+item->key_size, size);
    uint32_t ttl;
    if (dns_age(answer, size, (uint32_t)(now-item->created), &ttl)) return 0;
    dns_put16(answer, dns_u16(query));
    *answer_length = size;
    return 1;
}
int cache_store(struct dns_cache *cache, const uint8_t *query, size_t length,
                const uint8_t *answer, size_t answer_length, time_t now, uint32_t max_ttl) {
    if (!cache->capacity || length < 12 || answer_length < 12 ||
        length > DNS_MAX_PACKET || answer_length > DNS_MAX_PACKET) return 0;
    unsigned flags = dns_u16(answer+2), rcode = flags & 15;
    if ((flags & 0x0200) || (rcode != 0 && rcode != 3)) return 0;
    /* NODATA needs an authority SOA. A referral, bare NOERROR or an
     * unrelated authority RR must not establish an IPv6 negative TTL. */
    struct dns_question q;
    size_t soa_ttl=0;
    if (!rcode && !dns_u16(answer+6) && !dns_question(query,length,&q) && q.type==28) {
        struct dns_question echoed;
        if (dns_question(answer,answer_length,&echoed) || echoed.type!=28 ||
            echoed.class_id!=q.class_id || strcmp(echoed.name,q.name)) return 0;
        size_t pos=echoed.end;
        for (unsigned i=0;i<dns_u16(answer+8);i++) {
            char owner[DNS_MAX_NAME];
            if (dns_name(answer,answer_length,&pos,owner) || pos+10>answer_length) return 0;
            if (dns_u16(answer+pos)==6 && dns_u16(answer+pos+2)==q.class_id) {
                size_t n=strlen(q.name),z=strlen(owner);
                if (soa_ttl || z>n || (z && (strcmp(q.name+n-z,owner) ||
                    (n>z && q.name[n-z-1]!='.')))) return 0;
                soa_ttl=pos+4;
            }
            pos+=10+dns_u16(answer+pos+8);
        }
        if (!soa_ttl) return 0;
    }
    uint8_t *data = malloc(length+answer_length);
    if (!data) return -1;
    memcpy(data, query, length);
    uint32_t ttl;
    memcpy(data+length, answer, answer_length);
    if (dns_age(data+length, answer_length, 0, &ttl)) { free(data); return 0; }
    if (ttl > max_ttl) ttl = max_ttl;
    if (!ttl) { free(data); return 0; }
    if (soa_ttl) dns_put32(data+length+soa_ttl,ttl);
    uint64_t hash = key_hash(query, length);
    struct cache_item *victim = find(cache, query, length, hash);
    if (!victim) {
        for (size_t i = 0; i < 4 && i < cache->capacity; i++) {
            struct cache_item *item = &cache->items[(hash+i)%cache->capacity];
            /* An expired address can still cover an outage. Look through
             * all four ways before evicting it, without displacing fresh data. */
            if (!item->wire || discard_expired(item,now)) {
                victim=item;
                break;
            }
            if (!victim || item->expires < victim->expires) victim = item;
        }
    }
    if (!victim) { free(data); return -1; }
    if (!victim->wire) cache->used++;
    free(victim->wire);
    free(victim->upstream);
    *victim = (struct cache_item){.wire=data,.size=length+answer_length,.key_size=length,
                                .hash=hash,.created=now,.expires=now+ttl};
    return 1;
}

/* A failure marker is not a DNS answer. Ignore transport-only changes made
 * by proxies, but never mix RD, AD, DO, or client-specific subnet policy.
 * The QR bit puts the marker outside the namespace of ordinary questions. */
size_t cache_ptr_key(const struct dns_question *q,const uint8_t *p,size_t n,
                      uint8_t key[PTR_KEY_CAP]) {
    size_t name_len=strlen(q->name);
    if (q->type!=12 || q->class_id!=1 || !*q->name || (dns_u16(p+2)&~0x0120U) ||
        dns_u32(p+6) || q->end!=name_len+18) return 0;
    size_t used=12+name_len+1;
    memcpy(key+12,q->name,name_len+1);
    size_t pos=q->end;
    unsigned flags=0;
    if (dns_u16(p+10)) {
        if (dns_u16(p+10)!=1 || n<pos+11 || p[pos] || dns_u16(p+pos+1)!=41 ||
            (dns_u32(p+pos+5)&~0x8000U) || pos+11+dns_u16(p+pos+9)!=n) return 0;
        flags=1U | (p[pos+7]&128U);
        pos+=11;
        while (pos<n) {
            if (n-pos<4) return 0;
            unsigned code=dns_u16(p+pos), len=dns_u16(p+pos+2);
            pos+=4;
            if (len>n-pos) return 0;
            /* Keep all non-transport options byte-for-byte, including
             * their type and length. Never return their values on a hit. */
            if (code!=10 && code!=11 && code!=12) {
                if (len+4>PTR_KEY_CAP-used) return 0;
                if (code==8) {
                    if (len<4 || p[pos+3]) return 0;
                    unsigned family=dns_u16(p+pos), bits=p[pos+2];
                    if ((family!=1 && family!=2) || bits>(family==1 ? 32U : 128U) ||
                        len!=4+(bits+7)/8) return 0;
                }
                memcpy(key+used,p+pos-4,len+4);
                used+=len+4;
            }
            pos+=len;
        }
    }
    if (pos!=n) return 0;
    memset(key,0,12);
    dns_put16(key+2,0x8000U|dns_u16(p+2));
    key[4]=(uint8_t)flags;
    return used;
}
static struct cache_item *ptr_slot(struct dns_cache *cache,const uint8_t *key,size_t size,
                                   time_t now,struct cache_item **victim) {
    for (size_t i=0;i<PTR_SLOTS;i++) {
        struct cache_item *item=&cache->items[cache->capacity+(cache->cursor+i)%PTR_SLOTS];
        if (item->wire && item->key_size==size && !memcmp(item->wire,key,size) &&
            now>=item->created && now<item->expires) return item;
        if (victim && (!*victim || item->expires<(*victim)->expires)) *victim=item;
    }
    return NULL;
}
int cache_ptr_failure(struct dns_cache *cache,const uint8_t *query,size_t length,
                      const uint8_t *answer,size_t size,time_t now,uint32_t max_ttl,const char *server) {
    struct dns_question q,r;
    uint8_t key[PTR_KEY_CAP];
    if (!cache->capacity || !max_ttl || dns_question(query,length,&q) || dns_question(answer,size,&r) ||
        r.type!=12 || r.class_id!=1 || strcmp(q.name,r.name) ||
        (dns_u16(answer+2)&~0x0580U)!=0x8002 || dns_u32(answer+6) ||
        (dns_u16(answer+10) && (dns_u16(answer+10)!=1 || size<r.end+11 ||
          answer[r.end] || dns_u16(answer+r.end+1)!=41)) ||
        dns_classify_servfail(answer,size)==DNS_FAILURE_STOP) return 0;
    size_t n=cache_ptr_key(&q,query,length,key);
    if (!n) return 0;
    struct cache_item *item=NULL;
    /* A second completion must not renew an existing failure's deadline. */
    if (ptr_slot(cache,key,n,now,&item)) return 2;
    if (!item) return -1;
    uint8_t *copy=malloc(n);
    if (!copy) return -1;
    memcpy(copy,key,n);
    char *source=strdup(server ? server : "");
    free(item->wire);
    free(item->upstream);
    *item=(struct cache_item){.wire=copy,.key_size=n,.created=now,
                              .expires=now+(max_ttl<5 ? max_ttl : 5),.upstream=source};
    cache->cursor=(size_t)(item-cache->items-cache->capacity+1)%PTR_SLOTS;
    return 1;
}

int cache_client_reply(struct dns_cache *cache,const struct dns_question *q,const uint8_t *query,
                       size_t length,uint8_t *answer,size_t *size,time_t now,
                       const char **origin,const char **upstream) {
    if (cache_get(cache,query,length,answer,size,now)) {
        if (origin && upstream) cache_get_trace(cache,query,length,origin,upstream);
        return 1;
    }
    if (!cache->capacity || q->type!=12) return 0;
    uint8_t key[PTR_KEY_CAP];
    size_t n=cache_ptr_key(q,query,length,key);
    if (!n) return 0;
    struct cache_item *item=ptr_slot(cache,key,n,now,NULL);
    if (!item) return 0;
    /* Echo this client's ID and question, never a previous cookie or AD. */
    memcpy(answer,query,q->end);
    dns_put16(answer+2,0x8082U|(dns_u16(query+2)&0x0100U));
    *size=q->end;
    if (key[4]) {
        static const uint8_t opt[]={0,0,41,4,208,0,0,0,0,0,0};
        memcpy(answer+q->end,opt,sizeof(opt));
        answer[q->end+7]=key[4]&128;
        *size+=sizeof(opt);
    }
    if (origin) *origin="ptr_failure";
    if (upstream) *upstream=item->upstream ? item->upstream : "";
    return 1;
}
