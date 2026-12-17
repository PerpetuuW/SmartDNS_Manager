/* SPDX-License-Identifier: MIT */
#include "ai_runtime.h"
#include <stdlib.h>
#include <time.h>
#include <string.h>

void ai_sample(struct ai_window *w,bool ok,bool timeout,uint64_t now) {
    unsigned bit=1U<<w->next;
    w->at[w->next]=now;
    w->errors=ok ? w->errors & ~bit : w->errors | bit;
    w->timeouts=timeout ? w->timeouts | bit : w->timeouts & ~bit;
    unsigned capacity=sizeof(w->at)/sizeof(w->at[0]);
    if (w->count<capacity) w->count++;
    w->next=(w->next+1)%capacity;
}

void ai_record_client(struct ai_quality *q,bool timeout,uint64_t now) {
    uint32_t tick=(uint32_t)(now/30000);
    struct ai_interval *b=&q->slots[tick%(sizeof(q->slots)/sizeof(q->slots[0]))];
    if (b->tick!=tick) *b=(struct ai_interval){.tick=tick};
    b->exchanges++;
    b->timeouts+=timeout;
}

struct ai_interval ai_client_totals(const struct ai_quality *q,uint64_t now) {
    uint32_t tick=(uint32_t)(now/30000);
    unsigned count=sizeof(q->slots)/sizeof(q->slots[0]);
    struct ai_interval sum={0};
    for (unsigned i=0;i<count;i++) {
        const struct ai_interval *b=&q->slots[i];
        if (tick-b->tick>=count) continue;
        sum.exchanges+=b->exchanges;
        sum.timeouts+=b->timeouts;
    }
    return sum;
}

static bool frequent(const struct ai_window *w,uint64_t now,unsigned bits,unsigned span) {
    unsigned total=0,errors=0;
    for (unsigned i=0;i<w->count;i++) {
        if (now-w->at[i]>=span) continue;
        total++;
        if (bits & (1U<<i)) errors++;
    }
    return errors>=2 && errors*3>=total;
}

bool ai_unstable(const struct ai_window *w,uint64_t now) {
    return frequent(w,now,w->errors,30000);
}

/* Sparse client traffic can span a full health round. Successful replies
 * age out the signal after at most eight exchanges, even on a busy group. */
bool ai_slow_transport(const struct ai_window *w,uint64_t now) {
    return frequent(w,now,w->timeouts,300000);
}

uint64_t ai_attempt_deadline(uint64_t now,uint64_t deadline,unsigned pos,unsigned count) {
    if (now>=deadline || pos+1>=count) return deadline;
    uint64_t left=deadline-now;
    /* Keep half for the leading route. After that, share the remaining
     * budget evenly, giving unused first-attempt time to the next route. */
    if (!pos) return now+(left+1)/2;
    unsigned routes=count-pos;
    uint64_t share=(left+routes-1)/routes;
    if (left-share>AI_EXCHANGE_MS/2) return deadline-AI_EXCHANGE_MS/2;
    return now+share;
}

bool ai_blocked(const struct ai_circuit *c,uint64_t now) {
    return c->until>now;
}

unsigned ai_penalty(const struct ai_circuit *c) {
    unsigned penalty=0;
    for (unsigned bits=c->recent_errors;bits;bits>>=1) penalty+=bits&1U;
    return penalty;
}

void ai_outcome(struct ai_circuit *c,bool ok,uint64_t now) {
    /* Late completions from a previous batch cannot lengthen a quarantine. */
    if (ai_blocked(c,now)) return;
    c->recent_errors=(uint8_t)((c->recent_errors<<1) | !ok);
    if (ok) { c->until=0; c->failures=0; return; }
    if (c->failures<4) c->failures++;
    if (c->failures>=3) c->until=now+(c->failures==3 ? 300000U : 1800000U);
}

/* Only active owners are discoverable. Completed responses exist solely
 * for already queued waiters, never as a negative cache. */
static struct dns_flight *active;
static size_t retained;
enum { FLIGHT_BYTES = 256*1024 };

bool flight_exact(const struct dns_flight *f,const uint8_t *query,size_t size) {
    return size>=2 && f->size==size && !memcmp(query+2,f->query+2,size-2);
}

struct dns_flight *flight_join(unsigned profile,uint64_t generation,const uint8_t *query,
                          size_t size,const uint8_t *ptr_key,size_t key_size,bool *owner) {
    if (owner) *owner=false;
    for (struct dns_flight *f=active;f;f=f->next) {
        if (f->profile!=profile || f->generation!=generation) continue;
        if (flight_exact(f,query,size) || (key_size && key_size==f->ptr_key_size &&
            !memcmp(ptr_key,f->query+f->size,key_size))) {
            f->refs++;
            return f;
        }
    }
    if (!owner || size>4096 || retained+size+key_size>FLIGHT_BYTES) return NULL;
    struct dns_flight *f=calloc(1,sizeof(*f)+size+key_size);
    if (!f) return NULL;
    retained+=size+key_size;
    atomic_init(&f->done,false);
    f->size=size;
    memcpy(f->query,query,size);
    f->ptr_key_size=key_size;
    if (key_size) memcpy(f->query+size,ptr_key,key_size);
    f->next=active;
    active=f;
    f->generation=generation;
    f->profile=profile;
    f->refs=1;
    *owner=true;
    return f;
}

void flight_release(struct dns_flight *f) {
    if (!f || --f->refs) return;
    retained-=f->size+f->ptr_key_size+f->length;
    free(f->reply);
    free(f->upstream);
    free(f);
}

void flight_finish(struct dns_flight *f,const uint8_t *answer,size_t length,
               const char *path,const char *origin,const char *upstream) {
    if (!f) return;
    struct dns_flight **p=&active;
    while (*p && *p!=f) p=&(*p)->next;
    if (*p) *p=f->next;
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC,&now);
    f->completed_ms=(uint64_t)now.tv_sec*1000+(uint64_t)now.tv_nsec/1000000;
    if (f->refs>1) {
        f->path=path;
        f->origin=origin;
        f->upstream=strdup(upstream);
        if (length && retained+length<=FLIGHT_BYTES && (f->reply=malloc(length))) {
            memcpy(f->reply,answer,length);
            f->length=length;
            retained+=length;
        }
    }
    atomic_store(&f->done,true);
    flight_release(f);
}
