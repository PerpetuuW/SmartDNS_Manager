/* SPDX-License-Identifier: MIT */
#include "ai_runtime.h"
#include <stdlib.h>
#include <string.h>

void ai_sample(struct ai_window *w,bool ok,uint64_t now) {
    unsigned bit=1U<<w->next;
    w->at[w->next]=now;
    w->errors=ok ? w->errors & ~bit : w->errors | bit;
    unsigned capacity=sizeof(w->at)/sizeof(w->at[0]);
    if (w->count<capacity) w->count++;
    w->next=(w->next+1)%capacity;
}

bool ai_unstable(const struct ai_window *w,uint64_t now) {
    unsigned total=0,errors=0;
    for (unsigned i=0;i<w->count;i++) {
        if (now-w->at[i]>=30000) continue;
        total++;
        if (w->errors & (1U<<i)) errors++;
    }
    return errors>=2 && errors*3>=total;
}

bool ai_blocked(const struct ai_circuit *c,uint64_t now) {
    return c->until>now;
}

void ai_outcome(struct ai_circuit *c,bool ok,uint64_t now) {
    /* Late completions from a previous batch cannot lengthen a quarantine. */
    if (ai_blocked(c,now)) return;
    if (ok) { *c=(struct ai_circuit){0}; return; }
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
    *owner=false;
    for (struct dns_flight *f=active;f;f=f->next) {
        if (f->profile!=profile || f->generation!=generation) continue;
        if (flight_exact(f,query,size) || (key_size && key_size==f->ptr_key_size &&
            !memcmp(ptr_key,f->query+f->size,key_size))) {
            f->refs++;
            return f;
        }
    }
    if (size>4096 || retained+size+key_size>FLIGHT_BYTES) return NULL;
    struct dns_flight *f=calloc(1,sizeof(*f)+size+key_size);
    if (!f) return NULL;
    retained+=size+key_size;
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
    f->done=true;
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
    flight_release(f);
}
