/* SPDX-License-Identifier: MIT */
#include "dns_internal.h"

/* Only workers 0 and 1 take background recovery jobs. The flag is a wakeup
 * hint, never a substitute for locking the current profile and its order. */
atomic_bool recovery_pending;
static uint64_t sequence;

uint64_t attempt_budget(const struct upstream *s,unsigned latency,uint64_t left,size_t count,bool probing) {
    if (!count) return 0;
    if (!probing && count==1) return left;
    bool warm=s->tls || s->quic;
    uint64_t fair=left/count;
    uint64_t target=latency ? (uint64_t)latency*3+(warm ? 40 : 160) : fair;
    uint64_t floor=warm ? 120 : PROFILE_COLD_FLOOR_MS;
    if (probing) {
        if (!latency) target=warm ? 350 : 600;
        if (target>750) target=750;
    } else {
        /* Leave time for every remaining endpoint, especially a hot winner
         * when a queue has already consumed much of this client's deadline. */
        if (target<fair/2) target=fair/2;
        if (target>fair+fair/2) target=fair+fair/2;
    }
    if (target<floor) target=floor;
    /* Reserve a usable share for later endpoints even when early handshakes
     * consume their full allowances. Under tight deadlines divide equally. */
    if (!probing && count>1) {
        uint64_t remaining_share=fair<250 ? fair : 250;
        uint64_t cap=left-remaining_share*(count-1);
        if (target>cap) target=cap;
    }
    return target<left ? target : left;
}

static size_t endpoints(struct configuration *root,struct named_profile *p) {
    return p ? p->pool[0].count+p->pool[1].count : root->upstream_count+root->fallback_count;
}
static size_t group_index(struct named_profile *p,size_t slot) {
    size_t n=p->pool[0].count;
    return slot<n ? p->pool[0].index[slot] : p->pool[1].index[slot-n];
}
static struct upstream *ordinary(struct configuration *c,size_t slot) {
    return slot<c->upstream_count ? &c->upstreams[slot] : &c->fallbacks[slot-c->upstream_count];
}
static struct upstream_health *status(struct configuration *root,struct named_profile *p,size_t i) {
    return p ? &root->group_servers[group_index(p,i)].status : &ordinary(root,i)->health;
}
static const char *url(struct configuration *root,struct named_profile *p,size_t i) {
    return p ? root->group_servers[group_index(p,i)].url : ordinary(root,i)->url;
}
static bool datagram(const char *s) {
    return !strncmp(s,"quic://",7) || !strncmp(s,"h3://",5);
}
void recovery_clear(struct recovery *s) {
    s->down=s->previous=false;
    s->token=s->due=s->prefer_until=0;
    s->count=s->next=s->busy=0;
}

/* Called under health_lock. Keep a stable order within a priority class.
 * A later config reload discards the token, including for reused group IDs. */
void recovery_start(struct configuration *root,struct named_profile *p,uint64_t due) {
    struct recovery *s=p ? &p->search : &root->search;
    recovery_clear(s);
    s->token=++sequence;
    s->down=true;
    s->due=due;
    time_t now=time(NULL);
    size_t n=endpoints(root,p);
    for (unsigned pass=0;pass<2;pass++) {
        for (size_t i=0;i<n;i++) {
            struct upstream_health *h=status(root,p,i);
            bool recent=h->last_success && now>=h->last_success && now-h->last_success<=60;
            if (recent!=(pass==0)) continue;
            unsigned j=0;
            while (j<s->count && strcmp(url(root,p,i),url(root,p,s->order[j]))) j++;
            if (j==s->count) s->order[s->count++]=(uint8_t)i;
        }
    }
    if (s->count>1) {
        bool udp=datagram(url(root,p,s->order[0]));
        for (unsigned i=1;i<s->count;i++) {
            if (datagram(url(root,p,s->order[i]))==udp) continue;
            uint8_t candidate=s->order[i];
            memmove(s->order+2,s->order+1,i-1);
            s->order[1]=candidate;
            break;
        }
    }
    atomic_store(&recovery_pending,true);
}
int recovery_wait(bool running,uint64_t deadline,uint64_t *resume) {
    uint64_t now=dns_now_ms();
    uint64_t until=deadline-(NORMAL_CLIENT_MS-REPLY_MARGIN_MS-NORMAL_FOLLOWER_MS);
    if (!resume || !running || now>=until) return -1;
    *resume=now+20<until ? now+20 : until;
    return GROUP_DEFERRED;
}

/* A worker owns its local connection. Never retain pointers into a named
 * profile across socket I/O. Only a positive response to the control name
 * can reopen a profile. Client answers still go through profile_attempt. */
bool recovery_step(struct configuration *c,uint8_t *answer) {
    struct configuration *root=shared_config(c);
    char id[49]="",endpoint[2048];
    uint64_t now=dns_now_ms();
    pthread_mutex_lock(&health_lock);
    struct named_profile *p=NULL;
    struct recovery *s=&root->search;
    bool pending=false;
    for (;;) {
        if (s->token && s->next<s->count) {
            pending=true;
            if (now>=s->due) break;
        }
        p=p ? p->next : root->profiles;
        if (!p) {
            atomic_store(&recovery_pending,pending);
            pthread_mutex_unlock(&health_lock);
            return false;
        }
        s=&p->search;
    }
    uint64_t token=s->token;
    size_t slot=s->order[s->next++];
    s->busy++;
    struct upstream_health *h=status(root,p,slot);
    unsigned latency=h->success_ms;
    unsigned waves=(s->count+1)/2;
    /* Leave room for the confirmation pause and dispatch to waiting clients.
     * A large profile continues in the background rather than using micro-timeouts. */
    unsigned slice=(NORMAL_FOLLOWER_MS-250-200)/waves;
    if (slice<250) slice=250;
    if (slice>750) slice=750;
    if (p) {
        strcpy(id,p->id);
        snprintf(endpoint,sizeof(endpoint),"%s",url(root,p,slot));
    }
    pthread_mutex_unlock(&health_lock);

    struct upstream *server=*id ? take_route(endpoint,false) : ordinary(c,slot);
    if (*id && !server) {
        server=calloc(1,sizeof(*server));
        if (server && upstream_init(server,endpoint)) { free(server);server=NULL; }
        if (server) server->short_idle=true;
    }
    bool ok=false,transport_ok=false;
    if (server) {
        struct bootstrap_servers boot={c->bootstrap_addresses,c->bootstrap_count};
        bool shared=!*id && shared_dot(c,server);
        if (shared) take_reserve_dot(server);
        uint64_t until=dns_now_ms()+attempt_budget(server,latency,slice,1,true);
        ok=transport_ok=upstream_recovery_probe(server,&boot,answer,until);
        if (ok && profile_dnssec_status(c,server,*id!=0)==DNSSEC_REJECTED) ok=false;
        if (shared) park_reserve_dot(server);
    }
    pthread_mutex_lock(&health_lock);
    p=*id ? named_find(root->profiles,id) : NULL;
    s=p ? &p->search : &root->search;
    if (s->token==token) {
        s->busy--;
        if (server) {
            h=status(root,p,slot);
            record_health(h,&server->health);
            record_probe(h,&server->health);
            if (p) {
                size_t index=group_index(p,slot);
                if (ok) root->group_servers[index].retry_after=0;
                named_sample(root,index,true);
            } else {
                watchdog_sample(h,transport_ok,dns_now_ms());
                observe_network(server,false);
            }
        }
        if (ok) {
            recovery_clear(s);
            s->winner=slot;
            s->prefer_until=dns_now_ms()+15000;
            if (!p) root->previous_profile_failure=false;
        } else if (s->next==s->count && !s->busy) {
            s->token=0;
            s->due=dns_now_ms()+750;
        }
    }
    pthread_mutex_unlock(&health_lock);
    if (*id && server) return_route(server);
    return true;
}
