/* SPDX-License-Identifier: MIT */
#include "dns_internal.h"

/* A DNS-AI connection has exactly one owner. Only idle sessions are shared.
 * Keep extra TLS sessions from concurrent exchanges in a bounded shared pool.
 * Never do network I/O or release a TLS/QUIC session under the pool lock. */
enum { AI_NORMAL_SLOTS=4, AI_IDLE_SLOTS=AI_NORMAL_SLOTS+DNS_AI_SERVICE_COUNT };
struct spare_slot { char url[251]; uint64_t retry_at; };
static struct spare_slot spares[DNS_AI_SERVICE_COUNT];
enum { BURST_START=AI_IDLE_SLOTS+4, ROUTE_SLOTS=BURST_START+WORKER_MAX-1 };
static struct upstream *idle_routes[ROUTE_SLOTS];
static pthread_mutex_t idle_lock=PTHREAD_MUTEX_INITIALIZER;

static void dispose_route(struct upstream *s) {
    if (s) { upstream_free(s); free(s); }
}
static unsigned ready_slot(const char *url,bool ai) {
    uint64_t now=dns_now_ms();
    for (unsigned i=0;i<ROUTE_SLOTS;i++) {
        struct upstream *s=idle_routes[i];
        if (!s || s->public_only!=ai || strcmp(s->url,url)) continue;
        uint64_t idle_ms=upstream_idle_ms(s,i>=BURST_START);
        if (now<=s->last_used+idle_ms) return i;
    }
    return ROUTE_SLOTS;
}

bool ai_route_ready(const char *url) {
    pthread_mutex_lock(&idle_lock);
    bool ready=ready_slot(url,true)!=ROUTE_SLOTS;
    pthread_mutex_unlock(&idle_lock);
    return ready;
}
struct upstream *take_route(const char *url,bool ai) {
    struct upstream *s=NULL;
    pthread_mutex_lock(&idle_lock);
    unsigned i=ready_slot(url,ai);
    if (i<ROUTE_SLOTS) {
        s=idle_routes[i];
        idle_routes[i]=NULL;
        if (ai && i>=AI_NORMAL_SLOTS && i<AI_IDLE_SLOTS) {
            struct spare_slot *slot=&spares[i-AI_NORMAL_SLOTS];
            uint64_t busy=dns_now_ms()+AI_RECOVERY_CLIENT_MS;
            if (slot->retry_at<busy) slot->retry_at=busy;
        }
    }
    pthread_mutex_unlock(&idle_lock);
    return s;
}

static unsigned free_or_oldest(unsigned first,unsigned end) {
    unsigned oldest=first;
    for (unsigned i=first;i<end;i++) {
        if (!idle_routes[i]) return i;
        if (idle_routes[i]->last_used<idle_routes[oldest]->last_used) oldest=i;
    }
    return oldest;
}
void return_route(struct upstream *s) {
    if (!s->tls && !s->quic) { dispose_route(s); return; }
    pthread_mutex_lock(&idle_lock);
    unsigned first=s->public_only ? 0 : AI_IDLE_SLOTS;
    unsigned end=s->public_only ? AI_NORMAL_SLOTS : BURST_START;
    unsigned slot=free_or_oldest(first,end);
    for (unsigned i=first;i<end;i++) {
        if (idle_routes[i] && !strcmp(idle_routes[i]->url,s->url)) {
            slot=i;
            break;
        }
    }
    for (unsigned i=0;s->public_only && i<DNS_AI_SERVICE_COUNT;i++) {
        if (!strcmp(spares[i].url,s->url)) {
            slot=AI_NORMAL_SLOTS+i;
            s->short_idle=false;
            break;
        }
    }
    if (idle_routes[slot] && !strcmp(idle_routes[slot]->url,s->url)) {
        if (s->tls) slot=free_or_oldest(BURST_START,ROUTE_SLOTS);
        else if (slot<end && slot>=first) {
            unsigned matches=0,empty=ROUTE_SLOTS;
            for (unsigned i=first;i<end;i++) {
                if (!idle_routes[i]) empty=i;
                else if (!strcmp(idle_routes[i]->url,s->url)) matches++;
            }
            if (matches==1 && empty<ROUTE_SLOTS) slot=empty;
        }
    }
    struct upstream *old=idle_routes[slot];
    idle_routes[slot]=s;
    pthread_mutex_unlock(&idle_lock);
    dispose_route(old);
}
/* Share the last successful DoT fallback across ordinary DNS workers.
 * Transfer ownership, never let two threads touch the same SSL object. */
static struct upstream *reserve_dot;
void take_reserve_dot(struct upstream *s) {
    if (s->tls) return;
    pthread_mutex_lock(&idle_lock);
    struct upstream *idle=reserve_dot;
    if (idle && !strcmp(idle->url,s->url)) reserve_dot=NULL;
    else idle=NULL;
    pthread_mutex_unlock(&idle_lock);
    if (!idle) return;
    struct upstream_health health=s->health;
    upstream_disconnect(s);
    *s=*idle;
    s->health=health;
    free(idle);
}

void park_reserve_dot(struct upstream *s) {
    if (!s->tls || s->health.failed) return;
    struct upstream *idle=malloc(sizeof(*idle));
    if (!idle) return;
    *idle=*s;
    s->tls=NULL;
    s->fd=-1;
    pthread_mutex_lock(&idle_lock);
    struct upstream *old=reserve_dot;
    reserve_dot=idle;
    pthread_mutex_unlock(&idle_lock);
    dispose_route(old);
}

void maintain_routes(bool shutdown_pool) {
    pthread_mutex_lock(&idle_lock);
    struct upstream *idle=reserve_dot;
    if (idle && (shutdown_pool || dns_now_ms()>idle->last_used+90000U)) reserve_dot=NULL;
    else idle=NULL;
    pthread_mutex_unlock(&idle_lock);
    dispose_route(idle);
    uint64_t now=dns_now_ms();
    for (unsigned i=0;i<ROUTE_SLOTS;i++) {
        pthread_mutex_lock(&idle_lock);
        struct upstream *s=idle_routes[i];
        bool expired=s && (shutdown_pool || now>s->last_used+upstream_idle_ms(s,i>=BURST_START));
        if (s && (expired || s->quic)) idle_routes[i]=NULL;
        else s=NULL;
        pthread_mutex_unlock(&idle_lock);
        if (!s) continue;
        if (expired) dispose_route(s);
        else { quic_maintain(s); return_route(s); }
    }
}

/* Bounded set of verified spares. Several profiles may share them. The
 * worker takes a copy because /ai-health can replace the strings during I/O. */
struct spare_list {
    char url[DNS_AI_SERVICE_COUNT][251];
    unsigned count;
};
static void list_spares(const struct host_table *hosts,struct spare_list *list) {
    list->count=0;
    pthread_rwlock_rdlock(&hosts_lock);
    pthread_mutex_lock(&cache_lock);
    time_t wall=time(NULL);
    uint64_t now=dns_now_ms();
    /* Cover every primary spare first, then use free slots for deeper backups. */
    for (unsigned depth=0;depth<AI_STANDBYS && list->count<DNS_AI_SERVICE_COUNT;depth++)
    for (unsigned i=1;i<DNS_AI_PROFILE_COUNT && list->count<DNS_AI_SERVICE_COUNT;i++) {
        if (!hosts->ai_routes[i]) continue;
        unsigned rank=0;
        for (unsigned j=0;j<AI_STANDBYS;j++) {
            const char *url=hosts->ai_standby[i][j];
            if (!url || hosts->ai_standby_until[i][j]<=wall || ai_blocked(&circuits[i].reserve[j],now))
                continue;
            if (rank++!=depth) continue;
            unsigned k=0;
            while (k<list->count && strcmp(list->url[k],url)) k++;
            if (k==list->count && strlen(url)<sizeof(list->url[0]))
                strcpy(list->url[list->count++],url);
            break;
        }
    }
    pthread_mutex_unlock(&cache_lock);
    pthread_rwlock_unlock(&hosts_lock);
}

/* Only worker 3 prepares spares, and only when its work queue is empty.
 * No DNS/cache/queue lock is held for network operations. */
void prepare_spare(struct configuration *config,const struct host_table *hosts,uint8_t *answer) {
    struct spare_list list;
    list_spares(hosts,&list);
    struct upstream *discard[DNS_AI_SERVICE_COUNT]={0};
    uint64_t now=dns_now_ms();
    unsigned pick=AI_IDLE_SLOTS;
    char target[251]="";
    pthread_mutex_lock(&idle_lock);
    for (unsigned i=AI_NORMAL_SLOTS;i<AI_IDLE_SLOTS;i++) {
        unsigned k=0;
        while (k<list.count && strcmp(spares[i-AI_NORMAL_SLOTS].url,list.url[k])) k++;
        if (k==list.count) {
            discard[i-AI_NORMAL_SLOTS]=idle_routes[i];
            idle_routes[i]=NULL;
            spares[i-AI_NORMAL_SLOTS]=(struct spare_slot){0};
        }
    }
    for (unsigned k=0;k<list.count;k++) {
        unsigned slot=0;
        while (slot<DNS_AI_SERVICE_COUNT && strcmp(spares[slot].url,list.url[k])) slot++;
        if (slot==DNS_AI_SERVICE_COUNT) {
            slot=0;
            while (slot<DNS_AI_SERVICE_COUNT && *spares[slot].url) slot++;
            if (slot==DNS_AI_SERVICE_COUNT) break;
            strcpy(spares[slot].url,list.url[k]);
            for (unsigned j=0;j<AI_NORMAL_SLOTS;j++) {
                if (idle_routes[j] && !strcmp(idle_routes[j]->url,list.url[k])) {
                    idle_routes[j]->short_idle=false;
                    idle_routes[AI_NORMAL_SLOTS+slot]=idle_routes[j];
                    idle_routes[j]=NULL;
                    break;
                }
            }
        }
        unsigned i=AI_NORMAL_SLOTS+slot;
        if (pick==AI_IDLE_SLOTS && !idle_routes[i] && now>=spares[slot].retry_at) {
            pick=i;
            strcpy(target,list.url[k]);
            spares[slot].retry_at=now+30000;
        }
    }
    pthread_mutex_unlock(&idle_lock);
    for (unsigned i=0;i<DNS_AI_SERVICE_COUNT;i++) dispose_route(discard[i]);
    if (pick==AI_IDLE_SLOTS || stopping) return;

    struct upstream *s=malloc(sizeof(*s));
    if (!s || upstream_init(s,target)) { free(s); return; }
    s->public_only=true;
    uint8_t question[512];
    size_t size=dns_make_question(question,"example.com",1,0),length=0;
    struct bootstrap_servers boot={config->bootstrap_addresses,config->bootstrap_count};
    /* Optional setup can outlast a client, but must not occupy the fourth
     * worker for a full scheduled-probe timeout when a standby is unreachable. */
    int rc=upstream_exchange(s,&boot,*config->cafile ? config->cafile : NULL,
                             question,size,answer,&length,dns_now_ms()+1500U);
    if (!rc && !stopping && (s->tls || s->quic) && !(answer[3]&15)) {
        list_spares(hosts,&list);
        for (unsigned k=0;k<list.count;k++) {
            if (strcmp(target,list.url[k])) continue;
            pthread_mutex_lock(&idle_lock);
            if (!idle_routes[pick]) { idle_routes[pick]=s; s=NULL; }
            pthread_mutex_unlock(&idle_lock);
            break;
        }
    }
    dispose_route(s);
}

void maintain_connections(struct configuration *config, bool service_quic) {
    uint64_t now=dns_now_ms();
    if (config->route_server) {
        struct upstream *server = config->route_server;
        if (server->last_used && now - server->last_used > 12000) {
            upstream_free(server);
            free(server);
            config->route_server = NULL;
        } else if (service_quic && server->quic) {
            quic_maintain(server);
        }
    }
    for (unsigned pool=0;pool<3;pool++) {
        struct upstream *list=pool==0 ? config->upstreams : pool==1 ? config->fallbacks : config->gateways;
        size_t count=pool==0 ? config->upstream_count : pool==1 ? config->fallback_count : config->gateway_count;
        for (size_t i=0;i<count;i++) {
            if (list[i].last_used && now-list[i].last_used>(list[i].short_idle ? 12000U : 90000U))
                upstream_disconnect(&list[i]);
            else if (service_quic && list[i].quic) quic_maintain(&list[i]);
        }
    }
}
