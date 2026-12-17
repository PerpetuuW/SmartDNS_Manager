/* SPDX-License-Identifier: MIT */
#include "dns_internal.h"

static const char *exchange_error(int result,const uint8_t *answer) {
    if (result==UPSTREAM_DNS_ERROR) {
        unsigned code=answer[3]&15;
        return code==1 ? "FORMERR" : code==5 ? "REFUSED" : "SERVFAIL";
    }
    return result ? "DNS exchange failed" : "";
}

/* Client requests and periodic checks compete for the same recovery slot.
 * The table can be replaced during I/O; never keep an entry pointer across it. */
int group_server_exchange(struct configuration *c,struct upstream *server,uint64_t revision,
                                 uint8_t *query,size_t size,uint8_t *answer,size_t *length,uint64_t deadline,
                                 uint64_t *resume_at,bool service_failed,bool sole_recovery) {
    struct configuration *root=shared_config(c);
    char key[2048];
    upstream_key(server,key);
    pthread_mutex_lock(&health_lock);
    struct group_health *entry=find_group_server(root->group_servers,root->group_server_count,key);
    uint64_t now=dns_now_ms();
    if (now>=deadline || (revision && revision!=root->group_revision)) {
        pthread_mutex_unlock(&health_lock);
        return GROUP_DEFERRED;
    }
    /* A scheduled AI probe gets the full transport budget, even during backoff.
     * Live AI queries never queue behind it or another recovery owner. */
    bool ai=server->public_only;
    bool retry_timeout=sole_recovery && ai && entry && entry->status.timed_out;
    if (entry && entry->retry_after>now &&
        ((!revision && !retry_timeout) || !ai || entry->retry_after==UINT64_MAX)) {
        if (resume_at && !ai && entry->wait_on_timeout) {
            uint64_t ready=entry->retry_after==UINT64_MAX ? now+100 : entry->retry_after;
            *resume_at=ready<deadline ? ready : deadline;
        }
        pthread_mutex_unlock(&health_lock);
        return GROUP_DEFERRED;
    }
    uint64_t instance=entry ? entry->instance : 0;
    bool recovery=entry && entry->retry_after;
    bool service_budget_only=service_failed && entry && !recovery && !entry->status.failed;
    if (recovery) entry->retry_after=UINT64_MAX;
    if (revision && ai) deadline=now+GROUP_CLIENT_TIMEOUT_MS;
    else if (ai && entry && (recovery || entry->status.failed) && deadline>now+AI_RECOVERY_CLIENT_MS)
        deadline=now+AI_RECOVERY_CLIENT_MS;
    pthread_mutex_unlock(&health_lock);

    struct bootstrap_servers boot={c->bootstrap_addresses,c->bootstrap_count};
    bool warm=server->tls || server->quic;
    uint64_t start=dns_now_ms();
    int result=upstream_exchange(server,&boot,*c->cafile ? c->cafile : NULL,
                                 query,size,answer,length,deadline);
    bool report=false;
    size_t index=0;
    pthread_mutex_lock(&health_lock);
    entry=find_group_server(root->group_servers,root->group_server_count,key);
    bool cancelled=ai && !revision && dns_cancelled();
    bool limited=ai && !revision && result && server->health.timed_out &&
        deadline<start+(warm && !server->health.connect_ms ? AI_WARM_MIN_MS : AI_COLD_MIN_MS);
    if (ai && !revision) c->attempt_short=limited;
    if (entry && entry->instance==instance && (cancelled || limited)) {
        if (recovery) entry->retry_after=dns_now_ms();
    } else if (entry && entry->instance==instance && service_budget_only && result &&
        (server->health.timed_out || dns_now_ms()>=deadline)) {
        /* This profile ran out of its shorter budget. The same endpoint can
         * still serve other groups within their ordinary transport deadline. */
        entry->status.checks++;
        entry->status.failures++;
        entry->status.timeouts++;
        entry->status.last_failure=time(NULL);
    } else if (entry && entry->instance==instance) {
        bool previous_failure=entry->status.failed;
        bool repeated_timeout=entry->status.timed_out && server->health.timed_out;
        record_health(&entry->status,&server->health);
        if (revision) {
            index=(size_t)(entry-root->group_servers);
            report=record_probe(&entry->status,&server->health);
        }
        if (entry->named && (revision || server->health.failed))
            named_sample(root,(size_t)(entry-root->group_servers),revision!=0);
        if (recovery || !entry->retry_after) {
            if (!result || result==UPSTREAM_DNS_ERROR) {
                entry->retry_after=0;
                entry->wait_on_timeout=false;
            }
            else if (recovery) entry->retry_after=dns_now_ms()+2000;
            else if (previous_failure) {
                /* A timeout may already have consumed four seconds. Let one
                 * exchange test recovery now. Keep the pause for explicit failures. */
                entry->wait_on_timeout=repeated_timeout;
                entry->retry_after=dns_now_ms()+(repeated_timeout ? 0 : 2000);
            }
        }
    }
    pthread_mutex_unlock(&health_lock);
    if (report) log_probe(server,"group",index);
    return result;
}

bool pool_prefers_fast(const struct configuration *c,unsigned pool) {
    return pool==2 ? c->gateway_prefer_fast : c->prefer_fast;
}

/* The caller holds health_lock while updating samples and selecting a server. */
void select_server(struct configuration *root,unsigned pool,size_t measured,uint64_t now) {
    if (!pool_prefers_fast(root,pool)) return;
    struct upstream *servers=pool==2 ? root->gateways : pool ? root->fallbacks : root->upstreams;
    size_t count=pool==2 ? root->gateway_count : pool ? root->fallback_count : root->upstream_count;
    upstream_select(&root->choices[pool],servers,count,measured,now);
}

struct profile_request {
    size_t remaining;
    bool prefer_dot,rotate,adaptive;
    const char *visited[PROFILE_ENDPOINTS];
    size_t visits;
    size_t preferred; /* one-based slot across primary and reserve */
    /* An unexplained SERVFAIL may be a DNSSEC rejection. Keep the reply
     * across pools until a trusted resolver authenticates an alternative. */
    unsigned probes;
    uint8_t *packet;
    size_t size;
    const char *path, *upstream;
};
/* Identical DNSSEC and trace handling for the default and named profiles. */
static int profile_attempt(struct profile_request *pending,struct configuration *c,
                           struct upstream *server,const char *url,bool named,
                           uint8_t *query,size_t size,uint8_t *answer,size_t *length,uint64_t attempt_deadline) {
    struct bootstrap_servers boot={c->bootstrap_addresses,c->bootstrap_count};
    uint8_t flags=query[3];
    bool plain=!named && !c->gateway_mode;
    /* Ask validating resolvers to identify authenticated answers even for
     * plain clients. Never expose a solicited AD bit to an unaware client. */
    struct dns_question q;
    bool ask_ad=plain && !pending->packet && !(flags&0x30) && !dns_question(query,size,&q) &&
                (q.type==1 || q.type==28) && (size==q.end ||
                (size==q.end+11 && !query[q.end] && dns_u16(query+q.end+1)==41 &&
                 !dns_u32(query+q.end+5) && !dns_u16(query+q.end+9)));
    if (pending->packet || ask_ad) query[3]|=0x20; /* RFC 6840 section 5.7 */
    bool warm=plain && shared_dot(c,server);
    uint64_t before=dns_now_ms();
    if (warm) take_reserve_dot(server);
    uint64_t wait=warm ? dns_now_ms()-before : 0;
    int result=named ? group_server_exchange(c,server,0,query,size,answer,length,attempt_deadline,
                                              NULL,false,false) :
                upstream_exchange(server,&boot,*c->cafile ? c->cafile : NULL,
                                 query,size,answer,length,attempt_deadline);
    query[3]=flags;
    if (plain) {
        if (result==UPSTREAM_DNS_ERROR || server->health.certificate_error ||
            (result && !server->health.timed_out)) c->ordinary_error=true;
        if (!result && (!ask_ad || (answer[3]&0x20))) c->ordinary_error=true;
        if (ask_ad && (!result || result==UPSTREAM_DNS_ERROR)) answer[3]&=~0x20;
    }
    if (result==GROUP_DEFERRED) return -1;
    bool unverified=false;
    if (!result && pending->packet) {
        unsigned reply=dns_u16(answer+2), code=reply&15;
        unverified=(reply&0x0210) || (code!=0 && code!=3);
        if (!unverified && !(reply&0x20))
            unverified=!dns_unsigned_reply(server,&boot,*c->cafile ? c->cafile : NULL,
                                           answer,*length,&pending->probes,attempt_deadline);
        if (!(flags&0x20)) answer[3]&=~0x20;
    }
    if (c->attempts) {
        struct json_object *attempt=json_object_new_object();
        json_string(attempt,"server",url);
        json_string(attempt,"state",result || unverified ? "error" : "success");
        char text[512];
        json_string(attempt,"error",unverified ? "DNSSEC not confirmed" :
                    server->health.tls_error.stage ? tls_failure_text(&server->health.tls_error,text,sizeof(text)) :
                    exchange_error(result,answer));
        json_number(attempt,"milliseconds",server->health.latency_ms);
        if (plain) {
            json_number(attempt,"socket_wait_ms",wait);
            json_number(attempt,"connect_ms",server->health.connect_ms);
            json_number(attempt,"exchange_ms",server->health.exchange_ms);
            json_object_object_add(attempt,"reused",json_object_new_boolean(server->health.reused));
            if (server->health.certificate_error) json_string(attempt,"failure","certificate");
            else if (server->health.timed_out) json_string(attempt,"failure","timeout");
            else if (result && result!=UPSTREAM_DNS_ERROR) json_string(attempt,"failure","transport");
        }
        json_object_array_add(c->attempts,attempt);
    }
    if (warm) park_reserve_dot(server);
    c->last_upstream=url;
    if (unverified) {
        return UPSTREAM_DNS_ERROR;
    }
    /* RD=0 asks for a non-recursive answer. Keep an explicit refusal or
     * failure from the responding resolver, including its DNSSEC/EDE data. */
    if (plain && result==UPSTREAM_DNS_ERROR && !(query[2]&1) &&
        ((answer[3]&15)==5 || (answer[3]&15)==2)) return 0;
    if (result==UPSTREAM_DNS_ERROR && (dns_u16(answer+2)&15)==2 && !(flags&0x10)) {
        enum dns_failure_kind kind=dns_classify_servfail(answer,*length);
        if (kind==DNS_FAILURE_STOP) return 0;
        if (kind==DNS_FAILURE_OPAQUE && !pending->packet) {
            pending->packet=malloc(*length);
            if (!pending->packet) return 0;
            memcpy(pending->packet,answer,*length);
            pending->size=*length;
            pending->path=c->last_path;
            pending->upstream=c->last_upstream;
        }
    }
    return result;
}
static int profile_finish(struct profile_request *pending,struct configuration *c,
                          uint8_t *answer,size_t *length,int result) {
    if (pending->packet) {
        if (result) {
            memcpy(answer,pending->packet,pending->size);
            *length=pending->size;
            c->last_path=pending->path;
            c->last_upstream=pending->upstream;
            result=0;
        }
        free(pending->packet);
    }
    return result;
}
static int group_exchange(struct profile_request *pending, struct configuration *c,
                          struct upstream *servers, size_t count, size_t only, size_t leave,
                          uint8_t *query, size_t size, uint8_t *answer, size_t *length) {
    uint64_t deadline=c->request_deadline;
    size_t order[64];
    struct configuration *shared=shared_config(c);
    unsigned pool=servers==c->upstreams ? 0 : servers==c->fallbacks ? 1 : 2;
    struct upstream *health=pool==0 ? shared->upstreams : pool==1 ? shared->fallbacks : shared->gateways;
    pthread_mutex_lock(&health_lock);
    unsigned latency[64];
    for (size_t i=0;i<count;i++) {
        servers[i].health.failed=health[i].health.failed;
        latency[i]=health[i].health.success_ms;
    }
    size_t preferred=0;
    if (pool_prefers_fast(shared,pool)) preferred=shared->choices[pool].index;
    size_t offset=pool==1 ? c->upstream_count : 0;
    if (pending->preferred>offset && pending->preferred<=offset+count)
        preferred=pending->preferred-offset-1;
    pthread_mutex_unlock(&health_lock);
    for (size_t i=0;i<count;i++) order[i]=i;
    if (preferred<count && preferred) {
        memmove(order+1,order,preferred*sizeof(*order));
        order[0]=preferred;
    }
    for (size_t i=1;i<count;i++) {
        size_t k=i;
        while (k && (servers[order[k-1]].health.failed && !servers[order[k]].health.failed)) {
            size_t prior=order[k-1]; order[k-1]=order[k]; order[k]=prior; k--;
        }
    }
    if (pending->prefer_dot && pool==1 && !pending->preferred) {
        for (size_t k=0;k<count;k++) {
            size_t i=order[k];
            if (servers[i].protocol!=DNS_DOT || servers[i].health.failed) continue;
            memmove(order+1,order,k*sizeof(*order));
            order[0]=i;
            break;
        }
    }
    if (only<count) {
        order[0]=only;
        count=1;
    }
    int result=-1;
    for (size_t position=0;position<count && pending->remaining>leave;position++) {
        uint64_t now=dns_now_ms();
        if (now>=deadline) break;
        size_t i=order[position];
        if (pending->adaptive) {
            size_t j=0;
            while (j<pending->visits && strcmp(pending->visited[j],servers[i].url)) j++;
            if (j<pending->visits) { pending->remaining--; continue; }
            pending->visited[pending->visits++]=servers[i].url;
        }
        /* Recompute after each attempt so a quick refusal leaves more time
         * for the next endpoint. Never restart the clock on pool changes. */
        uint64_t attempt_deadline=now+(pending->adaptive ?
            attempt_budget(&servers[i],latency[i],deadline-now,pending->remaining,false) :
            (deadline-now)/pending->remaining);
        if (pending->rotate && attempt_deadline>now+750) attempt_deadline=now+750;
        if (attempt_deadline<=now) break;
        pending->remaining--;
        result=profile_attempt(pending,c,&servers[i],servers[i].url,false,
                               query,size,answer,length,attempt_deadline);
        if (shared!=c) {
            pthread_mutex_lock(&health_lock);
            record_health(&health[i].health,&servers[i].health);
            if (!result) watchdog_sample(&health[i].health,true,dns_now_ms());
            observe_network(&servers[i],pool==0,pool==2);
            /* Two timeouts in this query can already change the reserve order. */
            if (pool==0 && leave && servers[i].health.timed_out && prefer_tls_reserve(shared))
                pending->prefer_dot=true;
            if (servers[i].health.failed) select_server(shared,pool,SIZE_MAX,dns_now_ms());
            pthread_mutex_unlock(&health_lock);
        }
        if (!result || (pool==0 && leave && pending->prefer_dot)) break;
    }
    return result;
}

/* A failed exchange for one name isn't enough to pause a profile while it
 * still has untried or working endpoints. A valid negative DNS reply counts
 * as a working transport. Group routes, HOSTS and cache use separate paths. */
/* Under health_lock. Do not use stale data on TLS or validation errors. */
bool profile_timed_out(const struct configuration *root) {
    for (size_t i=0;i<root->upstream_count+root->fallback_count;i++) {
        const struct upstream_health *h=i<root->upstream_count ? &root->upstreams[i].health :
            &root->fallbacks[i-root->upstream_count].health;
        if (!h->timed_out || h->certificate_error) return false;
    }
    return root->upstream_count!=0;
}

int profile_exchange(struct configuration *c,uint8_t *query,size_t size,uint8_t *answer,size_t *length,
                            bool ptr,uint64_t *resume_at) {
    struct configuration *root=shared_config(c);
    bool ordinary=!c->gateway_mode || c->gateway_fallback;
    struct {
        struct upstream *local, *shared;
        size_t count;
        const char *path;
    } pools[]={
        {c->gateways,root->gateways,c->gateway_mode ? c->gateway_count : 0,"gateway"},
        {c->upstreams,root->upstreams,ordinary ? c->upstream_count : 0,c->gateway_mode ? "gateway_fallback" : "upstream"},
        {c->fallbacks,root->fallbacks,ordinary ? c->fallback_count : 0,c->gateway_mode ? "gateway_fallback" : "fallback"}
    };
    size_t slot=0;
    pthread_mutex_lock(&health_lock);
    bool dynamic=!ptr && !c->gateway_mode;
    size_t available=pools[0].count+pools[1].count+pools[2].count;
    struct recovery *search=&root->search;
    if (search->down && !c->gateway_mode) {
        if (ptr) { pthread_mutex_unlock(&health_lock); return -1; }
        if (!search->token && dns_now_ms()>=search->due) recovery_start(root,NULL,dns_now_ms());
        c->ordinary_wait=true;
        c->ordinary_stale=resume_at && profile_timed_out(root);
        int rc=recovery_wait(search->token!=0,c->request_deadline,resume_at);
        pthread_mutex_unlock(&health_lock);
        return rc;
    }
    size_t winner=dynamic && search->prefer_until>dns_now_ms() ? search->winner+1 : 0;
    bool recovering=root->retry_after!=0;
    size_t order[]={0,1,2};
    bool prefer_dot=false;
    if (!recovering && !c->gateway_mode && c->fallback_count) {
        size_t silent=0;
        while (silent<root->upstream_count && root->upstreams[silent].health.timed_out) silent++;
        prefer_dot=prefer_tls_reserve(root);
        if (prefer_dot) {
            order[1]=2;
            order[2]=1;
        }
        if (!prefer_dot && silent==root->upstream_count) {
            time_t now=time(NULL);
            for (size_t j=0;j<root->fallback_count;j++) {
                const struct upstream_health *h=&root->fallbacks[j].health;
                double age=difftime(now,h->last_success);
                if (!h->failed && h->last_success && age>=0 && age<=60) {
                    order[1]=2;
                    order[2]=1;
                    break;
                }
            }
        }
    }
    if (winner) {
        order[1]=winner<=root->upstream_count ? 1 : 2;
        order[2]=3-order[1];
        prefer_dot=false;
    }
    if (recovering) {
        uint64_t now=dns_now_ms();
        /* A lone server has no second recovery attempt to wait for. */
        uint64_t until=c->request_deadline-(NORMAL_CLIENT_MS-REPLY_MARGIN_MS-850);
        if (root->recovery_inflight || now<root->retry_after ||
            (!ptr && !c->gateway_mode && resume_at && now>=until)) {
            /* Only a profile-wide timeout can serve an expired address
             * without making a new attempt. Never hide certificate failures. */
            c->ordinary_stale=!ptr && !c->gateway_mode && resume_at && profile_timed_out(root);
            pthread_mutex_unlock(&health_lock);
            if (!ptr && !c->gateway_mode && resume_at) {
                c->ordinary_wait=true;
                /* Bound followers only. The recovery owner keeps its exchange budget. */
                if (now<until) {
                    *resume_at=now+75<until ? now+75 : until;
                    return GROUP_DEFERRED;
                }
            }
            return -1;
        }
        root->recovery_inflight=true;
        size_t total=pools[0].count+pools[1].count+pools[2].count;
        if (!total) {
            root->recovery_inflight=false;
            pthread_mutex_unlock(&health_lock);
            return -1;
        }
        slot=root->recovery_cursor%total;
        root->recovery_cursor=(slot+1)%total;
    }
    pthread_mutex_unlock(&health_lock);

    int result=-1;
    bool rotate=recovering && dynamic;
    size_t limit=recovering ? 1 : ptr ? PTR_ATTEMPTS : dynamic ? available : GATEWAY_ATTEMPTS;
    struct profile_request pending={.remaining=available<limit ? available : limit,.prefer_dot=prefer_dot,
                                    .rotate=rotate,.adaptive=dynamic,.preferred=winner};
    /* One recovery owner may try the next endpoints on transport
     * failure. Preserve rotation even for profiles larger than the budget. */
    while (rotate && pending.remaining && dns_now_ms()<c->request_deadline) {
        size_t i=slot<pools[1].count ? 1 : 2;
        size_t index=i==1 ? slot : slot-pools[1].count;
        c->last_path=pools[i].path;
        result=group_exchange(&pending,c,pools[i].local,pools[i].count,index,0,query,size,answer,length);
        slot=(slot+1)%available;
        if (!result || result==UPSTREAM_DNS_ERROR) break;
    }
    for (size_t position=0;!rotate && position<3;position++) {
        size_t i=order[position];
        if (recovering && slot>=pools[i].count) {
            slot-=pools[i].count;
            continue;
        }
        if (!pools[i].count) continue;
        if (!pending.remaining || dns_now_ms()>=c->request_deadline) break;
        /* Even a long primary list must leave a chance for the reserve.
         * Gateway and PTR keep their single recovery attempt. */
        size_t leave=0;
        if (!recovering)
            for (size_t j=position+1;j<3;j++)
                if (pools[order[j]].count) leave++;
        c->last_path=pools[i].path;
        result=group_exchange(&pending,c,pools[i].local,pools[i].count,recovering ? slot : SIZE_MAX,
                              leave,query,size,answer,length);
        if (!result || recovering) break;
    }
    result=profile_finish(&pending,c,answer,length,result);
    c->ordinary_stale=!ptr && !c->gateway_mode && !c->ordinary_error && *c->last_upstream;
    pthread_mutex_lock(&health_lock);
    if (recovering) root->recovery_inflight=false;
    if (rotate && root->retry_after) root->recovery_cursor=slot;
    if (!result || result==UPSTREAM_DNS_ERROR) {
        if (dynamic && search->down && !result) recovery_clear(search);
        root->retry_after=0;
        root->recovery_cursor=0;
        root->previous_profile_failure=false;
    } else if (recovering || !root->retry_after) {
        bool all_failed=true;
        for (size_t i=0;i<3;i++)
            for (size_t j=0;j<pools[i].count;j++)
                if (!pools[i].shared[j].health.failed) all_failed=false;
        /* A malformed response can be specific to the question, even with
         * only one configured endpoint. Allow the next query to confirm. */
        bool exhausted=dynamic && pending.remaining && dns_now_ms()>=c->request_deadline;
        if ((all_failed && root->previous_profile_failure) || exhausted) {
            if (!c->gateway_mode && available>1) {
                if (!search->down) recovery_start(root,NULL,dns_now_ms()+250);
            } else root->retry_after=dns_now_ms()+(c->gateway_mode ? 2000 : rotate ? 750 : 250);
            if (!c->gateway_mode) network_pause(root);
        }
        root->previous_profile_failure=all_failed;
    }
    pthread_mutex_unlock(&health_lock);
    return result==UPSTREAM_DNS_ERROR ? 0 : result;
}
void plan_named(struct configuration *root,const char *id,bool ptr,struct named_plan *plan) {
    size_t limit=ptr ? PTR_ATTEMPTS : PROFILE_ENDPOINTS;
    plan->ptr=ptr;
    pthread_mutex_lock(&health_lock);
    struct named_profile *p=named_find(root->profiles,id);
    if (!p) goto done;
    strcpy(plan->id,p->id);
    plan->revision=root->group_revision;
    uint64_t now=dns_now_ms();
    if (p->search.down) {
        if (!ptr && !p->search.token && now>=p->search.due) recovery_start(root,p,now);
        plan->waiting=!ptr;
        plan->finished=!p->search.token;
        goto done;
    }
    size_t winner=!ptr && now<p->search.prefer_until ? p->search.winner+1 : 0;
    /* Match ordinary DNS: skip a round of timeouts when the reserve has
     * recently answered, but still try the primary if the reserve fails. */
    bool reserve_first=false;
    size_t silent=0;
    while (silent<p->pool[0].count &&
           root->group_servers[p->pool[0].index[silent]].status.timed_out) silent++;
    if (silent==p->pool[0].count) {
        time_t wall=time(NULL);
        for (size_t i=0;i<p->pool[1].count;i++) {
            struct group_health *entry=&root->group_servers[p->pool[1].index[i]];
            const struct upstream_health *h=&entry->status;
            double age=difftime(wall,h->last_success);
            if (entry->retry_after<=now && !h->failed && h->last_success && age>=0 && age<=60) {
                reserve_first=true;
                break;
            }
        }
    }
    if (winner) reserve_first=winner>p->pool[0].count;
    for (unsigned j=0;j<2;j++) {
        struct named_pool *pool=&p->pool[reserve_first ? 1-j : j];
        size_t preferred=pool->choice.index;
        if (winner && !j) preferred=winner-1-(reserve_first ? p->pool[0].count : 0);
        size_t max=limit-(!j && p->pool[1].count ? 1 : 0);
        for (unsigned failed=0;failed<2;failed++) {
            for (size_t k=0;k<pool->count && plan->count<max;k++) {
                size_t i=!k ? preferred : k<=preferred ? k-1 : k;
                struct group_health *entry=&root->group_servers[pool->index[i]];
                if (entry->retry_after>now || entry->status.failed!=failed) continue;
                size_t prior=0;
                while (prior<plan->count && strcmp(plan->url[prior],entry->url)) prior++;
                if (prior!=plan->count) continue;
                plan->latency[plan->count]=entry->status.success_ms;
                char *url=strdup(entry->url);
                if (!url) goto done;
                plan->url[plan->count++]=url;
            }
        }
    }
done:
    pthread_mutex_unlock(&health_lock);
}

/* Reuse the current worker's ordinary session if the address is identical.
 * Otherwise share a bounded set of idle sessions across all named profiles. */
static struct upstream *named_connection(struct configuration *c,const char *url,bool *borrowed) {
    *borrowed=true;
    if (!c->gateway_mode || c->gateway_fallback) {
        for (size_t i=0;i<c->upstream_count;i++)
            if (!strcmp(c->upstreams[i].url,url)) return &c->upstreams[i];
        for (size_t i=0;i<c->fallback_count;i++)
            if (!strcmp(c->fallbacks[i].url,url)) return &c->fallbacks[i];
    }
    *borrowed=false;
    struct upstream *server=take_route(url,false);
    if (!server) {
        server=malloc(sizeof(*server));
        if (!server || upstream_init(server,url)) { free(server); return NULL; }
        server->short_idle=true;
    }
    return server;
}
int named_exchange(struct named_plan *plan,struct configuration *c,uint8_t *query,
                          size_t size,uint8_t *answer,size_t *length,uint64_t *resume_at) {
    if (plan->waiting) return recovery_wait(!plan->finished,c->request_deadline,resume_at);
    struct profile_request pending={.remaining=plan->count};
    int result=-1;
    for (size_t i=0;i<plan->count;i++) {
        uint64_t now=dns_now_ms();
        if (now>=c->request_deadline) break;
        bool borrowed;
        struct upstream *server=named_connection(c,plan->url[i],&borrowed);
        size_t remaining=pending.remaining--;
        if (!server) continue;
        uint64_t left=c->request_deadline-now;
        uint64_t deadline=now+(plan->ptr ? left/remaining :
            attempt_budget(server,plan->latency[i],left,remaining,false));
        result=profile_attempt(&pending,c,server,plan->url[i],true,query,size,answer,length,deadline);
        if (!borrowed) return_route(server);
        if (!result) break;
    }
    result=profile_finish(&pending,c,answer,length,result);
    snprintf(c->upstream_copy,sizeof(c->upstream_copy),"%s",c->last_upstream);
    c->last_upstream=c->upstream_copy;
    if (!plan->ptr && *plan->id) {
        struct configuration *root=shared_config(c);
        pthread_mutex_lock(&health_lock);
        struct named_profile *p=named_find(root->profiles,plan->id);
        if (p && root->group_revision==plan->revision && !p->search.down) {
            bool failed=result && result!=UPSTREAM_DNS_ERROR;
            bool all_failed=failed;
            for (unsigned j=0;j<2 && all_failed;j++)
                for (size_t i=0;i<p->pool[j].count;i++)
                    if (!root->group_servers[p->pool[j].index[i]].status.failed) all_failed=false;
            if ((all_failed && (p->search.previous || !plan->count)) ||
                (failed && pending.remaining && dns_now_ms()>=c->request_deadline))
                recovery_start(root,p,dns_now_ms()+250);
            p->search.previous=all_failed;
        }
        pthread_mutex_unlock(&health_lock);
    }
    for (size_t i=0;i<plan->count;i++) free(plan->url[i]);
    return result==UPSTREAM_DNS_ERROR ? 0 : result;
}

int route_exchange(struct configuration *c, const char *endpoint, uint8_t *query,
                          size_t size, uint8_t *answer, size_t *length, bool public_only,
                          uint64_t deadline,uint64_t *resume_at,bool service_failed,bool sole_recovery) {
    c->attempt_short=false;
    c->attempt_timeout=false;
    struct upstream *server = public_only ? take_route(endpoint,true) : c->route_server;
    c->last_upstream="";
    if (!server || strcmp(server->url, endpoint) || server->public_only != public_only) {
        if (!server) {
            server = malloc(sizeof(*server));
            if (!server) return -1;
            if (!public_only) c->route_server = server;
        } else {
            upstream_free(server);
        }
        if (upstream_init(server, endpoint)) {
            free(server);
            if (!public_only) c->route_server = NULL;
            return -1;
        }
        server->short_idle = true;
        server->public_only = public_only;
    }
    snprintf(c->upstream_copy,sizeof(c->upstream_copy),"%s",server->url);
    c->last_upstream=c->upstream_copy;
    int result = group_server_exchange(c,server,0,query,size,answer,length,deadline,resume_at,service_failed,sole_recovery);
    if (result==GROUP_DEFERRED) {
        if (public_only) return_route(server);
        return result;
    }
    if (c->attempts) {
        struct json_object *attempt = json_object_new_object();
        json_string(attempt, "server", server->url);
        json_string(attempt, "state", result ? "error" : "success");
        char text[512];
        json_string(attempt,"error",server->health.tls_error.stage ?
                    tls_failure_text(&server->health.tls_error,text,sizeof(text)) : exchange_error(result,answer));
        json_number(attempt, "milliseconds", server->health.latency_ms);
        json_number(attempt,"connect_ms",server->health.connect_ms);
        json_number(attempt,"exchange_ms",server->health.exchange_ms);
        json_object_object_add(attempt,"reused",json_object_new_boolean(server->health.reused));
        if (public_only && result) {
            if (c->attempt_short) json_object_object_add(attempt,"budget_limited",json_object_new_boolean(1));
            json_string(attempt,"failure",server->health.certificate_error ? "certificate" :
                        result==UPSTREAM_DNS_ERROR ? "dns" :
                        server->health.timed_out ? "timeout" : "transport");
        }
        json_object_array_add(c->attempts, attempt);
    }
    if (public_only) {
        c->ai_attempted=true;
        c->attempt_timeout=server->health.timed_out;
        if (!result && server->tls && server->ai_tls_uses<2) server->ai_tls_uses++;
        if (!server->health.reused) server->short_idle=ai_short_idle(server);
        return_route(server);
    }
    /* Return the assigned resolver's DNS reply to the client and AI monitor. */
    return result==UPSTREAM_DNS_ERROR ? 0 : result;
}
