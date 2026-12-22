/* SPDX-License-Identifier: MIT */
#include "dns_internal.h"

static const char *exchange_error(int result,const uint8_t *answer) {
    if (result==UPSTREAM_DNS_ERROR) {
        unsigned code=answer[3]&15;
        return code==1 ? "FORMERR" : code==4 ? "NOTIMP" : code==5 ? "REFUSED" : "SERVFAIL";
    }
    return result ? "DNS exchange failed" : "";
}

static void add_failed_trace(struct json_object *attempt,const struct exchange_trace *trace) {
    json_number(attempt,"timeout_ms",trace->timeout_ms);
    struct json_object *addresses=json_object_new_array();
    for (unsigned i=0;i<trace->count;i++) {
        const struct address_timing *t=&trace->addresses[i];
        struct json_object *row=json_object_new_object();
        json_string(row,"ip",t->ip);
        json_string(row,"family",strchr(t->ip,':') ? "IPv6" : "IPv4");
        json_number(row,"timeout_ms",t->timeout_ms);
        json_object_object_add(row,"already_open",json_object_new_boolean(t->open));
        json_number(row,"tcp_ms",t->tcp_ms);
        json_number(row,"tls_ms",t->tls_ms);
        json_number(row,"exchange_ms",t->exchange_ms);
        if (t->cancelled) json_object_object_add(row,"cancelled",json_object_new_boolean(true));
        json_object_array_add(addresses,row);
    }
    json_object_object_add(attempt,"address_attempts",addresses);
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
    bool queued=!revision && c->queue_short && result && server->health.timed_out &&
                !server->health.certificate_error;
    if (!revision) c->queue_timeout=queued;
    if (ai && !revision) c->attempt_short=limited || queued;
    if (entry && entry->instance==instance && (cancelled || limited || queued)) {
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
    bool reserve_first,rotate,adaptive,queue_timeout,skipped,security_rejected;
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

/* Access only while holding health_lock. A named profile can share an
 * ordinary endpoint; its manual Smart DNS route never uses this policy. */
static struct upstream_health *dnssec_health(struct configuration *root,const struct upstream *server,bool named) {
    for (size_t i=0;i<root->upstream_count;i++)
        if (!strcmp(root->upstreams[i].url,server->url)) return &root->upstreams[i].health;
    for (size_t i=0;i<root->fallback_count;i++)
        if (!strcmp(root->fallbacks[i].url,server->url)) return &root->fallbacks[i].health;
    if (named) {
        char key[2048];
        upstream_key(server,key);
        struct group_health *entry=find_group_server(root->group_servers,root->group_server_count,key);
        if (entry && entry->named) return &entry->status;
    }
    return NULL;
}

static bool local_dns_endpoint(const struct upstream *server) {
    for (size_t i=0;i<server->address_count;i++)
        if (dns_public_address(server->addresses[i])) return false;
    return server->address_count!=0;
}

enum dnssec_status profile_dnssec_status(struct configuration *c,const struct upstream *server,bool named) {
    if (local_dns_endpoint(server)) return DNSSEC_LOCAL;
    pthread_mutex_lock(&health_lock);
    struct upstream_health *h=dnssec_health(shared_config(c),server,named);
    enum dnssec_status status=h ? upstream_dnssec_status(h,dns_now_ms()) : DNSSEC_UNKNOWN;
    pthread_mutex_unlock(&health_lock);
    return status==DNSSEC_LOCAL ? DNSSEC_UNKNOWN : status;
}

static void publish_dnssec(struct configuration *root,const struct upstream *server,
                           struct upstream_health *h,enum dnssec_status status,uint64_t until,uint64_t retry) {
    h->dnssec=status;
    h->dnssec_until=until;
    h->dnssec_retry=retry;
    char key[2048];
    upstream_key(server,key);
    struct group_health *entry=find_group_server(root->group_servers,root->group_server_count,key);
    if (entry && entry->named && entry->default_probe && &entry->status!=h) {
        entry->status.dnssec=status;
        entry->status.dnssec_until=until;
        entry->status.dnssec_retry=retry;
    }
}

/* Only scheduled probes perform capability I/O. dnssec_retry is the next
 * refresh time, while dnssec_until is the hard expiry of the last verdict. */
void profile_dnssec_refresh(struct configuration *c,struct upstream *server,bool named,uint64_t deadline) {
    if (!server->address_count) return;
    struct configuration *root=shared_config(c);
    uint64_t now=dns_now_ms();
    pthread_mutex_lock(&health_lock);
    struct upstream_health *h=dnssec_health(root,server,named);
    if (!h) { pthread_mutex_unlock(&health_lock); return; }
    if (local_dns_endpoint(server)) {
        publish_dnssec(root,server,h,DNSSEC_LOCAL,h->dnssec_until==UINT64_MAX ? UINT64_MAX : now+300000,0);
        pthread_mutex_unlock(&health_lock);
        return;
    }
    if (h->dnssec==DNSSEC_LOCAL) publish_dnssec(root,server,h,DNSSEC_UNKNOWN,0,0);
    if (h->dnssec_retry>now || deadline<=now+150) { pthread_mutex_unlock(&health_lock); return; }
    uint64_t revision=root->group_revision;
    h->dnssec_retry=deadline+1;
    pthread_mutex_unlock(&health_lock);

    struct bootstrap_servers boot={c->bootstrap_addresses,c->bootstrap_count};
    enum dnssec_status verdict=dnssec_probe(server,&boot,*c->cafile ? c->cafile : NULL,deadline);
    now=dns_now_ms();
    pthread_mutex_lock(&health_lock);
    h=dnssec_health(root,server,named);
    if (h && h->dnssec_retry==deadline+1 && (!named || revision==root->group_revision)) {
        if (verdict==DNSSEC_UNKNOWN) {
            publish_dnssec(root,server,h,h->dnssec,h->dnssec_until,now+10000);
        } else {
            /* Spread renewal across several 30-second background rounds. */
            unsigned hash=5381;
            for (const char *p=server->url;*p;p++) hash=hash*33u+(unsigned char)*p;
            bool valid=verdict==DNSSEC_VALIDATING;
            publish_dnssec(root,server,h,verdict,now+(valid ? 300000 : 60000),
                           now+(valid ? 150000+hash%75000 : 45000));
        }
    }
    pthread_mutex_unlock(&health_lock);
}
static uint64_t profile_budget(const struct profile_request *plan,const struct upstream *server,
                               unsigned latency,uint64_t left) {
    uint64_t budget=plan->adaptive ? attempt_budget(server,latency,left,plan->remaining,false) :
                                    left/plan->remaining;
    return plan->rotate && budget>750 ? 750 : budget;
}

static uint64_t profile_deadline(struct profile_request *plan,struct configuration *c,
                                 const struct upstream *server,unsigned latency,uint64_t now) {
    uint64_t left=c->request_deadline-now;
    uint64_t budget=profile_budget(plan,server,latency,left);
    /* Compare the same plan, including recovery caps, with the ready-queue
     * time returned. A full-size attempt is evidence even on a busy router. */
    c->queue_short=c->dominant_queue_ms &&
        budget*2<=profile_budget(plan,server,latency,left+c->dominant_queue_ms);
    return now+budget;
}
/* Count completed upstream exchanges once, regardless of tracing or final reply. */
static void count_attempt_timeout(struct configuration *c,const struct upstream *server,
                                  int result,const uint8_t *query) {
    if (!c->count_client_attempts || !result || result==UPSTREAM_DNS_ERROR ||
        c->queue_timeout || !server->health.timed_out || server->health.certificate_error) return;
    struct telemetry *t=shared_config(c)->telemetry;
    pthread_mutex_lock(&telemetry_lock);
    t->attempt_timeouts++;
    if (!(query[2]&1)) t->rd0_attempt_timeouts++;
    pthread_mutex_unlock(&telemetry_lock);
}

/* Identical DNSSEC and trace handling for the default and named profiles. */
static int profile_attempt(struct profile_request *pending,struct configuration *c,
                           struct upstream *server,const char *url,bool named,
                           uint8_t *query,size_t size,uint8_t *answer,size_t *length,uint64_t attempt_deadline) {
    struct bootstrap_servers boot={c->bootstrap_addresses,c->bootstrap_count};
    uint8_t flags=query[3];
    bool plain=!named && !c->gateway_mode;
    bool protect=(named || strcmp(c->last_path,"gateway")) && (query[2]&1) && !(flags&0x10);
    pending->skipped=false;
    if (protect && profile_dnssec_status(c,server,named)==DNSSEC_REJECTED) {
        pending->skipped=pending->security_rejected=true;
        c->ordinary_error=true;
        c->queue_timeout=false;
        c->last_upstream=url;
        if (c->attempts) {
            struct json_object *attempt=json_object_new_object();
            json_string(attempt,"server",url);
            json_string(attempt,"state","skipped");
            json_string(attempt,"error","DNSSEC validation failed");
            json_object_array_add(c->attempts,attempt);
        }
        return -1;
    }
    /* Ask validating resolvers to identify authenticated answers even for
     * plain clients. Never expose a solicited AD bit to an unaware client. */
    struct dns_question q;
    bool ask_ad=(plain || protect) && !pending->packet && !(flags&0x30) && !dns_question(query,size,&q) &&
                (q.type==1 || q.type==28) && (size==q.end ||
                (size==q.end+11 && !query[q.end] && dns_u16(query+q.end+1)==41 &&
                 !dns_u32(query+q.end+5) && !dns_u16(query+q.end+9)));
    if (pending->packet || ask_ad) query[3]|=0x20; /* RFC 6840 section 5.7 */
    bool warm=plain && shared_dot(c,server);
    uint64_t before=dns_now_ms();
    if (warm) take_reserve_dot(server);
    uint64_t wait=warm ? dns_now_ms()-before : 0;
    struct exchange_trace trace;
    trace.count=trace.timeout_ms=0;
    server->trace=c->attempts ? &trace : NULL;
    int result=named ? group_server_exchange(c,server,0,query,size,answer,length,attempt_deadline,
                                              NULL,false,false) :
                upstream_exchange(server,&boot,*c->cafile ? c->cafile : NULL,
                                 query,size,answer,length,attempt_deadline);
    server->trace=NULL;
    query[3]=flags;
    if (plain) {
        if (result==UPSTREAM_DNS_ERROR || server->health.certificate_error ||
            (result && !server->health.timed_out)) c->ordinary_error=true;
        if (!result && (!ask_ad || (answer[3]&0x20))) c->ordinary_error=true;
    }
    c->queue_timeout=result && result!=GROUP_DEFERRED && c->queue_short &&
                     server->health.timed_out && !server->health.certificate_error;
    pending->queue_timeout|=c->queue_timeout;
    if (result==GROUP_DEFERRED) return -1;
    count_attempt_timeout(c,server,result,query);
    bool unverified=false;
    if (!result && pending->packet) {
        unsigned reply=dns_u16(answer+2), code=reply&15;
        unverified=(reply&0x0210) || (code!=0 && code!=3);
        if (!unverified && !(reply&0x20))
            unverified=!dns_unsigned_reply(server,&boot,*c->cafile ? c->cafile : NULL,
                                           answer,*length,&pending->probes,attempt_deadline);
    }
    if (!result && protect && !unverified && !(answer[3]&0x20)) {
        enum dnssec_status status=profile_dnssec_status(c,server,named);
        if (status==DNSSEC_REJECTED) unverified=true;
        else if (status==DNSSEC_UNKNOWN && !pending->packet)
            unverified=!dns_unsigned_reply(server,&boot,*c->cafile ? c->cafile : NULL,
                                           answer,*length,&pending->probes,attempt_deadline);
    }
    if (!result && protect && (dns_u16(answer+2)&0x0210)) unverified=true;
    if (ask_ad || (pending->packet && !(flags&0x20))) {
        if (!result || result==UPSTREAM_DNS_ERROR) answer[3]&=~0x20;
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
        if (c->queue_timeout) json_string(attempt,"failure","queue_timeout");
        if (result || unverified) add_failed_trace(attempt,&trace);
        json_object_array_add(c->attempts,attempt);
    }
    if (warm) park_reserve_dot(server);
    c->last_upstream=url;
    if (unverified) {
        pending->security_rejected=true;
        c->ordinary_error=true;
        return -1;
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
    if (result && pending->security_rejected && result!=UPSTREAM_DNS_ERROR) c->ordinary_error=true;
    return result;
}
static bool dnssec_ready(const struct upstream_health *h,uint64_t now) {
    enum dnssec_status status=upstream_dnssec_status(h,now);
    return !h->failed && (status==DNSSEC_VALIDATING || status==DNSSEC_LOCAL);
}

static int group_exchange(struct profile_request *pending, struct configuration *c,
                          struct upstream *servers, size_t count, size_t only, size_t leave,uint64_t eligible,
                          uint8_t *query, size_t size, uint8_t *answer, size_t *length) {
    uint64_t deadline=c->request_deadline;
    size_t order[64];
    struct configuration *shared=shared_config(c);
    unsigned pool=servers==c->upstreams ? 0 : servers==c->fallbacks ? 1 : 2;
    struct upstream *health=pool==0 ? shared->upstreams : pool==1 ? shared->fallbacks : shared->gateways;
    pthread_mutex_lock(&health_lock);
    unsigned latency[64];
    bool rejected[64];
    for (size_t i=0;i<count;i++) {
        servers[i].health.failed=health[i].health.failed;
        latency[i]=health[i].health.success_ms;
        rejected[i]=pool<2 && (query[2]&1) && !(query[3]&0x10) &&
            upstream_dnssec_status(&health[i].health,dns_now_ms())==DNSSEC_REJECTED;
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
        while (k && (rejected[order[k-1]]!=rejected[order[k]] ? rejected[order[k-1]] :
                     servers[order[k-1]].health.failed && !servers[order[k]].health.failed)) {
            size_t prior=order[k-1]; order[k-1]=order[k]; order[k]=prior; k--;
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
        if (!(eligible & (UINT64_C(1)<<i))) continue;
        if (pending->adaptive) {
            size_t j=0;
            while (j<pending->visits && strcmp(pending->visited[j],servers[i].url)) j++;
            if (j<pending->visits) { pending->remaining--; continue; }
            pending->visited[pending->visits++]=servers[i].url;
        }
        /* Recompute after each attempt so a quick refusal leaves more time
         * for the next endpoint. Never restart the clock on pool changes. */
        uint64_t attempt_deadline=profile_deadline(pending,c,&servers[i],latency[i],now);
        if (attempt_deadline<=now) break;
        pending->remaining--;
        result=profile_attempt(pending,c,&servers[i],servers[i].url,false,
                               query,size,answer,length,attempt_deadline);
        if (pending->skipped) pending->remaining++;
        if (shared!=c && !c->queue_timeout && !pending->skipped) {
            pthread_mutex_lock(&health_lock);
            record_health(&health[i].health,&servers[i].health);
            if (!result || (pending->security_rejected && !servers[i].health.failed))
                watchdog_sample(&health[i].health,true,dns_now_ms());
            observe_network(&servers[i],pool==2);
            if (pool==1 && pending->reserve_first) {
                count_reserve_first(shared,&servers[i]);
                pending->reserve_first=false;
            }
            if (servers[i].health.failed) select_server(shared,pool,SIZE_MAX,dns_now_ms());
            pthread_mutex_unlock(&health_lock);
        }
        if (!result) break;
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

/* Among recently responsive routes prefer the lowest measured latency.
 * Equal observations keep configured order. Caller holds health_lock. */
static bool better_recent(const struct upstream_health *h,const struct upstream_health *best,time_t wall,bool protect) {
    if (!recent_reserve_success(h,wall)) return false;
    if (!best) return true;
    if (protect) {
        uint64_t now=dns_now_ms();
        bool ready=dnssec_ready(h,now);
        if (ready!=dnssec_ready(best,now)) return ready;
    }
    return h->success_ms<best->success_ms;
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
    size_t reserve=(!winner && !recovering) ? recent_reserve(root,time(NULL)) : 0;
    if (reserve) winner=root->upstream_count+reserve;
    if (winner) {
        order[1]=winner<=root->upstream_count ? 1 : 2;
        order[2]=3-order[1];
    }
    bool single=short_queued_ptr(c,ptr);
    size_t single_index=SIZE_MAX;
    if (single && !recovering) {
        const struct upstream_health *best=NULL;
        time_t wall=time(NULL);
        size_t chosen=0;
        for (size_t pos=0;pos<3;pos++) {
            size_t i=order[pos];
            /* A Gateway request must still go to the configured Gateway first. */
            if (i && pools[0].count) break;
            for (size_t j=0;j<pools[i].count;j++) {
                const struct upstream_health *h=&pools[i].shared[j].health;
                if (better_recent(h,best,wall,i && (query[2]&1) && !(query[3]&0x10))) { best=h; chosen=i; single_index=j; }
            }
        }
        if (best) {
            for (size_t pos=0;pos<3;pos++)
                if (order[pos]==chosen) { order[pos]=order[0]; break; }
            order[0]=chosen;
        }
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
    /* Snapshot the tiers once so a concurrent renewal cannot skip or repeat
     * an endpoint. Keep Gateway first and preserve recovery rotation. */
    uint64_t ready[3]={0};
    bool prioritize=!recovering && !single && !c->gateway_mode && (query[2]&1) && !(query[3]&0x10);
    if (prioritize) {
        uint64_t now=dns_now_ms();
        for (size_t i=1;i<3;i++)
            for (size_t j=0;j<pools[i].count;j++)
                if (dnssec_ready(&pools[i].shared[j].health,now)) ready[i]|=UINT64_C(1)<<j;
        prioritize=ready[1] || ready[2];
    }
    pthread_mutex_unlock(&health_lock);

    int result=-1;
    bool rotate=recovering && dynamic;
    size_t limit=(recovering || single) ? 1 : ptr ? PTR_ATTEMPTS : dynamic ? available : GATEWAY_ATTEMPTS;
    struct profile_request pending={.remaining=available<limit ? available : limit,.reserve_first=reserve!=0,
                                    .rotate=rotate,.adaptive=dynamic,.preferred=winner};
    /* One recovery owner may try the next endpoints on transport
     * failure. Preserve rotation even for profiles larger than the budget. */
    while (rotate && pending.remaining && dns_now_ms()<c->request_deadline) {
        size_t i=slot<pools[1].count ? 1 : 2;
        size_t index=i==1 ? slot : slot-pools[1].count;
        c->last_path=pools[i].path;
        result=group_exchange(&pending,c,pools[i].local,pools[i].count,index,0,UINT64_MAX,query,size,answer,length);
        slot=(slot+1)%available;
        if (!result || result==UPSTREAM_DNS_ERROR) break;
    }
    for (size_t step=0;!rotate && step<(prioritize ? 6u : 3u);step++) {
        size_t position=step%3,i=order[position];
        uint64_t eligible=!prioritize ? UINT64_MAX : step<3 ? ready[i] : ~ready[i];
        size_t count=pools[i].count;
        if (count<64) eligible&=(UINT64_C(1)<<count)-1;
        if (!eligible) continue;
        if (recovering && slot>=pools[i].count) {
            slot-=pools[i].count;
            continue;
        }
        if (!pools[i].count) continue;
        if (!pending.remaining || dns_now_ms()>=c->request_deadline) break;
        /* Even a long primary list must leave a chance for the reserve.
         * Gateway and PTR keep their single recovery attempt. */
        size_t leave=0;
        if (!recovering && !single)
            for (size_t j=position+1;j<3;j++)
                if (pools[order[j]].count && (!prioritize || step>=3 || ready[order[j]])) leave++;
        c->last_path=pools[i].path;
        result=group_exchange(&pending,c,pools[i].local,pools[i].count,recovering ? slot : single_index,
                              leave,eligible,query,size,answer,length);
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
    } else if (!pending.security_rejected && !pending.queue_timeout && !(c->dominant_queue_ms && !*c->last_upstream) &&
               (recovering || !root->retry_after)) {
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
void plan_named(struct configuration *root,const char *id,bool ptr,bool single,bool protect,struct named_plan *plan) {
    size_t limit=single ? 1 : ptr ? PTR_ATTEMPTS : PROFILE_ENDPOINTS;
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
    time_t wall=time(NULL);
    size_t silent=0;
    while (silent<p->pool[0].count &&
           recent_primary_timeout(&root->group_servers[p->pool[0].index[silent]].status,wall)) silent++;
    if (!winner && silent && silent==p->pool[0].count) {
        struct named_pool *pool=&p->pool[1];
        size_t preferred=pool->choice.index<pool->count ? pool->choice.index : 0;
        for (size_t k=0;k<pool->count;k++) {
            size_t i=!k ? preferred : k<=preferred ? k-1 : k;
            struct group_health *entry=&root->group_servers[pool->index[i]];
            if (entry->retry_after<=now && recent_reserve_success(&entry->status,wall)) {
                winner=p->pool[0].count+i+1;
                break;
            }
        }
    }
    if (single) {
        const struct upstream_health *best=NULL;
        for (unsigned j=0;j<2;j++) {
            struct named_pool *pool=&p->pool[j];
            for (size_t k=0;k<pool->count;k++) {
                struct group_health *e=&root->group_servers[pool->index[k]];
                if (e->retry_after<=now && better_recent(&e->status,best,wall,protect)) {
                    best=&e->status;
                    winner=1+k+(j ? p->pool[0].count : 0);
                }
            }
        }
    }
    if (winner) reserve_first=winner>p->pool[0].count;
    for (unsigned step=0;step<(protect ? 4u : 2u);step++) {
        unsigned j=step%2;
        struct named_pool *pool=&p->pool[reserve_first ? 1-j : j];
        size_t preferred=pool->choice.index;
        if (winner && !j) preferred=winner-1-(reserve_first ? p->pool[0].count : 0);
        size_t max=limit;
        if (!single && !j) {
            struct named_pool *other=&p->pool[reserve_first ? 0 : 1];
            for (size_t k=0;k<other->count;k++) {
                struct group_health *e=&root->group_servers[other->index[k]];
                if (e->retry_after<=now && (!protect || step>=2 || dnssec_ready(&e->status,now))) {
                    max--;
                    break;
                }
            }
        }
        for (unsigned failed=0;failed<2;failed++) {
            for (size_t k=0;k<pool->count && plan->count<max;k++) {
                size_t i=!k ? preferred : k<=preferred ? k-1 : k;
                struct group_health *entry=&root->group_servers[pool->index[i]];
                if (entry->retry_after>now || entry->status.failed!=failed) continue;
                if (protect && upstream_dnssec_status(&entry->status,now)==DNSSEC_REJECTED) {
                    plan->security_rejected=true;
                    continue;
                }
                if (protect && dnssec_ready(&entry->status,now)!=(step<2)) continue;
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
    struct profile_request pending={.remaining=plan->count,.adaptive=!plan->ptr,
                                    .security_rejected=plan->security_rejected};
    if (plan->security_rejected) c->ordinary_error=true;
    int result=-1;
    for (size_t i=0;i<plan->count;i++) {
        uint64_t now=dns_now_ms();
        if (now>=c->request_deadline) break;
        bool borrowed;
        struct upstream *server=named_connection(c,plan->url[i],&borrowed);
        if (!server) { pending.remaining--; continue; }
        uint64_t deadline=profile_deadline(&pending,c,server,plan->latency[i],now);
        pending.remaining--;
        result=profile_attempt(&pending,c,server,plan->url[i],true,query,size,answer,length,deadline);
        if (!borrowed) return_route(server);
        if (!result) break;
    }
    result=profile_finish(&pending,c,answer,length,result);
    snprintf(c->upstream_copy,sizeof(c->upstream_copy),"%s",c->last_upstream);
    c->last_upstream=c->upstream_copy;
    if (!plan->ptr && *plan->id && !pending.security_rejected && !(result && (pending.queue_timeout ||
        (c->dominant_queue_ms && !*c->last_upstream && dns_now_ms()>=c->request_deadline)))) {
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
    c->queue_timeout=false;
    if (!public_only) c->queue_short=c->dominant_queue_ms!=0;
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
    struct exchange_trace trace;
    trace.count=trace.timeout_ms=0;
    server->trace=c->attempts ? &trace : NULL;
    int result = group_server_exchange(c,server,0,query,size,answer,length,deadline,resume_at,service_failed,sole_recovery);
    server->trace=NULL;
    if (result==GROUP_DEFERRED) {
        if (public_only) return_route(server);
        return result;
    }
    count_attempt_timeout(c,server,result,query);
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
        if (c->queue_timeout) json_string(attempt,"failure","queue_timeout");
        if (result) add_failed_trace(attempt,&trace);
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
