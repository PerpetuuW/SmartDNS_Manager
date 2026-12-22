/* SPDX-License-Identifier: MIT */
#include "dns_internal.h"

/* Run one client exchange per wire question. Followers yield their worker
 * while the owner is doing I/O, including when a DNS reply has zero TTL. */
static int wait_for_reply(struct configuration *c,struct dns_flight *f,uint8_t *query,
                       uint8_t *answer,size_t *length,uint64_t deadline,uint64_t *resume_at) {
    uint64_t now=dns_now_ms();
    if (!f->done) {
        if (now>=deadline) return -1;
        *resume_at=deadline; /* Owner wakes all waiting workers on completion. */
        return GROUP_DEFERRED;
    }
    snprintf(c->upstream_copy,sizeof(c->upstream_copy),"%s",f->upstream ? f->upstream : "");
    c->last_upstream=c->upstream_copy;
    c->last_path=f->path;
    c->last_origin=f->origin;
    if (!f->reply) return -1;
    c->shared_reply=true;
    memcpy(answer,f->reply,f->length);
    dns_put16(answer,dns_u16(query));
    *length=f->length;
    return 0;
}

/* The worker owns both legs. Never pass its writable log or reply buffer
 * to the helper. Joining before publishing also preserves DNSSEC precedence. */
struct ai_hedge {
    struct configuration config;
    pthread_t thread;
    int stop[2],result;
    const char *url;
    uint8_t *query,answer[DNS_MAX_PACKET];
    size_t size,length;
    uint64_t deadline;
};

static void *run_hedge(void *arg) {
    struct ai_hedge *h=arg;
    dns_set_cancel_fd(h->stop[0]);
    uint64_t resume=0;
    h->result=route_exchange(&h->config,h->url,h->query,h->size,h->answer,&h->length,
                             true,h->deadline,&resume,true,false);
    return NULL;
}

struct hedge_plan {
    struct configuration *config;
    const char *url;
    uint8_t *query;
    size_t size;
    uint64_t deadline;
    struct ai_hedge *pending;
    bool queue_short;
};

static void start_hedge(void *arg) {
    struct hedge_plan *plan=arg;
    struct configuration *c=plan->config;
    struct ai_hedge *h=malloc(sizeof(*h));
    if (!h) return;
    if (pipe(h->stop)) { free(h); return; }
    h->config=*c;
    h->config.shared=shared_config(c);
    h->config.attempts=c->attempts ? json_object_new_array() : NULL;
    h->config.ai_attempted=false;
    h->config.queue_short=plan->queue_short;
    h->query=plan->query; h->size=plan->size; h->url=plan->url;
    h->deadline=plan->deadline; h->length=0;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setstacksize(&attr,256*1024);
    int rc=pthread_create(&h->thread,&attr,run_hedge,h);
    pthread_attr_destroy(&attr);
    if (!rc) { plan->pending=h; return; }
    close(h->stop[0]); close(h->stop[1]);
    json_object_put(h->config.attempts);
    free(h);
}

static void free_hedge(struct ai_hedge *h) {
    json_object_put(h->config.attempts);
    free(h);
}
static uint64_t hedge_deadline(uint64_t start,uint64_t deadline,unsigned count) {
    uint64_t left=deadline-start,share=left/(count-1);
    if (share<AI_COLD_MIN_MS && left>=AI_COLD_MIN_MS+(count-2)*AI_WARM_MIN_MS)
        share=AI_COLD_MIN_MS;
    return start+share;
}

/* A service verdict changes ordering and caps latency; only DNS exchanges
 * open a transport circuit. Every attempt shares the same absolute deadline. */
static int ai_exchange(struct configuration *c,unsigned profile,const struct dns_question *q,
                       const char *primary,char reserve[AI_STANDBYS][251],bool failed,struct ai_runtime state,
                       uint64_t generation,uint64_t started,uint8_t *query,size_t size,
                       uint8_t *answer,size_t *length,uint64_t *resume_at) {
    struct configuration *root=shared_config(c);
    struct ai_runtime *live=&circuits[profile];
    struct ai_stats *stats=&ai_stats[profile];
    uint64_t now=dns_now_ms();
    bool blocked=ai_blocked(&state.primary,now);
    bool prefer_spare=failed || ai_unstable(&state.recent,now) || ai_slow_transport(&state.recent,now);
    bool recovering=prefer_spare || blocked || state.primary.failures>=2;
    uint64_t deadline=ai_deadline(started,false);
    unsigned order[AI_STANDBYS+1],count=0;
    if (!prefer_spare && !blocked) order[count++]=0;
    /* Preserve the agent's order on ties. Penalize failed client exchanges only. */
    unsigned first_spare=count;
    for (unsigned j=0;j<AI_STANDBYS;j++) {
        if (!*reserve[j] || ai_blocked(&state.reserve[j],now)) continue;
        unsigned pos=count++, cost=ai_penalty(&state.reserve[j]);
        while (pos>first_spare && ai_penalty(&state.reserve[order[pos-1]-1])>cost) {
            order[pos]=order[pos-1];
            pos--;
        }
        order[pos]=j+1;
    }
    if (prefer_spare && !blocked) order[count++]=0;
    /* Prefer a ready standby when recent failure counts are equal. */
    unsigned end=prefer_spare && !blocked ? count-1 : count;
    for (unsigned j=first_spare+1;j<end;j++) {
        unsigned a=order[first_spare]-1,b=order[j]-1;
        if (ai_penalty(&state.reserve[a])==ai_penalty(&state.reserve[b]) &&
            !ai_route_ready(reserve[a]) && ai_route_ready(reserve[b])) {
            order[first_spare]=b+1;
            order[j]=a+1;
            break;
        }
    }
    /* A transport shared across profiles can be in backoff even while this
     * profile still lists it. Budget only for endpoints that can run now. */
    if (count>1) {
        unsigned eligible[AI_STANDBYS+1],n=0;
        pthread_mutex_lock(&health_lock);
        for (unsigned i=0;i<count;i++) {
            unsigned slot=order[i];
            const char *url=slot ? reserve[slot-1] : primary;
            bool paused=false;
            for (size_t j=0;j<root->group_server_count;j++) {
                const struct group_health *entry=&root->group_servers[j];
                if (!strcmp(entry->url,url)) {
                    paused=entry->retry_after>now;
                    break;
                }
            }
            if (!paused) eligible[n++]=slot;
        }
        pthread_mutex_unlock(&health_lock);
        if (n) {
            memcpy(order,eligible,n*sizeof(*order));
            count=n;
        }
    }
    bool owner=false;
    if (!count && resume_at && now<deadline) {
        /* One live recovery owner per profile, even during a client retry storm. */
        pthread_mutex_lock(&cache_lock);
        if (root->generation==generation && live->revision==state.revision && now>=live->retry_at) {
            live->retry_at=deadline;
            owner=true;
            order[count++]=0;
        }
        pthread_mutex_unlock(&cache_lock);
    }
    bool skipped=!count;
    bool refused=false,queue_only=true;
    uint64_t claim=deadline;
    struct ai_hedge *pending=NULL;
    for (unsigned pos=0;pos<count;pos++) {
        now=dns_now_ms();
        if (!pending && now>=deadline) break;
        unsigned slot=order[pos];
        const char *url=slot ? reserve[slot-1] : primary;
        uint64_t attempt=ai_attempt_deadline(now,deadline,pos,count);
        uint64_t cap=UINT64_MAX;
        if (!pos && count>1) {
            /* Warm routes need no handshake. Preserve room for cold standbys. */
            bool ready=ai_route_ready(url);
            cap=now+(ready ? AI_COLD_MIN_MS : AI_COLD_MIN_MS+100);
            if (attempt>cap) attempt=cap;
        }
        int result;
        if (pending) {
            struct configuration *leg=&pending->config;
            result=pending->result;
            c->attempt_short=leg->attempt_short;
            c->queue_timeout=leg->queue_timeout;
            c->attempt_timeout=leg->attempt_timeout;
            c->ai_attempted|=leg->ai_attempted;
            if (leg->attempts && json_object_array_length(leg->attempts))
                json_object_array_add(c->attempts,json_object_get(json_object_array_get_idx(leg->attempts,0)));
            if (result!=GROUP_DEFERRED) {
                snprintf(c->upstream_copy,sizeof(c->upstream_copy),"%s",url);
                c->last_upstream=c->upstream_copy;
            }
            if (!result) {
                *length=pending->length;
                memcpy(answer,pending->answer,*length);
            }
            free_hedge(pending);
            pending=NULL;
        } else {
            c->queue_short=false;
            if (c->dominant_queue_ms) {
                uint64_t full=ai_attempt_deadline(now,deadline+c->dominant_queue_ms,pos,count);
                if (full>cap) full=cap;
                c->queue_short=2*(attempt-now)<=full-now;
            }
            struct hedge_plan plan={0};
            if (!pos && count>1 && resume_at && attempt>now+AI_HEDGE_MS && order[1]) {
                uint64_t start=now+AI_HEDGE_MS;
                uint64_t until=hedge_deadline(start,deadline,count);
                bool shortened=c->dominant_queue_ms && 2*(until-start)<=
                    hedge_deadline(start,deadline+c->dominant_queue_ms,count)-start;
                plan=(struct hedge_plan){c,reserve[order[1]-1],query,size,until,NULL,shortened};
                dns_on_wait(start,start_hedge,&plan);
            }
            result=route_exchange(c,url,query,size,answer,length,true,attempt,resume_at,recovering,owner);
            dns_on_wait(0,NULL,NULL);
            pending=plan.pending;
            if (pending) {
                int rc=result ? -1 : answer[3]&15;
                bool stop=rc==0 || rc==3 || (rc==2 &&
                    dns_classify_servfail(answer,*length)!=DNS_FAILURE_TEMPORARY);
                if (stop) {
                    int written=write(pending->stop[1],"x",1);
                    (void)written;
                }
                pthread_join(pending->thread,NULL);
                close(pending->stop[0]); close(pending->stop[1]);
                if (stop) { free_hedge(pending); pending=NULL; }
            }
        }
        if (result==GROUP_DEFERRED) {
            /* The shared transport may already be paused by another profile.
             * Try this profile's own reserves within the original time limit. */
            recovering=true;
            skipped=pos+1==count;
            continue;
        }
        int code=result ? -1 : answer[3]&15;
        queue_only=queue_only && c->queue_timeout;
        if (queue_only) c->ai_note="queue_timeout";
        else c->ai_note=NULL;
        bool ok=code==0 || code==3;
        bool protected_failure=code==2 && dns_classify_servfail(answer,*length)!=DNS_FAILURE_TEMPORARY;
        pthread_mutex_lock(&cache_lock);
        bool current=root->generation==generation && live->revision==state.revision;
        if (current && resume_at) {
            /* The request already paid the timeout. Only rapid failures need
             * a short quiet period, and never reserve a slot for deferred I/O. */
            if (owner && live->retry_at==claim)
                live->retry_at=dns_now_ms()-now<200 ? now+200 : 0;
            struct ai_circuit *circuit=slot ? &live->reserve[slot-1] : &live->primary;
            if (!slot && !c->attempt_short) live->transport_failed=result!=0;
            if (ok) {
                ai_outcome(circuit,true,dns_now_ms());
                if (slot) stats->standby++;
                else live->retry_at=0;
            } else if (protected_failure) stats->protected_dns++;
            else {
                if (result && !c->queue_timeout) stats->transport++;
                if (result && c->attempt_timeout && !c->queue_timeout) stats->timeouts++;
                if (code==5) stats->refused++;
                if (code==2) stats->servfail++;
                /* NOTIMP describes this question, not endpoint availability. */
                if (!c->attempt_short && code!=4) ai_outcome(circuit,false,dns_now_ms());
            }
            if (!slot && !c->attempt_short && (ok || result || code==5 || (code==2 && !protected_failure))) {
                /* Don't blame an endpoint for a budget lost in the local queue. */
                bool timeout=result && c->attempt_timeout;
                uint64_t end=dns_now_ms();
                if (ok || timeout) ai_record_client(&stats->quality,timeout,end);
                ai_sample(&live->recent,ok,timeout,end);
                if (!ok && (ai_unstable(&live->recent,end) || ai_slow_transport(&live->recent,end)))
                    stats->wake_ms=end;
            }
            if (!slot && !c->attempt_short) ai_note_reply(&ai_failures[profile],q,code,dns_now_ms());
        }
        pthread_mutex_unlock(&cache_lock);
        /* Fail over this question independently of the persistent circuit.
         * A signed or ambiguous SERVFAIL must never be bypassed. */
        if (ok || !current || protected_failure || (!result && code!=5 && code!=2 && code!=1 &&
            !dns_retry_notimp(query,code))) {
            if (pending) free_hedge(pending);
            return result;
        }
        if (code==5) refused=true;
        if (pos+1==count) {
            if (result && refused) break;
            return result;
        }
        recovering=true;
    }
    if (resume_at && !c->ai_attempted && dns_now_ms()>=deadline && !skipped) {
        c->ai_note="queue_timeout";
        pthread_mutex_lock(&cache_lock);
        stats->queue_expired++;
        pthread_mutex_unlock(&cache_lock);
    }
    if (resume_at && skipped) {
        if (!c->ai_attempted) c->ai_note=!count ? "profile_pause" : "endpoint_pause";
        pthread_mutex_lock(&cache_lock);
        if (root->generation==generation && live->revision==state.revision) {
            if (owner && live->retry_at==claim) live->retry_at=0;
            stats->skipped++;
            stats->wake_ms=dns_now_ms();
        }
        pthread_mutex_unlock(&cache_lock);
    }
    if (refused) {
        /* Do not turn a policy refusal into an eligible stale cache hit if
         * the following endpoint timed out. */
        memcpy(answer,query,q->end);
        dns_put16(answer+2,0x8085|(dns_u16(query+2)&0x0110));
        memset(answer+6,0,6);
        *length=q->end;
        return 0;
    }
    return -1;
}
bool temporary_reply(const uint8_t *answer,size_t length) {
    return (answer[3]&15)==2 && dns_classify_servfail(answer,length)==DNS_FAILURE_TEMPORARY;
}
/* The cache lives only in this process. A wall clock correction must never
 * turn a valid hit into a network request or change its remaining TTL. */
time_t cache_now(void) {
    return (time_t)(dns_now_ms()/1000);
}
/* Local negative answer for unassigned reverse zones, including DNS-SD.
 * Match only complete labels. Public PTR and explicit routes stay upstream. */
/* Both paths use the same local policy. The caller holds hosts_lock. */
static bool allow_hosts(const struct configuration *c,bool marker) {
    return !c->gateway_mode || c->gateway_local || marker;
}

static bool private_reverse(const struct dns_question *q) {
    if (q->type!=12 || q->class_id!=1) return false;
    static const char *const zones[]={
        "10.in-addr.arpa","168.192.in-addr.arpa","127.in-addr.arpa","254.169.in-addr.arpa",
        "c.f.ip6.arpa","d.f.ip6.arpa","8.e.f.ip6.arpa","9.e.f.ip6.arpa",
        "a.e.f.ip6.arpa","b.e.f.ip6.arpa",
        "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa",
        "16.172.in-addr.arpa","17.172.in-addr.arpa","18.172.in-addr.arpa","19.172.in-addr.arpa",
        "20.172.in-addr.arpa","21.172.in-addr.arpa","22.172.in-addr.arpa","23.172.in-addr.arpa",
        "24.172.in-addr.arpa","25.172.in-addr.arpa","26.172.in-addr.arpa","27.172.in-addr.arpa",
        "28.172.in-addr.arpa","29.172.in-addr.arpa","30.172.in-addr.arpa","31.172.in-addr.arpa"
    };
    size_t n=strlen(q->name);
    for (size_t i=0;i<sizeof(zones)/sizeof(*zones);i++) {
        size_t len=strlen(zones[i]);
        if (n>=len && (n==len || q->name[n-len-1]=='.') && !strcmp(q->name+n-len,zones[i])) return true;
    }
    return false;
}
static size_t local_rcode(const struct dns_question *q,const uint8_t *query,uint8_t *answer,unsigned code) {
    memcpy(answer,query,q->end);
    dns_put16(answer+2,0x8080|code|(dns_u16(query+2)&0x0110));
    memset(answer+6,0,6);
    return q->end;
}
int resolve(struct configuration *c, struct host_table *hosts,
                   uint8_t *query, size_t size, uint8_t *answer, size_t capacity, size_t *length,
                   uint64_t started,uint64_t queue_ms,uint64_t *resume_at,bool trace,struct dns_flight **waiting) {
    const char *rule, *excluded;
    if (c->attempts) json_object_put(c->attempts);
    c->attempts=trace ? json_object_new_array() : NULL;
    struct configuration *shared=shared_config(c);
    c->last_path=c->gateway_mode ? "gateway" : "upstream";
    c->last_rule=c->last_source=c->last_group=c->last_upstream="";
    c->last_origin="";
    c->shared_reply=false;
    c->ai_note=NULL;
    c->ptr_cache=NULL;
    c->stale_status=NULL;
    c->ordinary_stale=c->ordinary_error=c->ordinary_wait=false;
    c->ai_request=false;
    c->ai_attempted=false;
    c->queue_short=c->queue_timeout=false;
    c->dominant_queue_ms=0;
    c->exclusion_copy[0]=0;
    struct dns_question parsed;
    if (dns_question(query,size,&parsed) || dns_validate(query,size) || (dns_u16(query+2)&0xf800)) return -1;
    if (!started) started=dns_now_ms();
    c->request_deadline=started+(parsed.type==12 ? PTR_CLIENT_MS : NORMAL_CLIENT_MS)-REPLY_MARGIN_MS;
    char endpoint[sizeof(c->upstream_copy)] = "";
    char reserve[AI_STANDBYS][251] = {{0}};
    struct dns_flight *owner=NULL;
    bool group_route = false;
    const char *named_id=NULL;
    unsigned ai_profile = 0;
    bool service_failed = false;
    pthread_rwlock_rdlock(&hosts_lock);
    bool marker = dns_service_marker(parsed.name);
    c->count_client_attempts=resume_at && !marker;
    if (allow_hosts(c,marker)) {
        int local=hosts_answer(hosts,query,size,answer,capacity,length,&rule,&excluded);
        if (excluded)
            snprintf(c->exclusion_copy,sizeof(c->exclusion_copy),"%s",excluded);
        if (local) {
            if (local<0) { pthread_rwlock_unlock(&hosts_lock); return -1; }
            c->last_path="hosts";
            snprintf(c->rule_copy,sizeof(c->rule_copy),"%s",rule);
            const char *source=hosts_metadata(hosts,rule,'o'),*group=hosts_metadata(hosts,rule,'g');
            snprintf(c->source_copy,sizeof(c->source_copy),"%s",source ? source : "");
            snprintf(c->group_copy,sizeof(c->group_copy),"%s",group ? group : "");
            c->last_rule=c->rule_copy; c->last_source=c->source_copy; c->last_group=c->group_copy;
            pthread_rwlock_unlock(&hosts_lock);
            return 0;
        }
    }
    if (parsed.type==1 || parsed.type==28) {
        for (size_t i=0;i<c->ntp_count;i++) {
            if (strcmp(parsed.name,c->ntp[i])) continue;
            pthread_rwlock_unlock(&hosts_lock);
            c->last_path="ntp";
            for (size_t server=0;server<c->bootstrap_count;server++) {
                if (dns_now_ms()>=c->request_deadline) break;
                if (!bootstrap_exchange(c->bootstrap_addresses[server],query,size,answer,length,c->request_deadline)) {
                    c->last_upstream=c->bootstrap_addresses[server]; return 0;
                }
            }
            return -1;
        }
    }
    if (!marker) {
        const char *group = NULL;
        const char *url = hosts_route(hosts, parsed.name, &group);
        if (url) {
            group_route = true;
            const char *profile = hosts_metadata(hosts, group, 'a');
            named_id=hosts_metadata(hosts,group,'r');
            if (profile) ai_profile = dns_ai_profile(profile);
            c->ai_request=ai_profile!=0;
            service_failed = hosts->ai_service_failed[ai_profile];
            if (ai_profile) for (unsigned j=0;j<AI_STANDBYS;j++)
                if (hosts->ai_standby[ai_profile][j] && hosts->ai_standby_until[ai_profile][j]>time(NULL))
                    snprintf(reserve[j],sizeof(reserve[j]),"%s",hosts->ai_standby[ai_profile][j]);
            snprintf(endpoint, sizeof(endpoint), "%s", url);
            snprintf(c->group_copy, sizeof(c->group_copy), "%s", group);
            c->last_group = c->group_copy;
        }
    }
    if (!group_route && private_reverse(&parsed)) {
        pthread_rwlock_unlock(&hosts_lock);
        if (parsed.end>capacity) return -1;
        *length=local_rcode(&parsed,query,answer,3);
        c->last_path="private_ptr";
        return 0;
    }
    pthread_mutex_lock(&cache_lock);
    uint64_t generation=shared->generation;
    struct ai_runtime state=circuits[ai_profile];
    const char *upstream;
    int cached=cache_client_reply(&shared->cache,&parsed,query,size,answer,length,cache_now(),
                                  &c->last_origin,&upstream);
    if (cached) {
        snprintf(c->upstream_copy,sizeof(c->upstream_copy),"%s",upstream);
        c->last_upstream=c->upstream_copy;
    }
    /* A transport variant waits for the owner's failure marker only.
     * Never copy another client's cookie, question or positive response. */
    if (waiting && *waiting && ((*waiting)->generation!=generation || (*waiting)->profile!=ai_profile ||
        ((*waiting)->ptr_key_size && !flight_exact(*waiting,query,size)))) {
        flight_release(*waiting);
        *waiting=NULL;
    }
    if (!cached && waiting && *waiting && !ai_profile) {
        int rc=wait_for_reply(c,*waiting,query,answer,length,c->request_deadline,resume_at);
        pthread_mutex_unlock(&cache_lock);
        pthread_rwlock_unlock(&hosts_lock);
        return rc;
    }
    if (!cached && ai_profile && *endpoint && waiting) {
        /* During a recovery probe, yield the worker rather than failing
         * every unrelated domain in this profile. Keep the original deadline. */
        uint64_t now_ms=dns_now_ms();
        if (!*waiting && ai_blocked(&state.primary,now_ms) && state.retry_at>now_ms &&
            now_ms+20<ai_deadline(started,false)) {
            bool spare=false;
            for (unsigned j=0;j<AI_STANDBYS;j++)
                if (*reserve[j] && !ai_blocked(&state.reserve[j],now_ms)) spare=true;
            /* Join the recovery owner before waiting for its slot, including
             * when the response has TTL zero and will not be cached. */
            if (!spare) *waiting=flight_join(ai_profile,generation,query,size,NULL,0,NULL);
            if (!spare && !*waiting && state.transport_failed &&
                cache_stale_ai(&shared->cache,query,size,ai_profile,answer,length,cache_now())) {
                cache_get_trace(&shared->cache,query,size,&c->last_origin,&upstream);
                snprintf(c->upstream_copy,sizeof(c->upstream_copy),"%s",upstream);
                c->last_upstream=c->upstream_copy;
                c->last_origin="stale";
                c->last_path="cache";
                c->ai_note="stale";
                ai_stats[ai_profile].stale++;
                pthread_mutex_unlock(&cache_lock);
                pthread_rwlock_unlock(&hosts_lock);
                return 0;
            }
            if (!spare && !*waiting) {
                *resume_at=now_ms+20;
                pthread_mutex_unlock(&cache_lock);
                pthread_rwlock_unlock(&hosts_lock);
                return GROUP_DEFERRED;
            }
        }
        if (!*waiting) {
            bool lead;
            struct dns_flight *f=flight_join(ai_profile,generation,query,size,NULL,0,&lead);
            if (lead) owner=f;
            else *waiting=f;
        }
        if (*waiting) {
            c->last_path="group";
            c->ai_note="coalesced";
            int rc=wait_for_reply(c,*waiting,query,answer,length,
                               ai_deadline(started,true),resume_at);
            pthread_mutex_unlock(&cache_lock);
            pthread_rwlock_unlock(&hosts_lock);
            return rc;
        }
    }
    pthread_mutex_unlock(&cache_lock);
    struct named_plan named={0};
    bool via_profile=named_id!=NULL;
    uint64_t budget=c->request_deadline-started;
    if (ai_profile) budget=AI_EXCHANGE_MS;
    else if (group_route && !via_profile && parsed.type!=12) budget=GROUP_CLIENT_TIMEOUT_MS;
    if (queue_ms>budget/2) c->dominant_queue_ms=queue_ms;
    if (!cached && via_profile) plan_named(shared,named_id,parsed.type==12,short_queued_ptr(c,parsed.type==12),
                                          (query[2]&1) && !(query[3]&0x10),&named);
    pthread_rwlock_unlock(&hosts_lock);
    if (cached) { c->last_path="cache"; return 0; }
    int result;
    if (group_route) {
        c->last_path = "group";
        if (via_profile) {
            result=named_exchange(&named,c,query,size,answer,length,resume_at);
            goto done;
        }
        if (!*endpoint) return -1;
        if (ai_profile)
            result=ai_exchange(c,ai_profile,&parsed,endpoint,reserve,service_failed,state,
                               generation,started,query,size,answer,length,resume_at);
        else result=route_exchange(c,endpoint,query,size,answer,length,false,
                                   parsed.type==12 ? c->request_deadline : started+GROUP_CLIENT_TIMEOUT_MS,
                                   resume_at,false,false);
        goto done;
    }
    /* Expired queue entries must not trigger transport failure accounting. */
    if (dns_now_ms()>=c->request_deadline) {
        if (resume_at && !c->gateway_mode && parsed.type!=12) {
            pthread_mutex_lock(&health_lock);
            c->ordinary_wait=shared->retry_after!=0 || shared->search.down;
            c->ordinary_stale=c->ordinary_wait && profile_timed_out(shared);
            pthread_mutex_unlock(&health_lock);
        }
        if (!c->ordinary_wait) return -1;
        result=-1;
        goto done;
    }
    result=profile_exchange(c,query,size,answer,length,parsed.type==12,resume_at);
    if (result==GROUP_DEFERRED && !c->ordinary_stale) return result;
    /* Mirror the worker's SERVFAIL only for a real attempted reverse lookup.
     * Queue expiration, profile backoff and diagnostics never seed the cache. */
    if (result && parsed.type==12 && resume_at && *c->last_upstream && !c->queue_timeout) {
        memcpy(answer,query,parsed.end);
        dns_put16(answer+2,0x8082|(dns_u16(query+2)&0x0110));
        memset(answer+6,0,6);
        *length=parsed.end;
        result=0;
    }
done:
    if (c->ordinary_wait && !c->ordinary_stale) c->stale_status="not_timeout";
    if (!result || ai_profile || c->ordinary_stale || c->ordinary_error) {
        pthread_mutex_lock(&cache_lock);
        if (shared->generation==generation) {
            time_t now=cache_now();
            bool temporary=ai_profile && !result && temporary_reply(answer,*length);
            if (!result && !temporary) {
                /* A refusal is returned verbatim and cannot refresh a TTL.
                 * Keep the last good entry for a later transport failure. */
                if (ai_profile && (answer[3]&15)!=5) cache_forget(&shared->cache,query,size);
                if (!group_route && parsed.type==12 && resume_at && (answer[3]&15)==2) {
                    int saved=cache_ptr_failure(&shared->cache,query,size,answer,*length,now,c->max_ttl,c->last_upstream);
                    if (trace) {
                        c->ptr_cache=saved==1 ? "stored" : saved==2 ? "already_stored" :
                            saved<0 ? "no_memory" :
                            !shared->cache.capacity || !c->max_ttl ? "disabled" :
                            query[3]&16 ? "cd" :
                            dns_classify_servfail(answer,*length)==DNS_FAILURE_STOP ? "protected" : "ineligible";
                    }
                } else {
                    if (!group_route && !c->gateway_mode) cache_forget(&shared->cache,query,size);
                    if (cache_store(&shared->cache,query,size,answer,*length,now,c->max_ttl)>0) {
                        cache_set_trace(&shared->cache,query,size,c->last_path,c->last_upstream);
                        if (ai_profile) cache_mark_ai(&shared->cache,query,size,ai_profile);
                        else if (c->ordinary_stale) cache_mark_normal(&shared->cache,query,size);
                    }
                }
            } else if (c->ordinary_error) {
                /* A failed trust check must not leave an expired answer
                 * eligible for the next timeout. */
                cache_forget(&shared->cache,query,size);
            } else if (ai_profile ? cache_stale_ai(&shared->cache,query,size,ai_profile,answer,length,now) :
                       cache_stale_normal(&shared->cache,query,size,answer,length,now)) {
                const char *source;
                cache_get_trace(&shared->cache,query,size,&c->last_origin,&source);
                snprintf(c->upstream_copy,sizeof(c->upstream_copy),"%s",source);
                c->last_upstream=c->upstream_copy;
                c->last_path="cache";
                c->ai_note="stale";
                c->ordinary_wait=false;
                if (!ai_profile) c->stale_status="hit";
                if (ai_profile && resume_at) ai_stats[ai_profile].stale++;
                c->last_origin="stale";
                result=0;
            } else if (!ai_profile && c->ordinary_stale) {
                c->stale_status=cache_stale_miss(&shared->cache,query,size,now);
            }
        }
        bool queue_failure=c->ai_note && !strcmp(c->ai_note,"queue_timeout");
        if (ai_profile && resume_at && result && c->ai_attempted && queue_failure)
            ai_stats[ai_profile].queue_expired++;
        if (ai_profile && resume_at && generation==shared->generation &&
            circuits[ai_profile].revision==state.revision &&
            !queue_failure &&
            (result || (answer[3]&15)==5 ||
             ((answer[3]&15)==2 && dns_classify_servfail(answer,*length)==DNS_FAILURE_TEMPORARY)) &&
            (service_failed || ai_blocked(&circuits[ai_profile].primary,dns_now_ms()))) {
            struct ai_stats *stats=&ai_stats[ai_profile];
            stats->exhausted++;
            stats->wake_ms=dns_now_ms();
        }
        flight_finish(owner,answer,result ? 0 : *length,c->last_path,c->last_origin,c->last_upstream);
        pthread_mutex_unlock(&cache_lock);
    }
    return result;
}
void decorate_event(struct json_object *event,struct configuration *c) {
    if (!event) return;
    json_string(event,"profile",c->gateway_mode ? "gateway" : "normal");
    json_string(event,"origin",c->last_origin);
    json_string(event,"exclusion",c->exclusion_copy);
    if (c->ai_note) json_string(event,"ai_note",c->ai_note);
    if (c->ptr_cache) json_string(event,"ptr_cache",c->ptr_cache);
    if (c->ai_request) json_object_object_add(event,"dns_ai",json_object_new_boolean(true));
    json_object_object_add(event,"gateway_local",json_object_new_boolean(c->gateway_local));
    struct json_object *attempts=NULL;
    if (c->attempts && !json_object_deep_copy(c->attempts,&attempts,NULL))
        json_object_object_add(event,"attempts",attempts);
    if (!strcmp(c->last_path,"cache"))
        json_object_object_add(event,"cached",json_object_new_boolean(true));
}

/* Only validated AI questions reach this path. A completed identical flight
 * (including a refusal) takes precedence over any expired cache entry. */
size_t expire_ai(struct configuration *root,struct host_table *hosts,struct dns_job *job,uint8_t *answer) {
    const uint8_t *query=job->query;
    struct dns_question q;
    dns_question(query,job->size,&q);
    char peer[64]="";
    bool logging=atomic_load(&root->telemetry->logging);
    if (logging) getnameinfo((struct sockaddr *)&job->peer,job->peer_size,peer,sizeof(peer),NULL,0,NI_NUMERICHOST);
    pthread_rwlock_rdlock(&hosts_lock);
    const char *group=NULL,*origin="",*server="",*path="group",*note="queue_timeout";
    hosts_route(hosts,q.name,&group);
    const char *id=group ? hosts_metadata(hosts,group,'a') : NULL;
    unsigned profile=id ? dns_ai_profile(id) : 0;
    size_t length=0;
    pthread_mutex_lock(&cache_lock);
    struct dns_flight *f=job->waiting;
    bool joined=profile && f && f->profile==profile && f->generation==root->generation;
    if (joined && f->done) note="coalesced";
    bool shared_reply=joined && f->done && f->reply;
    if (shared_reply) {
        length=f->length;
        memcpy(answer,f->reply,length);
        dns_put16(answer,dns_u16(query));
        path=f->path;
        origin=f->origin;
        server=f->upstream ? f->upstream : "";
    } else if (profile && cache_get(&root->cache,query,job->size,answer,&length,cache_now())) {
        cache_get_trace(&root->cache,query,job->size,&origin,&server);
        path="cache";
        note="";
    } else {
        if (profile && (!joined || !f->done)) ai_stats[profile].queue_expired++;
        length=q.end;
        memcpy(answer,query,length);
        dns_put16(answer+2,0x8082|(dns_u16(query+2)&0x0110));
        memset(answer+6,0,6);
    }
    double elapsed=(double)(dns_now_ms()-job->started);
    J *event=logging ? telemetry_event(query,job->size,answer,length,path,"","",group ? group : "",
                                      server,peer,false,elapsed) : NULL;
    if (event) {
        if (!shared_reply && !strcmp(path,"cache")) m_flag(event,"expired_cache",true);
        if (shared_reply) m_flag(event,"waited_for_reply",true);
        json_string(event,"origin",origin);
        json_string(event,"ai_note",note);
        json_number(event,"queue_ms",job->queue_ms);
        m_flag(event,"dns_ai",true);
        json_string(event,"profile",root->gateway_mode ? "gateway" : "normal");
        m_flag(event,"gateway_local",root->gateway_local);
    }
    flight_release(f);
    pthread_mutex_unlock(&cache_lock);
    pthread_rwlock_unlock(&hosts_lock);
    pthread_mutex_lock(&telemetry_lock);
    if (logging) telemetry_record(root->telemetry,event);
    else telemetry_count_reply(root->telemetry,&q,path,query,answer,length,
                               elapsed,true,note,shared_reply,true);
    if (event) json_object_put(event);
    pthread_mutex_unlock(&telemetry_lock);
    dns_put16(answer+2,dns_u16(answer+2)|0x0080);
    return length;
}

size_t fast_local(struct configuration *config,struct host_table *hosts,
                         struct dns_job *job,uint8_t *answer) {
    const uint8_t *query=job->query;
    size_t size=job->size;
    job->priority=JOB_NORMAL;
    struct dns_question q;
    if (dns_question(query,size,&q) || (dns_u16(query+2)&0xf800)) return false;
    bool truncated=(query[2]&2)!=0;
    if (!truncated && dns_validate(query,size)) return false;
    const char *rule=NULL,*exclusion=NULL;
    size_t length=0;
    struct json_object *event=NULL;
    char peer_text[64]="";
    bool logging=atomic_load(&config->telemetry->logging);
    if (logging)
        getnameinfo((const struct sockaddr *)&job->peer,job->peer_size,peer_text,sizeof(peer_text),NULL,0,NI_NUMERICHOST);
    bool marker=dns_service_marker(q.name);
    pthread_rwlock_rdlock(&hosts_lock);
    int local=0;
    const char *local_path="hosts",*route_group=NULL;
    if (truncated) {
        /* Missing sections can affect routing or DNSSEC. Do not resolve a
         * partial query, even when its question alone matches local data. */
        local=1;
        local_path="truncated_query";
        length=local_rcode(&q,query,answer,1);
        if (!dns_u16(query+6) && !dns_u16(query+8) && dns_u16(query+10)==1 &&
            size-q.end>=11 && !query[q.end] && dns_u16(query+q.end+1)==41 &&
            size-q.end-11==dns_u16(query+q.end+9)) {
            uint8_t *opt=answer+length;
            memset(opt,0,11);
            dns_put16(opt+1,41);
            dns_put16(opt+3,1232);
            opt[7]=query[q.end+7]&0x80;
            dns_put16(answer+10,1);
            length+=11;
        }
    } else if (allow_hosts(config,marker))
        local=hosts_answer(hosts,query,size,answer,DNS_MAX_PACKET,&length,&rule,&exclusion);
    if (!local && private_reverse(&q) && !hosts_route(hosts,q.name,&route_group)) {
        local=1;
        local_path="private_ptr";
        length=local_rcode(&q,query,answer,3);
    }
    if (local==1 && logging) {
        event=telemetry_event(query,size,answer,length,local_path,rule,rule ? hosts_metadata(hosts,rule,'o') : "",
                              rule ? hosts_metadata(hosts,rule,'g') : "","",peer_text,false,0);
    }
    if (local!=1) {
        pthread_mutex_lock(&cache_lock);
        const char *origin,*upstream;
        int cached=cache_client_reply(&config->cache,&q,query,size,answer,&length,cache_now(),
                                      logging ? &origin : NULL,logging ? &upstream : NULL);
        if (cached && logging) {
            const char *group = NULL;
            if (!strcmp(origin, "group"))
                hosts_route(hosts, q.name, &group);
            event=telemetry_event(query,size,answer,length,"cache","","",group,upstream,peer_text,false,0);
            if (event) {
                json_string(event,"origin",origin);
                json_object_object_add(event,"cached",json_object_new_boolean(true));
            }
            if (event && exclusion) json_string(event,"exclusion",exclusion);
        }
        pthread_mutex_unlock(&cache_lock);
        if (!cached) {
            const char *group=NULL;
            if (q.type==12) {
                job->priority=JOB_PTR;
                job->share_ptr=config->cache.capacity && config->max_ttl &&
                               (marker || !hosts_route(hosts,q.name,&group));
            }
            else if (!marker && hosts_route(hosts,q.name,&group) && group) {
                const char *id=hosts_metadata(hosts,group,'a');
                if (id) {
                    job->priority=JOB_AI;
                    job->ai_profile=dns_ai_profile(id);
                }
            }
            pthread_rwlock_unlock(&hosts_lock);
            return 0;
        }
    }
    pthread_rwlock_unlock(&hosts_lock);
    if (event) {
        json_string(event,"profile",config->gateway_mode ? "gateway" : "normal");
        json_object_object_add(event,"gateway_local",json_object_new_boolean(config->gateway_local));
    }
    pthread_mutex_lock(&telemetry_lock);
    if (logging) telemetry_record(config->telemetry,event);
    else telemetry_count_reply(config->telemetry,&q,local==1 ? local_path : "cache",query,answer,length,0,false,NULL,false,false);
    if (event) json_object_put(event);
    pthread_mutex_unlock(&telemetry_lock);
    dns_put16(answer+2,dns_u16(answer+2)|0x0080);
    return length;
}
