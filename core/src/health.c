/* SPDX-License-Identifier: MIT */
#include "dns_internal.h"
#include <openssl/rand.h>

/* One resolver process. All observations and snapshots hold health_lock.
 * Mixed transport timeouts and full profile pauses share a history.
 * DNS errors still prove transport reachability. */
enum { HISTORY=8, HOSTS_PER_EVENT=10, TRANSPORTS=4, RECENT=12 };
static const char *const protocols[TRANSPORTS]={"DoQ","DoT","DoH","DoH3"};
struct evidence {
    const char *failure;
    uint64_t elapsed;
    char host[96];
    struct tls_failure tls;
    bool connected,reused;
};
static const char *const miss_reasons[]={"missing","expired","type","disabled","ineligible","unusable","not_timeout"};
enum { MISS_REASONS=sizeof(miss_reasons)/sizeof(*miss_reasons) };
struct probe_sample { uint64_t at,oldest_ms; unsigned count; };
struct incident {
    struct probe_sample probes;
    time_t at;
    uint64_t begin,end;
    unsigned skipped,stale,count,queue_samples;
    unsigned misses,miss_reason[MISS_REASONS];
    uint64_t received[2],timestamped[2];
    uint64_t max_queue,max_defer,max_prequeue_us,max_socket_us,prequeue_samples,growth_at,growth_us;
    struct evidence transport[TRANSPORTS];
    const char *tcp[2], *dns;
    bool checked;
    const char *reason;
    char hosts[HOSTS_PER_EVENT][96];
};
static struct {
    struct incident history[HISTORY];
    uint64_t probe_start[WORKER_COUNT];
    struct probe_sample last_timeout;
    uint64_t growth_at,growth_us;
    unsigned cursor,stored;
    uint64_t skipped,stale;
    struct { char host[256]; uint64_t at; unsigned protocol; bool private_host;
             struct evidence sample; } recent[RECENT];
    uint64_t incidents, active_until, reserve_first, dot_first;
    time_t last_incident;
} network;

/* Only permanent workers execute periodic upstream probes. */
void network_set_probe_start(unsigned worker,uint64_t started) {
    pthread_mutex_lock(&health_lock);
    network.probe_start[worker]=started;
    pthread_mutex_unlock(&health_lock);
}
bool network_unavailable(struct configuration *root,uint64_t now) {
    pthread_mutex_lock(&health_lock);
    bool down=network.active_until>now || root->search.down;
    pthread_mutex_unlock(&health_lock);
    return down;
}

static struct incident *current_incident(void) {
    struct incident *e=&network.history[network.cursor];
    return network.stored && !e->end ? e : NULL;
}
void network_pool_growth(uint64_t at,uint64_t elapsed_us) {
    pthread_mutex_lock(&health_lock);
    network.growth_at=at;
    network.growth_us=elapsed_us;
    struct incident *e=current_incident();
    if (e) { e->growth_at=at; e->growth_us=elapsed_us; }
    pthread_mutex_unlock(&health_lock);
}
static void incident_host(struct incident *e,const char *host) {
    for (unsigned i=0;i<e->count;i++) if (!strcmp(e->hosts[i],host)) return;
    if (e->count<HOSTS_PER_EVENT)
        snprintf(e->hosts[e->count++],sizeof(e->hosts[0]),"%.95s",host);
}
static struct incident *incident_start(const char *reason,uint64_t now) {
    struct incident *e=current_incident();
    if (e) return e;
    network.cursor=(network.cursor+1)%HISTORY;
    if (network.stored<HISTORY) network.stored++;
    e=&network.history[network.cursor];
    *e=(struct incident){.at=time(NULL),.begin=now,.reason=reason};
    if (network.growth_at && now>=network.growth_at && now-network.growth_at<=10000) {
        e->growth_at=network.growth_at;
        e->growth_us=network.growth_us;
    }
    if (network.last_timeout.at && now-network.last_timeout.at<=10000) e->probes=network.last_timeout;
    return e;
}
static struct evidence evidence(const struct upstream *s,bool private_host) {
    const struct upstream_health *h=&s->health;
    struct evidence v={
        .failure=h->certificate_error ? "certificate" : h->timed_out ? "timeout" :
            h->tls_error.stage ? "tls" : "exchange",
        .elapsed=h->latency_ms,.tls=h->tls_error,
        .connected=h->connected,.reused=h->reused
    };
    snprintf(v.host,sizeof(v.host),"%.95s",private_host ? "Gateway" : s->host);
    return v;
}
static void incident_server(struct incident *e,const struct upstream *s) {
    incident_host(e,s->host);
    if (s->health.failed) e->transport[s->protocol]=evidence(s,false);
}
void network_pause(const struct configuration *root) {
    struct incident *e=incident_start("profile_down",dns_now_ms());
    for (size_t i=0;i<root->upstream_count;i++) incident_server(e,&root->upstreams[i]);
    for (size_t i=0;i<root->fallback_count;i++) incident_server(e,&root->fallbacks[i]);
}
void network_wait_result(bool skipped,const char *status,uint64_t queued,uint64_t deferred,uint64_t started,const struct dns_job *job) {
    uint64_t finished=dns_now_ms();
    bool stale=status && !strcmp(status,"hit");
    pthread_mutex_lock(&health_lock);
    struct incident *e=current_incident();
    network.skipped+=skipped;
    network.stale+=stale;
    if (e) {
        e->skipped+=skipped;
        e->stale+=stale;
        if (status && !stale) {
            e->misses++;
            for (unsigned i=0;i<MISS_REASONS;i++)
                if (!strcmp(status,miss_reasons[i])) { e->miss_reason[i]++; break; }
        }
    }
    /* A recovering exchange can close an incident before its worker reports.
     * Include dispatched requests whose lifetime overlapped the episode. */
    for (unsigned i=0;i<network.stored;i++) {
        e=&network.history[(network.cursor+HISTORY-i)%HISTORY];
        if (e->end && started>e->end) break;
        if (e->begin>finished) continue;
        e->queue_samples++;
        if (job) e->received[!!job->tcp]++;
        if (job && job->received_us) {
            e->prequeue_samples++;
            e->timestamped[!!job->tcp]++;
            if (job->socket_us>e->max_socket_us) e->max_socket_us=job->socket_us;
            if (job->prequeue_us>e->max_prequeue_us) e->max_prequeue_us=job->prequeue_us;
        }
        if (queued>e->max_queue) e->max_queue=queued;
        if (deferred>e->max_defer) e->max_defer=deferred;
    }
    pthread_mutex_unlock(&health_lock);
}
void observe_network(const struct upstream *s,bool private_host) {
    uint64_t now=dns_now_ms();
    if (!s->health.failed) {
        if (network.recent[0].at) memset(network.recent,0,sizeof(network.recent));
        struct incident *e=current_incident();
        if (e) e->end=now;
        network.last_timeout=(struct probe_sample){0};
        network.active_until=0;
        return;
    }
    struct incident *active=current_incident();
    if (active) {
        incident_host(active,private_host ? "Gateway" : s->host);
        active->transport[s->protocol]=evidence(s,private_host);
    }
    if (!s->health.timed_out) return;
    struct probe_sample sample={.at=now};
    for (unsigned i=0;i<WORKER_COUNT;i++) {
        uint64_t start=network.probe_start[i];
        if (!start) continue;
        sample.count++;
        if (now-start>sample.oldest_ms) sample.oldest_ms=now-start;
    }
    network.last_timeout=sample;
    if (active) active->probes=sample;
    size_t slot=0;
    for (size_t i=0;i<RECENT;i++) {
        if (network.recent[i].protocol==s->protocol && !strcasecmp(network.recent[i].host,s->host)) { slot=i; break; }
        if (network.recent[i].at<network.recent[slot].at) slot=i;
    }
    strcpy(network.recent[slot].host,s->host);
    network.recent[slot].at=now;
    network.recent[slot].private_host=private_host;
    network.recent[slot].protocol=s->protocol;
    network.recent[slot].sample=evidence(s,private_host);
    unsigned count=0,transports=0;
    for (size_t i=0;i<RECENT;i++) {
        if (!network.recent[i].at || now-network.recent[i].at>10000) continue;
        bool unique=true;
        for (size_t j=0;j<i;j++)
            if (network.recent[j].at && now-network.recent[j].at<=10000 &&
                !strcasecmp(network.recent[j].host,network.recent[i].host)) unique=false;
        count+=unique;
        unsigned proto=network.recent[i].protocol;
        transports|=(proto==DNS_DOQ || proto==DNS_DOH3) ? 1U : 2U;
    }
    if (count>=3 && transports==3) {
        if (network.active_until<=now) {
            network.incidents++;
            network.last_incident=time(NULL);
        }
        network.active_until=now+30000;
        struct incident *e=incident_start("mixed_timeout",now);
        uint64_t latest[TRANSPORTS]={0};
        for (size_t i=0;i<RECENT;i++) {
            if (!network.recent[i].at || now-network.recent[i].at>10000) continue;
            incident_host(e,network.recent[i].private_host ? "Gateway" : network.recent[i].host);
            unsigned proto=network.recent[i].protocol;
            if (network.recent[i].at>=latest[proto]) {
                latest[proto]=network.recent[i].at;
                e->transport[proto]=network.recent[i].sample;
            }
        }
    }
}

/* Non-blocking controls run from the main loop, independently of upstream workers. */
static const char *network_tcp_step(int *fd,const struct sockaddr_in *addr,bool expired) {
    const char *result="local_error";
    if (*fd<0) {
        *fd=socket(AF_INET,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
        if (*fd<0) return result;
        if (!connect(*fd,(const struct sockaddr *)addr,sizeof(*addr))) result="ok";
        else if (errno==EINPROGRESS) return NULL;
        else result="failed";
    } else {
        struct pollfd p={.fd=*fd,.events=POLLOUT};
        int ready=poll(&p,1,0);
        if (!ready && !expired) return NULL;
        if (!ready) result="timeout";
        if (ready>0) {
            int error=0;
            socklen_t len=sizeof(error);
            if (!getsockopt(*fd,SOL_SOCKET,SO_ERROR,&error,&len)) result=error ? "failed" : "ok";
        }
    }
    close(*fd);
    *fd=-1;
    return result;
}

/* Only a fixed public test name leaves this socket. Responses are used for
 * incident evidence and never enter the resolver or its cache. */
static const char *network_dns_step(int *fd,const struct sockaddr_in *target,
                                    uint16_t *id,bool expired) {
    const char *result="local_error";
    if (*fd<0) {
        uint8_t query[512];
        if (RAND_bytes((unsigned char *)id,sizeof(*id))!=1) return result;
        size_t size=dns_make_question(query,"example.com",1,*id);
        *fd=socket(AF_INET,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
        if (*fd<0) return result;
        if (!connect(*fd,(const struct sockaddr *)target,sizeof(*target)) &&
            send(*fd,query,size,0)==(ssize_t)size) return NULL;
    } else {
        uint8_t reply[512];
        ssize_t size=recv(*fd,reply,sizeof(reply),0);
        if (size<0 && (errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR)) {
            if (!expired) return NULL;
            result="timeout";
        } else if (size<0) result="failed";
        else {
            struct dns_question q;
            bool matched=size>=12 && dns_u16(reply)==*id && (reply[2]&0xfa)==0x80 &&
                !dns_validate(reply,(size_t)size) &&
                !dns_question(reply,(size_t)size,&q) && q.type==1 && q.class_id==1 &&
                !strcasecmp(q.name,"example.com");
            result=!matched ? "invalid" : (reply[3]&15) || !dns_u16(reply+6) ? "dns_error" : "ok";
        }
    }
    close(*fd);
    *fd=-1;
    return result;
}

void network_tick(const struct sockaddr_in targets[3]) {
    static int fd[3]={-1,-1,-1};
    static uint16_t id;
    static uint64_t incident_begin;
    static uint64_t deadline,next;
    static unsigned index;
    if (!targets) {
        for (unsigned i=0;i<3;i++) if (fd[i]>=0) { close(fd[i]); fd[i]=-1; }
        return;
    }
    uint64_t now=dns_now_ms();
    bool starting=fd[0]<0 && fd[1]<0 && fd[2]<0;
    if (starting) {
        if (now<next) return;
        pthread_mutex_lock(&health_lock);
        struct incident *e=current_incident();
        if (!e || e->checked) {
            pthread_mutex_unlock(&health_lock);
            next=now+100;
            return;
        }
        index=network.cursor;
        incident_begin=e->begin;
        e->dns="pending";
        e->checked=true;
        e->tcp[0]=e->tcp[1]="pending";
        pthread_mutex_unlock(&health_lock);
        deadline=now+1200;
        next=now+5000;
    }
    for (unsigned i=0;i<3;i++) {
        if (!starting && fd[i]<0) continue;
        const char *state=i==2 ? network_dns_step(&fd[i],&targets[i],&id,now>=deadline) :
                            network_tcp_step(&fd[i],&targets[i],now>=deadline);
        if (state) {
            pthread_mutex_lock(&health_lock);
            struct incident *e=&network.history[index];
            if (e->checked && e->begin==incident_begin) {
                if (i==2) e->dns=state;
                else e->tcp[i]=state;
            }
            pthread_mutex_unlock(&health_lock);
        }
    }
}

/* Caller holds health_lock. Group-only routes cannot serve the LAN. */
const char *watchdog_state(const struct configuration *c,uint64_t now) {
    bool any=false, unknown=false;
    for (unsigned pool=0;pool<3;pool++) {
        if (pool<2 && c->gateway_mode && !c->gateway_fallback) continue;
        const struct upstream *list=pool==2 ? c->gateways : pool ? c->fallbacks : c->upstreams;
        size_t count=pool==2 ? (c->gateway_mode ? c->gateway_count : 0) : pool ? c->fallback_count : c->upstream_count;
        for (size_t i=0;i<count;i++) {
            const struct upstream_health *h=&list[i].health;
            any=true;
            if (now>=h->watchdog_until_ms) unknown=true;
            else if (h->watchdog_ok) return "up";
        }
    }
    return any && !unknown ? "down" : "unknown";
}

void record_health(struct upstream_health *target,const struct upstream_health *sample) {
    target->checked=sample->checked;
    target->latency_ms=sample->latency_ms;
    if (!sample->failed) {
        unsigned ms=sample->latency_ms>3000 ? 3000 : (unsigned)sample->latency_ms;
        target->success_ms=target->success_ms ? (3*target->success_ms+ms+2)/4 : ms;
    }
    target->checks++;
    target->failed=sample->failed;
    target->timed_out=sample->timed_out;
    target->certificate_error=sample->certificate_error;
    target->tls_error=sample->tls_error;
    target->timeouts+=sample->timed_out;
    target->reused=sample->reused;
    target->connected=sample->connected;
    if (sample->connect_ms) target->connect_ms=sample->connect_ms;
    if (sample->failed) { target->failures++; target->last_failure=sample->last_failure; }
    else target->last_success=sample->last_success;
}
/* Keep the most recent probe failure across successful client requests.
 * The service log gets one line per incident, independent of query logging. */
bool record_probe(struct upstream_health *target,const struct upstream_health *sample) {
    const struct tls_failure *last=&target->probe_error,*f=&sample->tls_error;
    bool changed=!target->probe_error_active || last->code!=f->code || last->verify!=f->verify ||
        last->system!=f->system || last->category!=f->category || last->alert!=f->alert ||
        last->stage!=f->stage;
    target->probe_http_version=sample->http_version;
    target->probe_error_active=f->stage!=NULL;
    if (!f->stage) return false;
    target->probe_error=*f;
    target->probe_error_at=sample->checked;
    return changed;
}

void log_probe(const struct upstream *server,const char *pool,size_t index) {
    char text[512];
    const char *protocol=server->protocol==DNS_DOT ? "DoT" : server->protocol==DNS_DOH ? "DoH" :
                         server->protocol==DNS_DOQ ? "DoQ" : "DoH3";
    /* A Gateway hostname and a DoH path can contain personal identifiers. */
    fprintf(stderr,"SmartDNS probe %s[%zu] %s host=%s port=%s: %s\n",pool,index+1,protocol,
            !strcmp(pool,"gateway") ? "<private>" : server->host,server->port,
            tls_failure_text(&server->health.tls_error,text,sizeof(text)));
}

/* Caller holds health_lock. A successful primary probe restores normal order.
 * Expire old timeouts even when periodic probes are disabled. */
bool recent_primary_timeout(const struct upstream_health *h,time_t now) {
    double age=difftime(now,h->last_failure);
    return h->failed && h->timed_out && age>=0 && age<=15;
}
bool recent_reserve_success(const struct upstream_health *h,time_t now) {
    double age=difftime(now,h->last_success);
    return upstream_dnssec_status(h,dns_now_ms())!=DNSSEC_REJECTED &&
        !h->failed && h->last_success && age>=0 && age<=60;
}
size_t recent_reserve(const struct configuration *root,time_t now) {
    if (root->gateway_mode || !root->upstream_count) return 0;
    for (size_t i=0;i<root->upstream_count;i++) {
        const struct upstream_health *h=&root->upstreams[i].health;
        if (!recent_primary_timeout(h,now)) return 0;
    }
    size_t preferred=root->prefer_fast ? root->choices[1].index : 0;
    if (preferred>=root->fallback_count) preferred=0;
    for (size_t k=0;k<root->fallback_count;k++) {
        size_t i=!k ? preferred : k<=preferred ? k-1 : k;
        const struct upstream_health *h=&root->fallbacks[i].health;
        if (recent_reserve_success(h,now)) return i+1;
    }
    return 0;
}

void count_reserve_first(const struct configuration *root,const struct upstream *reserve) {
    network.reserve_first++;
    /* Keep the legacy telemetry field specific to its original protocol pair. */
    if (reserve->protocol!=DNS_DOT) return;
    for (size_t i=0;i<root->upstream_count;i++)
        if (root->upstreams[i].protocol!=DNS_DOQ) return;
    network.dot_first++;
}

void network_snapshot(struct json_object *result) {
    struct incident entries[HISTORY];
    pthread_mutex_lock(&health_lock);
    unsigned stored=network.stored;
    uint64_t incidents=network.incidents, skipped=network.skipped, stale=network.stale;
    uint64_t reserve_first=network.reserve_first, dot_first=network.dot_first, now=dns_now_ms();
    bool active=network.active_until>now;
    time_t last=network.last_incident;
    for (unsigned i=0;i<stored;i++) entries[i]=network.history[(network.cursor+HISTORY-i)%HISTORY];
    pthread_mutex_unlock(&health_lock);
    json_number(result,"network_incidents",incidents);
    json_number(result,"normal_skipped",skipped);
    json_number(result,"normal_stale",stale);
    struct json_object *history=json_object_new_array();
    for (unsigned i=0;i<stored;i++) {
        struct incident *e=&entries[i];
        struct json_object *row=json_object_new_object(),*hosts=json_object_new_array();
        json_timestamp(row,"at",e->at);
        json_string(row,"reason",e->reason);
        json_number(row,"duration_ms",(e->end ? e->end : now)-e->begin);
        json_number(row,"skipped",e->skipped);
        json_number(row,"stale",e->stale);
        if (e->dns) json_string(row,"dns_cloudflare",e->dns);
        json_number(row,"stale_misses",e->misses);
        struct json_object *misses=json_object_new_object();
        for (unsigned j=0;j<MISS_REASONS;j++)
            if (e->miss_reason[j]) json_number(misses,miss_reasons[j],e->miss_reason[j]);
        json_object_object_add(row,"stale_reasons",misses);
        if (e->probes.at) {
            json_number(row,"active_probes",e->probes.count);
            json_number(row,"oldest_probe_ms",e->probes.oldest_ms);
        }
        json_number(row,"max_queue_ms",e->max_queue);
        json_number(row,"udp_received",e->received[0]);
        json_number(row,"udp_timestamped",e->timestamped[0]);
        json_number(row,"tcp_received",e->received[1]);
        json_number(row,"tcp_timestamped",e->timestamped[1]);
        json_number(row,"prequeue_samples",e->prequeue_samples);
        if (e->prequeue_samples) {
            json_number(row,"max_prequeue_us",e->max_prequeue_us);
            json_number(row,"max_socket_us",e->max_socket_us);
        }
        if (e->growth_at) {
            json_number(row,"growth_us",e->growth_us);
            json_number(row,"growth_offset_ms",(int64_t)e->growth_at-(int64_t)e->begin);
        }
        json_number(row,"queue_samples",e->queue_samples);
        json_number(row,"max_deferred_ms",e->max_defer);
        struct json_object *details=json_object_new_object();
        for (unsigned j=0;j<TRANSPORTS;j++) {
            struct evidence *v=&e->transport[j];
            if (!v->failure) continue;
            struct json_object *entry=json_object_new_object();
            json_string(entry,"failure",v->failure);
            json_number(entry,"ms",v->elapsed);
            json_string(entry,"host",v->host);
            if (v->tls.stage) {
                json_string(entry,"stage",v->tls.stage);
                json_number(entry,"errno",v->tls.system);
                json_number(entry,"openssl",v->tls.code);
            }
            json_string(entry,"phase",v->reused ? "reused" : v->connected ? "connected" : "closed");
            json_object_object_add(details,protocols[j],entry);
        }
        json_object_object_add(row,"transports",details);
        for (unsigned j=0;j<2;j++)
            if (e->tcp[j]) json_string(row,j ? "tcp_google" : "tcp_cloudflare",e->tcp[j]);
        json_object_object_add(row,"active",json_object_new_boolean(!e->end));
        for (unsigned j=0;j<e->count;j++) json_object_array_add(hosts,json_object_new_string(e->hosts[j]));
        json_object_object_add(row,"hosts",hosts);
        json_object_array_add(history,row);
    }
    json_object_object_add(result,"network_history",history);
    json_number(result,"reserve_priority_queries",reserve_first);
    json_number(result,"dot_priority_queries",dot_first);
    json_object_object_add(result,"network_incident_active",json_object_new_boolean(active));
    if (last) json_timestamp(result,"last_network_incident",last);
}
