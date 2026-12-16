/* SPDX-License-Identifier: MIT */
#include "dns_internal.h"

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
struct incident {
    time_t at;
    uint64_t begin,end;
    unsigned skipped,stale,count;
    unsigned misses;
    uint64_t max_queue,max_defer;
    struct evidence transport[TRANSPORTS];
    const char *tcp[2];
    bool checked;
    const char *reason;
    char hosts[HOSTS_PER_EVENT][96];
};
static struct {
    struct incident history[HISTORY];
    unsigned cursor,stored;
    uint64_t skipped,stale;
    struct { char host[256]; uint64_t at; unsigned protocol; bool private_host;
             struct evidence sample; } recent[RECENT];
    uint64_t incidents, active_until, last_doq, prefer_dot_until, dot_first;
    time_t last_incident;
} network;

static struct incident *current_incident(void) {
    struct incident *e=&network.history[network.cursor];
    return network.stored && !e->end ? e : NULL;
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
void network_wait_result(bool skipped,const char *status,uint64_t queued,uint64_t deferred) {
    bool stale=status && !strcmp(status,"hit");
    pthread_mutex_lock(&health_lock);
    struct incident *e=current_incident();
    network.skipped+=skipped;
    network.stale+=stale;
    if (e) {
        e->skipped+=skipped;
        e->stale+=stale;
        e->misses+=status && !stale;
        if (queued>e->max_queue) e->max_queue=queued;
        if (deferred>e->max_defer) e->max_defer=deferred;
    }
    pthread_mutex_unlock(&health_lock);
}
void observe_network(const struct upstream *s,bool primary,bool private_host) {
    uint64_t now=dns_now_ms();
    if (primary && s->protocol==DNS_DOQ && s->health.timed_out) {
        if (network.last_doq && now-network.last_doq<=10000)
            network.prefer_dot_until=now+15000;
        network.last_doq=now;
    }
    if (!s->health.failed) {
        if (network.recent[0].at) memset(network.recent,0,sizeof(network.recent));
        struct incident *e=current_incident();
        if (e) e->end=now;
        network.active_until=0;
        return;
    }
    struct incident *active=current_incident();
    if (active) {
        incident_host(active,private_host ? "Gateway" : s->host);
        active->transport[s->protocol]=evidence(s,private_host);
    }
    if (!s->health.timed_out) return;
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

/* Main loop only. No DNS, TLS, application payload or worker slots. */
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

void network_tick(const struct sockaddr_in targets[2]) {
    static int fd[2]={-1,-1};
    static uint64_t deadline,next;
    static unsigned index;
    if (!targets) {
        for (unsigned i=0;i<2;i++) if (fd[i]>=0) { close(fd[i]); fd[i]=-1; }
        return;
    }
    uint64_t now=dns_now_ms();
    bool starting=fd[0]<0 && fd[1]<0;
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
        e->checked=true;
        e->tcp[0]=e->tcp[1]="pending";
        pthread_mutex_unlock(&health_lock);
        deadline=now+1200;
        next=now+5000;
    }
    for (unsigned i=0;i<2;i++) {
        if (!starting && fd[i]<0) continue;
        const char *state=network_tcp_step(&fd[i],&targets[i],now>=deadline);
        if (state) {
            pthread_mutex_lock(&health_lock);
            struct incident *e=&network.history[index];
            if (e->checked) e->tcp[i]=state;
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

/* Called under health_lock. Do not override mixed primary lists or Gateway. */
bool prefer_tls_reserve(const struct configuration *root) {
    if (root->gateway_mode || network.prefer_dot_until<=dns_now_ms()) return false;
    for (size_t i=0;i<root->upstream_count;i++)
        if (root->upstreams[i].protocol!=DNS_DOQ) return false;
    for (size_t i=0;i<root->fallback_count;i++)
        if (root->fallbacks[i].protocol==DNS_DOT && !root->fallbacks[i].health.failed) {
            network.dot_first++;
            return true;
        }
    return false;
}

void network_snapshot(struct json_object *result) {
    pthread_mutex_lock(&health_lock);
    json_number(result,"network_incidents",network.incidents);
    json_number(result,"normal_skipped",network.skipped);
    json_number(result,"normal_stale",network.stale);
    struct json_object *history=json_object_new_array();
    for (unsigned i=0;i<network.stored;i++) {
        struct incident *e=&network.history[(network.cursor+HISTORY-i)%HISTORY];
        struct json_object *row=json_object_new_object(),*hosts=json_object_new_array();
        json_timestamp(row,"at",e->at);
        json_string(row,"reason",e->reason);
        json_number(row,"duration_ms",(e->end ? e->end : dns_now_ms())-e->begin);
        json_number(row,"skipped",e->skipped);
        json_number(row,"stale",e->stale);
        json_number(row,"stale_misses",e->misses);
        json_number(row,"max_queue_ms",e->max_queue);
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
    json_number(result,"dot_priority_queries",network.dot_first);
    json_object_object_add(result,"network_incident_active",json_object_new_boolean(network.active_until>dns_now_ms()));
    if (network.last_incident) json_timestamp(result,"last_network_incident",network.last_incident);
    pthread_mutex_unlock(&health_lock);
}
