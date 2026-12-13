/* SPDX-License-Identifier: MIT */
#include "core.h"
#include "cache.h"
#include "ai_runtime.h"
#include "transport.h"
#include "telemetry.h"
#include "manager.h"
#include "default_upstreams.h"
#include <arpa/inet.h>
#include <errno.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
#include <pthread.h>
#include <stdatomic.h>
#include <locale.h>

/* C11 DNS service. */
static _Atomic bool stopping, reloading, routing;
static _Atomic int stop_signal;
static pthread_rwlock_t hosts_lock=PTHREAD_RWLOCK_INITIALIZER;
static pthread_mutex_t cache_lock=PTHREAD_MUTEX_INITIALIZER;
/* Guarded by cache_lock; allocated only after errors on an applied AI route. */
static struct ai_failures *ai_failures[DNS_AI_PROFILE_COUNT];
static struct ai_runtime circuits[DNS_AI_PROFILE_COUNT];
/* Per-profile, process-lifetime counters; never retain client names here. */
static struct ai_stats {
    uint64_t transport, refused, servfail, protected_dns, standby, stale, exhausted, service, skipped;
    uint64_t wake_ms;
} ai_stats[DNS_AI_PROFILE_COUNT];
static pthread_mutex_t telemetry_lock=PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t health_lock=PTHREAD_MUTEX_INITIALIZER;
static void signal_handler(int signal) {
    if (signal == SIGHUP) reloading = 1;
    else {
        stop_signal=signal;
        stopping=1;
    }
}
struct group_health {
    char *url, *key;
    bool public_only,wait_on_timeout;
    struct upstream_health status;
    uint64_t instance, retry_after; /* UINT64_MAX while a recovery exchange owns the endpoint. */
};
struct configuration {
    struct configuration *shared;
    char listen[320], hosts[4096], cafile[4096];
    char bootstrap[16][320];
    const char *bootstrap_addresses[16];
    size_t bootstrap_count;
    struct upstream *upstreams, *fallbacks, *gateways;
    struct upstream *route_server;
    struct group_health *group_servers; /* Owned by the root configuration. */
    size_t group_server_count;
    uint64_t group_revision, next_group_instance;
    size_t upstream_count, fallback_count, gateway_count;
    bool prefer_fast, gateway_prefer_fast;
    struct pool_choice choices[3];
    /* Root only, protected by health_lock. */
    uint64_t retry_after;
    size_t recovery_cursor;
    bool recovery_inflight, previous_profile_failure;
    bool gateway_mode, gateway_local, gateway_fallback;
    struct dns_cache cache;
    size_t cache_size;
    struct telemetry *telemetry; /* Owned by the root configuration. */
    const char *ai_note;
    const char *ptr_cache;
    bool ai_request;
    const char *last_path, *last_rule, *last_source, *last_group, *last_upstream;
    char rule_copy[DNS_MAX_NAME],source_copy[256],group_copy[256],exclusion_copy[DNS_MAX_NAME];
    uint64_t generation;
    uint32_t max_ttl;
    char ntp[32][DNS_MAX_NAME];
    size_t ntp_count;
    struct json_object *attempts;
    const char *last_origin;
    uint64_t request_deadline;
    char upstream_copy[2048];
};
static struct configuration *shared_config(struct configuration *c) { return c->shared ? c->shared : c; }
static void free_group_servers(struct group_health *list, size_t count) {
    for (size_t i=0;i<count;i++) {
        free(list[i].url);
        free(list[i].key);
    }
    free(list);
}
static void config_free(struct configuration *c) {
    if (c->attempts) json_object_put(c->attempts);
    if (c->telemetry) {
        telemetry_clear(c->telemetry);
        free(c->telemetry);
    }
    cache_free(&c->cache);
    for (size_t i=0; i<c->upstream_count; i++) upstream_free(&c->upstreams[i]);
    for (size_t i=0; i<c->fallback_count; i++) upstream_free(&c->fallbacks[i]);
    for (size_t i=0; i<c->gateway_count; i++) upstream_free(&c->gateways[i]);
    free_group_servers(c->group_servers,c->group_server_count);
    free(c->upstreams); free(c->fallbacks); free(c->gateways);
}
static int copy_value(char *to, size_t capacity, const char *from) {
    if (!*from || strlen(from) >= capacity) return -1;
    strcpy(to, from); return 0;
}
static int config_read(const char *path, struct configuration *c) {
    memset(c, 0, sizeof(*c));
    strcpy(c->listen, "127.0.0.1:5354");
    c->gateway_local = true;
    c->cache_size = 4096;
    c->max_ttl=86400;
    const char *time_servers[]={"pool.ntp.org","time.cloudflare.com","time.google.com","time.windows.com",
        "time.nist.gov","ntp.keenetic.net","0.pool.ntp.org","1.pool.ntp.org","2.pool.ntp.org","3.pool.ntp.org",
        "0.openwrt.pool.ntp.org","1.openwrt.pool.ntp.org","2.openwrt.pool.ntp.org","3.openwrt.pool.ntp.org"};
    for (size_t i=0;i<sizeof(time_servers)/sizeof(time_servers[0]);i++) strcpy(c->ntp[c->ntp_count++],time_servers[i]);
    FILE *file=fopen(path, "r");
    if (!file) return -1;
    c->telemetry = malloc(sizeof(*c->telemetry));
    if (!c->telemetry) {
        fclose(file);
        return -1;
    }
    telemetry_init(c->telemetry);
    char *line=NULL; size_t capacity=0; int result=-1;
    while (getline(&line, &capacity, file)>=0) {
        if (strlen(line)>16384) goto done;
        char *state, *key=strtok_r(line, " \t\r\n", &state);
        if (!key || *key=='#') continue;
        char *value=strtok_r(NULL, " \t\r\n", &state);
        if (!value) goto done;
        if (!strcmp(key,"listen")) {
            if (copy_value(c->listen,sizeof(c->listen),value)) goto done;
        } else if (!strcmp(key,"hosts")) {
            if (*c->hosts) goto done;
            if (copy_value(c->hosts,sizeof(c->hosts),value)) goto done;
        } else if (!strcmp(key,"ca_file")) {
            if (copy_value(c->cafile,sizeof(c->cafile),value)) goto done;
        } else if (!strcmp(key,"bootstrap")) {
            char ip_text[256];
            const char *address=value;
            if (*address=='[') {
                const char *end=strchr(++address,']');
                if (!end || (size_t)(end-address)>=sizeof(ip_text)) goto done;
                memcpy(ip_text,address,(size_t)(end-address)); ip_text[end-address]=0;
            } else {
                const char *colon=strchr(address,':');
                size_t n=colon && !strchr(colon+1,':') ? (size_t)(colon-address) : strlen(address);
                if (n>=sizeof(ip_text)) goto done;
                memcpy(ip_text,address,n); ip_text[n]=0;
            }
            uint8_t numeric[16];
            if (inet_pton(AF_INET,ip_text,numeric)!=1 && inet_pton(AF_INET6,ip_text,numeric)!=1) goto done;
            if (c->bootstrap_count==16 ||
                copy_value(c->bootstrap[c->bootstrap_count],sizeof(c->bootstrap[0]),value)) goto done;
            c->bootstrap_addresses[c->bootstrap_count]=c->bootstrap[c->bootstrap_count];
            c->bootstrap_count++;
        } else if (!strcmp(key,"upstream") || !strcmp(key,"fallback") || !strcmp(key,"gateway_endpoint")) {
            bool primary=!strcmp(key,"upstream"), gateway=!strcmp(key,"gateway_endpoint");
            size_t *count=gateway ? &c->gateway_count : primary ? &c->upstream_count : &c->fallback_count;
            struct upstream **servers=gateway ? &c->gateways : primary ? &c->upstreams : &c->fallbacks;
            if (*count==64) goto done;
            void *grown=realloc(*servers,(*count+1)*sizeof(**servers));
            if (!grown) goto done;
            *servers=grown;
            if (upstream_init(&(*servers)[*count],value)) goto done;
            (*count)++;
        } else if (!strcmp(key,"server_selection") || !strcmp(key,"gateway_selection")) {
            if (strcmp(value,"ordered") && strcmp(value,"fastest")) goto done;
            if (!strcmp(key,"gateway_selection")) c->gateway_prefer_fast=!strcmp(value,"fastest");
            else c->prefer_fast=!strcmp(value,"fastest");
        } else if (!strcmp(key,"dns_profile")) {
            if (strcmp(value,"normal") && strcmp(value,"gateway")) goto done;
            c->gateway_mode=!strcmp(value,"gateway");
        } else if (!strcmp(key,"gateway_local") || !strcmp(key,"gateway_fallback")) {
            bool enabled=!strcasecmp(value,"true") || !strcasecmp(value,"t") || !strcmp(value,"1");
            if (!enabled && strcasecmp(value,"false") && strcasecmp(value,"f") && strcmp(value,"0")) goto done;
            if (!strcmp(key,"gateway_local")) c->gateway_local=enabled;
            else c->gateway_fallback=enabled;
        } else if (!strcmp(key,"cache_size")) {
            char *end;
            unsigned long size = strtoul(value, &end, 10);
            if (*end || size > 1000000) goto done;
            c->cache_size = size;
        } else if (!strcmp(key,"min_ttl") || !strcmp(key,"max_ttl")) {
            char *end;
            unsigned long ttl=strtoul(value,&end,10);
            if (*end || ttl>1000000) goto done;
            if (!strcmp(key,"max_ttl")) c->max_ttl=(uint32_t)ttl;
        } else if (!strcmp(key,"ntp_bootstrap")) {
            if (!strcmp(value,"off")) c->ntp_count=0;
            else {
                uint8_t query[512];
                if (c->ntp_count==32 || !dns_make_question(query,value,1,0) || !strchr(value,'.')) goto done;
                strcpy(c->ntp[c->ntp_count++],value);
            }
        } else if (!strcmp(key,"log")) {
            /* Keep accepting existing log labels used by earlier releases. */
        } else goto done;
    }
    if (!c->upstream_count) {
        c->upstreams=calloc(1,sizeof(*c->upstreams));
        if (!c->upstreams || upstream_init(c->upstreams,SDM_DEFAULT_UPSTREAM)) goto done;
        c->upstream_count=1;
        if (!c->fallback_count) {
            size_t count=sizeof(sdm_default_fallbacks)/sizeof(*sdm_default_fallbacks);
            c->fallbacks=calloc(count,sizeof(*c->fallbacks));
            if (!c->fallbacks) goto done;
            for (size_t i=0;i<count;i++) {
                if (upstream_init(&c->fallbacks[i],sdm_default_fallbacks[i])) goto done;
                c->fallback_count++;
            }
        }
    }
    if (ferror(file) ||
        (c->gateway_mode && !c->gateway_count)) goto done;
    if (c->gateway_mode) {
        const char *suffix=".cloudflare-gateway.com";
        size_t suffix_size=strlen(suffix);
        for (size_t i=0;i<c->gateway_count;i++) {
            const struct upstream *server=&c->gateways[i];
            size_t n=strlen(server->host);
            if (n<=suffix_size || strcmp(server->host+n-suffix_size,suffix) ||
                !strcmp(server->host,"dns.cloudflare-gateway.com") ||
                (server->protocol!=DNS_DOT && server->protocol!=DNS_DOH) ||
                (server->protocol==DNS_DOH && strcmp(server->path,"/dns-query"))) goto done;
        }
    }
    if (!c->bootstrap_count) {
        const char *defaults[]={"1.1.1.1","8.8.8.8","[2606:4700:4700::1111]:53","[2001:4860:4860::8888]:53"};
        for (size_t i=0; i<4; i++) {
            strcpy(c->bootstrap[i],defaults[i]);
            c->bootstrap_addresses[i]=c->bootstrap[i];
        }
        c->bootstrap_count=4;
    }
    if (c->bootstrap_count==4 &&
        (!strcmp(c->bootstrap[0],"77.88.8.8") || !strcmp(c->bootstrap[0],"77.88.8.8:53")) &&
        !strcmp(c->bootstrap[1],"77.88.8.8:1253") &&
        (!strcmp(c->bootstrap[2],"8.8.8.8") || !strcmp(c->bootstrap[2],"8.8.8.8:53")) &&
        (!strcmp(c->bootstrap[3],"1.1.1.1") || !strcmp(c->bootstrap[3],"1.1.1.1:53"))) {
        strcpy(c->bootstrap[4],"[2606:4700:4700::1111]:53");
        strcpy(c->bootstrap[5],"[2001:4860:4860::8888]:53");
        c->bootstrap_addresses[4]=c->bootstrap[4]; c->bootstrap_addresses[5]=c->bootstrap[5];
        c->bootstrap_count=6;
    }
    result=cache_init(&c->cache,c->cache_size);
    for (size_t i=1;i<c->fallback_count;i++) c->fallbacks[i].short_idle=true;
    char settings[4096];
    if (strlen(c->hosts)+13<sizeof(settings)) {
        strcpy(settings,c->hosts);
        char *slash=strrchr(settings,'/');
        if (slash) {
            strcpy(slash+1,"config.json");
            struct json_object *saved=json_object_from_file(settings);
            struct json_object *enabled=NULL;
            if (saved && json_object_object_get_ex(saved,"query_log_enabled",&enabled) &&
                json_object_is_type(enabled,json_type_boolean)) c->telemetry->logging=json_object_get_boolean(enabled);
            if (saved) json_object_put(saved);
        }
    }
done:
    free(line); fclose(file);
    if (result) config_free(c);
    return result;
}

static void server_key(const struct upstream *server, char key[2048]) {
    uint8_t address[16];
    char host[sizeof(server->host)];
    strcpy(host,server->host);
    if (inet_pton(AF_INET6,server->host,address)==1)
        inet_ntop(AF_INET6,address,host,sizeof(host));
    for (char *p=host;*p;p++) if (*p>='A' && *p<='Z') *p+=(char)('a'-'A');
    snprintf(key,2048,"%u:[%s]:%ld%s",(unsigned)server->protocol,host,
             strtol(server->port,NULL,10),server->path);
}
static struct group_health *find_group_server(struct group_health *list,size_t count,const char *key) {
    for (size_t i=0;i<count;i++) if (!strcmp(list[i].key,key)) return &list[i];
    return NULL;
}
static J *read_ai_state(const char *hosts_path) {
    char path[4128];
    int n = snprintf(path, sizeof(path), "%s.dns-ai.json", hosts_path);
    if (n < 0 || (size_t)n >= sizeof(path)) return NULL;
    size_t size;
    char *text = m_read(path, DNS_AI_STATE_LIMIT, &size);
    J *state = text && !memchr(text, 0, size) ? m_json_parse(text) : NULL;
    free(text);
    return state;
}

/* A verdict belongs to the applied profile and URL, even when profiles share
 * an upstream. A late verdict for an old URL must not affect its replacement. */
static void apply_ai_state(struct host_table *hosts, J *state, bool load_routes) {
    for (unsigned i = 1; i < DNS_AI_PROFILE_COUNT; i++) {
        if (!dns_ai_profiles_have(hosts->ai_profiles, i)) continue;
        char key[12];
        snprintf(key, sizeof(key), "%u", i);
        J *row = m_get(state, key);
        const char *endpoint = m_str(row, "url");
        if (load_routes && m_ai_route(endpoint, i)) hosts->ai_routes[i] = strdup(endpoint);
        if (hosts->ai_routes[i] && !strcmp(endpoint, hosts->ai_routes[i])) {
            bool was_down=hosts->ai_service_failed[i];
            hosts->ai_service_failed[i] = m_ai_service_failed(row);
            int64_t verified=m_int(m_get(row,"probe"),"at");
            J *urls=m_get(row,"standby_urls");
            bool multi=json_object_is_type(urls,json_type_array);
            time_t now=time(NULL);
            char *copies[AI_STANDBYS]={0};
            int64_t expires[AI_STANDBYS]={0};
            struct ai_circuit saved[AI_STANDBYS]={0};
            for (unsigned j=0;j<AI_STANDBYS;j++) {
                J *value=multi ? json_object_array_get_idx(urls,j) : NULL;
                const char *url=multi ? (json_object_is_type(value,json_type_string) ?
                    json_object_get_string(value) : "") : j ? "" : m_str(row,"standby_url");
                int64_t until=m_ai_spare_until(row,url,i,now);
                if (until<=now) continue;
                bool duplicate=false;
                for (unsigned k=0;k<j;k++) if (copies[k] && !strcmp(copies[k],url)) duplicate=true;
                if (!duplicate && (copies[j]=strdup(url))) expires[j]=until;
            }
            if (!load_routes) {
                pthread_mutex_lock(&cache_lock);
                struct ai_runtime *live=&circuits[i];
                bool changed=was_down!=hosts->ai_service_failed[i];
                if (!was_down && hosts->ai_service_failed[i]) ai_stats[i].service++;
                for (unsigned j=0;j<AI_STANDBYS;j++) {
                    if (expires[j]!=hosts->ai_standby_until[i][j] ||
                        (copies[j] && (!hosts->ai_standby[i][j] || strcmp(copies[j],hosts->ai_standby[i][j]))))
                        changed=true;
                    for (unsigned k=0;k<AI_STANDBYS;k++)
                        if (copies[j] && hosts->ai_standby[i][k] && !strcmp(copies[j],hosts->ai_standby[i][k]) &&
                            expires[j]<=hosts->ai_standby_until[i][k]) saved[j]=live->reserve[k];
                }
                memcpy(live->reserve,saved,sizeof(saved));
                if (!strcmp(m_str(row,"phase"),"ready") && !hosts->ai_service_failed[i] &&
                    (was_down || verified>hosts->ai_verified[i])) {
                    live->primary=(struct ai_circuit){0};
                    live->retry_at=0;
                    changed=true;
                }
                if (changed) live->revision++;
                pthread_mutex_unlock(&cache_lock);
            }
            for (unsigned j=0;j<AI_STANDBYS;j++) {
                free(hosts->ai_standby[i][j]);
                hosts->ai_standby[i][j]=copies[j];
                hosts->ai_standby_until[i][j]=expires[j];
            }
            hosts->ai_verified[i]=verified;
        }
    }
}
static void load_ai_routes(const char *hosts_path, struct host_table *hosts) {
    if (!(hosts->ai_profiles.legacy || hosts->ai_profiles.grok)) return;
    J *state = read_ai_state(hosts_path);
    apply_ai_state(hosts, state, true);
    if (state) json_object_put(state);
}
/* Reconcile with the applied snapshot. Keep counters for endpoints that survive reload. */
static int update_group_servers(struct configuration *c,const struct host_table *hosts) {
    struct group_health *next=NULL;
    size_t count=0;
    if (hosts->has_group_routes) {
        for (size_t i=0;i<hosts->meta_count && count<64;i++) {
            const struct host_meta *meta=&hosts->meta[i];
            const char *url = meta->kind == 'u' ? meta->value :
                              meta->kind == 'a' ? hosts->ai_routes[dns_ai_profile(meta->value)] : NULL;
            struct upstream parsed;
            if (!url || upstream_init(&parsed,url)) continue;
            char key[2048];
            server_key(&parsed,key);
            struct group_health *duplicate=find_group_server(next,count,key);
            if (duplicate) {
                duplicate->public_only |= meta->kind == 'a';
                continue;
            }
            if (!next && !(next=calloc(64,sizeof(*next)))) return -1;
            next[count].key=strdup(key);
            next[count].url=strdup(url);
            next[count].public_only=meta->kind == 'a';
            if (!next[count].key || !next[count].url) {
                free_group_servers(next,count+1);
                return -1;
            }
            count++;
        }
    }
    pthread_mutex_lock(&health_lock);
    bool changed=count!=c->group_server_count;
    for (size_t i=0;i<count;i++) {
        struct group_health *previous=find_group_server(c->group_servers,c->group_server_count,next[i].key);
        if (previous) {
            next[i].status=previous->status;
            next[i].instance=previous->instance;
            next[i].retry_after=previous->retry_after;
            next[i].wait_on_timeout=previous->wait_on_timeout;
        } else next[i].instance=++c->next_group_instance;
        if (!changed && (strcmp(c->group_servers[i].url,next[i].url) ||
                         c->group_servers[i].public_only != next[i].public_only)) changed=true;
    }
    free_group_servers(c->group_servers,c->group_server_count);
    c->group_servers=next;
    c->group_server_count=count;
    if (changed) c->group_revision++;
    pthread_mutex_unlock(&health_lock);
    return changed;
}

/* Only the main loop publishes group servers. Borrow immutable HOSTS metadata,
 * stage replacement URLs, then invalidate only the owners that changed. */
static int refresh_ai_routes(struct configuration *c,struct host_table *hosts) {
    J *state=read_ai_state(c->hosts);
    if (!json_object_is_type(state,json_type_object)) {
        if (state) json_object_put(state);
        return -1;
    }
    int result=0;
    pthread_rwlock_wrlock(&hosts_lock);
    struct host_table view=*hosts;
    bool changed=false;
    for (unsigned i=1;i<DNS_AI_PROFILE_COUNT;i++) {
        if (!dns_ai_profiles_have(hosts->ai_profiles,i)) continue;
        char key[12];
        snprintf(key,sizeof(key),"%u",i);
        const char *url=m_str(m_get(state,key),"url");
        if (!m_ai_route(url,i) || (hosts->ai_routes[i] && !strcmp(hosts->ai_routes[i],url))) continue;
        view.ai_routes[i]=strdup(url);
        if (!view.ai_routes[i]) { result=-1; break; }
        changed=true;
    }
    if (changed && !result) result=update_group_servers(c,&view);
    pthread_mutex_lock(&cache_lock);
    for (unsigned i=1;i<DNS_AI_PROFILE_COUNT;i++) {
        if (view.ai_routes[i]==hosts->ai_routes[i]) continue;
        if (result<0) { free(view.ai_routes[i]); continue; }
        free(hosts->ai_routes[i]);
        hosts->ai_routes[i]=view.ai_routes[i];
        hosts->ai_service_failed[i]=false;
        hosts->ai_verified[i]=0;
        circuits[i]=(struct ai_runtime){0};
        free(ai_failures[i]); ai_failures[i]=NULL;
        ai_stats[i].wake_ms=0;
        cache_clear_ai(&c->cache,i);
    }
    if (changed && result>=0) c->generation++;
    pthread_mutex_unlock(&cache_lock);
    if (result>=0) apply_ai_state(hosts,state,false);
    pthread_rwlock_unlock(&hosts_lock);
    json_object_put(state);
    return result;
}

static void record_health(struct upstream_health *target,const struct upstream_health *sample) {
    target->checked=sample->checked;
    target->latency_ms=sample->latency_ms;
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
static bool record_probe(struct upstream_health *target,const struct upstream_health *sample) {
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

static void log_probe(const struct upstream *server,const char *pool,size_t index) {
    char text[512];
    const char *protocol=server->protocol==DNS_DOT ? "DoT" : server->protocol==DNS_DOH ? "DoH" :
                         server->protocol==DNS_DOQ ? "DoQ" : "DoH3";
    /* A Gateway hostname and a DoH path can contain personal identifiers. */
    fprintf(stderr,"SmartDNS probe %s[%zu] %s host=%s port=%s: %s\n",pool,index+1,protocol,
            !strcmp(pool,"gateway") ? "<private>" : server->host,server->port,
            tls_failure_text(&server->health.tls_error,text,sizeof(text)));
}

enum { GROUP_DEFERRED = -2, GROUP_CLIENT_TIMEOUT_MS = 4000 };

/* Reserve 50 ms for wakeup, serialization and delivery within the 750 ms budget. */
static uint64_t ai_client_deadline(uint64_t started) {
    return started+AI_RECOVERY_CLIENT_MS-50;
}

static const char *exchange_error(int result,const uint8_t *answer) {
    if (result==UPSTREAM_DNS_ERROR) return (dns_u16(answer+2)&15)==5 ? "REFUSED" : "SERVFAIL";
    return result ? "DNS exchange failed" : "";
}

/* Client requests and periodic checks compete for the same recovery slot.
 * The table can be replaced during I/O; never keep an entry pointer across it. */
static int group_server_exchange(struct configuration *c,struct upstream *server,uint64_t revision,
                                 uint8_t *query,size_t size,uint8_t *answer,size_t *length,uint64_t deadline,
                                 uint64_t *resume_at,bool service_failed,bool sole_recovery) {
    struct configuration *root=shared_config(c);
    char key[2048];
    server_key(server,key);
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
    int result=upstream_exchange(server,&boot,*c->cafile ? c->cafile : NULL,
                                 query,size,answer,length,deadline);
    bool report=false;
    size_t index=0;
    pthread_mutex_lock(&health_lock);
    entry=find_group_server(root->group_servers,root->group_server_count,key);
    if (entry && entry->instance==instance && service_budget_only && result &&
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

static bool pool_prefers_fast(const struct configuration *c,unsigned pool) {
    return pool==2 ? c->gateway_prefer_fast : c->prefer_fast;
}

/* The caller holds health_lock while updating samples and selecting a server. */
static void select_server(struct configuration *root,unsigned pool,size_t measured,uint64_t now) {
    if (!pool_prefers_fast(root,pool)) return;
    struct upstream *servers=pool==2 ? root->gateways : pool ? root->fallbacks : root->upstreams;
    size_t count=pool==2 ? root->gateway_count : pool ? root->fallback_count : root->upstream_count;
    upstream_select(&root->choices[pool],servers,count,measured,now);
}

/* Queue time, all pools and any DS checks share one client budget. */
enum {
    PTR_CLIENT_MS=1500, NORMAL_CLIENT_MS=3000, REPLY_MARGIN_MS=50,
    PTR_ATTEMPTS=3, NORMAL_ATTEMPTS=4
};
struct profile_request {
    size_t remaining;
    /* An unexplained SERVFAIL may be a DNSSEC rejection. Keep the reply
     * across pools until a trusted resolver authenticates an alternative. */
    unsigned probes;
    uint8_t *packet;
    size_t size;
    const char *path, *upstream;
};
static int group_exchange(struct profile_request *pending, struct configuration *c,
                          struct upstream *servers, size_t count, size_t only, size_t leave,
                          uint8_t *query, size_t size, uint8_t *answer, size_t *length) {
    struct bootstrap_servers boot={c->bootstrap_addresses,c->bootstrap_count};
    uint64_t deadline=c->request_deadline;
    size_t order[64];
    struct configuration *shared=shared_config(c);
    unsigned pool=servers==c->upstreams ? 0 : servers==c->fallbacks ? 1 : 2;
    struct upstream *health=pool==0 ? shared->upstreams : pool==1 ? shared->fallbacks : shared->gateways;
    pthread_mutex_lock(&health_lock);
    for (size_t i=0;i<count;i++) servers[i].health.failed=health[i].health.failed;
    size_t preferred=0;
    if (pool_prefers_fast(shared,pool)) preferred=shared->choices[pool].index;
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
    if (only<count) {
        order[0]=only;
        count=1;
    }
    int result=-1;
    for (size_t position=0;position<count && pending->remaining>leave;position++) {
        uint64_t now=dns_now_ms();
        if (now>=deadline) break;
        size_t i=order[position];
        /* Recompute after each attempt so a quick refusal leaves more time
         * for the next endpoint. Never restart the clock on pool changes. */
        uint64_t attempt_deadline=now+(deadline-now)/pending->remaining;
        if (attempt_deadline<=now) break;
        pending->remaining--;
        uint8_t flags=query[3];
        if (pending->packet) query[3]|=0x20; /* RFC 6840 section 5.7 */
        result=upstream_exchange(&servers[i],&boot,*c->cafile ? c->cafile : NULL,
                                     query,size,answer,length,attempt_deadline);
        query[3]=flags;
        bool unverified=false;
        if (!result && pending->packet) {
            unsigned reply=dns_u16(answer+2), code=reply&15;
            unverified=(reply&0x0210) || (code!=0 && code!=3);
            if (!unverified && !(reply&0x20))
                unverified=!dns_unsigned_reply(&servers[i],&boot,*c->cafile ? c->cafile : NULL,
                                               answer,*length,&pending->probes,attempt_deadline);
            if (!(flags&0x20)) answer[3]&=~0x20;
        }
        if (c->attempts) {
            struct json_object *attempt=json_object_new_object();
            json_string(attempt,"server",servers[i].url);
            json_string(attempt,"state",result || unverified ? "error" : "success");
            char text[512];
            json_string(attempt,"error",unverified ? "DNSSEC not confirmed" :
                        servers[i].health.tls_error.stage ? tls_failure_text(&servers[i].health.tls_error,text,sizeof(text)) :
                        exchange_error(result,answer));
            json_number(attempt,"milliseconds",servers[i].health.latency_ms);
            json_object_array_add(c->attempts,attempt);
        }
        if (shared!=c) {
            pthread_mutex_lock(&health_lock);
            record_health(&health[i].health,&servers[i].health);
            if (servers[i].health.failed) select_server(shared,pool,SIZE_MAX,dns_now_ms());
            pthread_mutex_unlock(&health_lock);
        }
        c->last_upstream=servers[i].url;
        if (unverified) {
            result=UPSTREAM_DNS_ERROR;
            continue;
        }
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
        if (!result) break;
    }
    return result;
}

/* A failed exchange for one name isn't enough to pause a profile while it
 * still has untried or working endpoints. A valid negative DNS reply counts
 * as a working transport. Group routes, HOSTS and cache use separate paths. */
static int profile_exchange(struct configuration *c,uint8_t *query,size_t size,uint8_t *answer,size_t *length,
                            bool ptr) {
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
    bool recovering=root->retry_after!=0;
    size_t order[]={0,1,2};
    if (!recovering && !c->gateway_mode && c->fallback_count) {
        size_t silent=0;
        while (silent<root->upstream_count && root->upstreams[silent].health.timed_out) silent++;
        if (silent==root->upstream_count) {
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
    if (recovering) {
        if (root->recovery_inflight || dns_now_ms()<root->retry_after) {
            pthread_mutex_unlock(&health_lock);
            return -1;
        }
        root->recovery_inflight=true;
        slot=root->recovery_cursor;
        root->recovery_cursor=(slot+1)%(pools[0].count+pools[1].count+pools[2].count);
    }
    pthread_mutex_unlock(&health_lock);

    int result=-1;
    size_t available=pools[0].count+pools[1].count+pools[2].count;
    size_t limit=recovering ? 1 : ptr ? PTR_ATTEMPTS : NORMAL_ATTEMPTS;
    struct profile_request pending={.remaining=available<limit ? available : limit};
    for (size_t position=0;position<3;position++) {
        size_t i=order[position];
        if (recovering && slot>=pools[i].count) {
            slot-=pools[i].count;
            continue;
        }
        if (!pools[i].count) continue;
        if (!pending.remaining || dns_now_ms()>=c->request_deadline) break;
        /* Even a long primary list must leave a chance for the reserve.
         * A recovery probe deliberately contacts just one endpoint. */
        size_t leave=0;
        if (!recovering)
            for (size_t j=position+1;j<3;j++)
                if (pools[order[j]].count) leave++;
        c->last_path=pools[i].path;
        result=group_exchange(&pending,c,pools[i].local,pools[i].count,recovering ? slot : SIZE_MAX,
                              leave,query,size,answer,length);
        if (!result || recovering) break;
    }
    if (pending.packet) {
        if (result) {
            memcpy(answer,pending.packet,pending.size);
            *length=pending.size;
            c->last_path=pending.path;
            c->last_upstream=pending.upstream;
            result=0;
        }
        free(pending.packet);
    }
    pthread_mutex_lock(&health_lock);
    if (recovering) root->recovery_inflight=false;
    if (!result || result==UPSTREAM_DNS_ERROR) {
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
        if (all_failed && root->previous_profile_failure) root->retry_after=dns_now_ms()+2000;
        root->previous_profile_failure=all_failed;
    }
    pthread_mutex_unlock(&health_lock);
    return result==UPSTREAM_DNS_ERROR ? 0 : result;
}
/* A DNS-AI connection has exactly one owner. Only idle sessions are shared.
 * Keep at most one per endpoint, including sessions from scheduled probes.
 * Never do network I/O or release a TLS/QUIC session under the pool lock. */
enum { AI_NORMAL_SLOTS=4, AI_IDLE_SLOTS=AI_NORMAL_SLOTS+DNS_AI_SERVICE_COUNT };
struct spare_slot { char url[251]; uint64_t retry_at; };
static struct spare_slot spares[DNS_AI_SERVICE_COUNT];
static struct upstream *ai_idle[AI_IDLE_SLOTS];
static pthread_mutex_t idle_lock=PTHREAD_MUTEX_INITIALIZER;

static void dispose_route(struct upstream *s) {
    if (s) { upstream_free(s); free(s); }
}
static struct upstream *take_route(const char *url) {
    struct upstream *s=NULL;
    pthread_mutex_lock(&idle_lock);
    for (unsigned i=0;i<AI_IDLE_SLOTS;i++) {
        if (ai_idle[i] && !strcmp(ai_idle[i]->url,url)) {
            s=ai_idle[i]; ai_idle[i]=NULL;
            if (i>=AI_NORMAL_SLOTS) {
                struct spare_slot *slot=&spares[i-AI_NORMAL_SLOTS];
                uint64_t busy=dns_now_ms()+AI_RECOVERY_CLIENT_MS;
                if (slot->retry_at<busy) slot->retry_at=busy;
            }
            break;
        }
    }
    pthread_mutex_unlock(&idle_lock);
    return s;
}
static void return_route(struct upstream *s) {
    if (!s->tls && !s->quic) { dispose_route(s); return; }
    pthread_mutex_lock(&idle_lock);
    unsigned slot=0;
    for (unsigned i=0;i<AI_NORMAL_SLOTS;i++) {
        if (ai_idle[i] && !strcmp(ai_idle[i]->url,s->url)) { slot=i; break; }
        if (!ai_idle[i] || (ai_idle[slot] && ai_idle[i]->last_used<ai_idle[slot]->last_used)) slot=i;
    }
    for (unsigned i=0;i<DNS_AI_SERVICE_COUNT;i++) {
        if (!strcmp(spares[i].url,s->url)) {
            slot=AI_NORMAL_SLOTS+i;
            s->short_idle=false;
            break;
        }
    }
    struct upstream *old=ai_idle[slot];
    ai_idle[slot]=s;
    pthread_mutex_unlock(&idle_lock);
    dispose_route(old);
}
static void maintain_routes(bool shutdown_pool) {
    uint64_t now=dns_now_ms();
    for (unsigned i=0;i<AI_IDLE_SLOTS;i++) {
        pthread_mutex_lock(&idle_lock);
        struct upstream *s=ai_idle[i];
        bool expired=s && (shutdown_pool || now>s->last_used+(s->short_idle ? 12000U : 90000U));
        if (s && (expired || s->quic)) ai_idle[i]=NULL;
        else s=NULL;
        pthread_mutex_unlock(&idle_lock);
        if (!s) continue;
        if (expired) dispose_route(s);
        else { quic_maintain(s); return_route(s); }
    }
}

/* One verified spare per profile. Several profiles may share it. The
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
    for (unsigned i=1;i<DNS_AI_PROFILE_COUNT && list->count<DNS_AI_SERVICE_COUNT;i++) {
        if (!hosts->ai_routes[i]) continue;
        for (unsigned j=0;j<AI_STANDBYS;j++) {
            const char *url=hosts->ai_standby[i][j];
            if (!url || hosts->ai_standby_until[i][j]<=wall || ai_blocked(&circuits[i].reserve[j],now))
                continue;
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
static void prepare_spare(struct configuration *config,const struct host_table *hosts,uint8_t *answer) {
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
            discard[i-AI_NORMAL_SLOTS]=ai_idle[i];
            ai_idle[i]=NULL;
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
                if (ai_idle[j] && !strcmp(ai_idle[j]->url,list.url[k])) {
                    ai_idle[j]->short_idle=false;
                    ai_idle[AI_NORMAL_SLOTS+slot]=ai_idle[j];
                    ai_idle[j]=NULL;
                    break;
                }
            }
        }
        unsigned i=AI_NORMAL_SLOTS+slot;
        if (pick==AI_IDLE_SLOTS && !ai_idle[i] && now>=spares[slot].retry_at) {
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
                             question,size,answer,&length,dns_now_ms()+2*AI_RECOVERY_CLIENT_MS);
    if (!rc && !stopping && (s->tls || s->quic) && !(answer[3]&15)) {
        list_spares(hosts,&list);
        for (unsigned k=0;k<list.count;k++) {
            if (strcmp(target,list.url[k])) continue;
            pthread_mutex_lock(&idle_lock);
            if (!ai_idle[pick]) { ai_idle[pick]=s; s=NULL; }
            pthread_mutex_unlock(&idle_lock);
            break;
        }
    }
    dispose_route(s);
}

static int route_exchange(struct configuration *c, const char *endpoint, uint8_t *query,
                          size_t size, uint8_t *answer, size_t *length, bool public_only,
                          uint64_t deadline,uint64_t *resume_at,bool service_failed,bool sole_recovery) {
    struct upstream *server = public_only ? take_route(endpoint) : c->route_server;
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
        if (public_only && result) {
            json_number(attempt,"connect_ms",server->health.connect_ms);
            json_string(attempt,"failure",server->health.certificate_error ? "certificate" :
                        result==UPSTREAM_DNS_ERROR ? "dns" :
                        server->health.timed_out ? "timeout" : "transport");
        }
        json_object_array_add(c->attempts, attempt);
    }
    if (public_only) {
        /* Reserve the longer existing idle window for expensive handshakes.
         * Fast connections still expire after 12 s. */
        if (!server->health.reused)
            server->short_idle=server->health.connect_ms<AI_RECOVERY_CLIENT_MS/2;
        return_route(server);
    }
    /* Return the assigned resolver's DNS reply to the client and AI monitor. */
    return result==UPSTREAM_DNS_ERROR ? 0 : result;
}
/* Run one client exchange per wire question. Followers yield their worker
 * while the owner is doing I/O, including when a DNS reply has zero TTL. */
static int wait_for_reply(struct configuration *c,struct dns_flight *f,uint8_t *query,
                       uint8_t *answer,size_t *length,uint64_t deadline,uint64_t *resume_at) {
    uint64_t now=dns_now_ms();
    if (!f->done) {
        if (now>=deadline) return -1;
        *resume_at=deadline-now<10 ? deadline : now+10;
        return GROUP_DEFERRED;
    }
    snprintf(c->upstream_copy,sizeof(c->upstream_copy),"%s",f->upstream ? f->upstream : "");
    c->last_upstream=c->upstream_copy;
    c->last_path=f->path;
    c->last_origin=f->origin;
    if (!f->reply) return -1;
    memcpy(answer,f->reply,f->length);
    dns_put16(answer,dns_u16(query));
    *length=f->length;
    return 0;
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
    bool prefer_spare=failed || ai_unstable(&state.recent,now);
    bool recovering=prefer_spare || blocked || state.primary.failures>=2;
    uint64_t deadline=ai_client_deadline(started);
    unsigned order[AI_STANDBYS+1],count=0;
    if (!prefer_spare && !blocked) order[count++]=0;
    for (unsigned j=0;j<AI_STANDBYS;j++)
        if (*reserve[j] && !ai_blocked(&state.reserve[j],now)) order[count++]=j+1;
    if (prefer_spare && !blocked) order[count++]=0;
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
    bool refused=false;
    uint64_t claim=deadline;
    for (unsigned pos=0;pos<count;pos++) {
        now=dns_now_ms();
        if (now>=deadline) break;
        unsigned slot=order[pos];
        const char *url=slot ? reserve[slot-1] : primary;
        /* A silent first endpoint must leave time for a verified spare. */
        uint64_t attempt=pos+1<count ? now+(deadline-now+1)/2 : deadline;
        int result=route_exchange(c,url,query,size,answer,length,true,attempt,resume_at,recovering,owner);
        if (result==GROUP_DEFERRED) {
            /* The shared transport may already be paused by another profile.
             * Try this profile's own reserves within the original time limit. */
            recovering=true;
            skipped=pos+1==count;
            continue;
        }
        int code=result ? -1 : answer[3]&15;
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
            if (ok) {
                *circuit=(struct ai_circuit){0};
                if (slot) stats->standby++;
                else live->retry_at=0;
            } else if (protected_failure) stats->protected_dns++;
            else {
                if (result) stats->transport++;
                if (code==5) stats->refused++;
                if (code==2) stats->servfail++;
                ai_outcome(circuit,false,dns_now_ms());
            }
            if (!slot && (ok || result || code==5 || (code==2 && !protected_failure)))
                ai_sample(&live->recent,ok,dns_now_ms());
            if (!slot) ai_note_reply(&ai_failures[profile],q,code,dns_now_ms());
        }
        pthread_mutex_unlock(&cache_lock);
        /* Fail over this question independently of the persistent circuit.
         * A signed or ambiguous SERVFAIL must never be bypassed. */
        if (ok || !current || protected_failure || (!result && code!=5 && code!=2)) return result;
        if (code==5) refused=true;
        if (pos+1==count) {
            if (result && refused) break;
            return result;
        }
        recovering=true;
    }
    if (resume_at && skipped) {
        c->ai_note=!count ? "profile_pause" : "endpoint_pause";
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
static bool temporary_reply(const uint8_t *answer,size_t length) {
    return (answer[3]&15)==2 && dns_classify_servfail(answer,length)==DNS_FAILURE_TEMPORARY;
}
/* The cache lives only in this process. A wall clock correction must never
 * turn a valid hit into a network request or change its remaining TTL. */
static time_t cache_now(void) {
    return (time_t)(dns_now_ms()/1000);
}
static int resolve(struct configuration *c, struct host_table *hosts,
                   uint8_t *query, size_t size, uint8_t *answer, size_t capacity, size_t *length,
                   uint64_t started,uint64_t *resume_at,bool trace,struct dns_flight **waiting) {
    const char *rule, *excluded;
    if (c->attempts) json_object_put(c->attempts);
    c->attempts=trace ? json_object_new_array() : NULL;
    struct configuration *shared=shared_config(c);
    c->last_path=c->gateway_mode ? "gateway" : "upstream";
    c->last_rule=c->last_source=c->last_group=c->last_upstream="";
    c->last_origin="";
    c->ai_note=NULL;
    c->ptr_cache=NULL;
    c->ai_request=false;
    c->exclusion_copy[0]=0;
    struct dns_question parsed;
    if (dns_question(query,size,&parsed) || dns_validate(query,size) || (dns_u16(query+2)&0xf800)) return -1;
    if (!started) started=dns_now_ms();
    c->request_deadline=started+(parsed.type==12 ? PTR_CLIENT_MS : NORMAL_CLIENT_MS)-REPLY_MARGIN_MS;
    char endpoint[sizeof(c->upstream_copy)] = "";
    char reserve[AI_STANDBYS][251] = {{0}};
    struct dns_flight *owner=NULL;
    bool group_route = false;
    unsigned ai_profile = 0;
    bool service_failed = false;
    pthread_rwlock_rdlock(&hosts_lock);
    bool marker = dns_service_marker(parsed.name);
    if (!c->gateway_mode || c->gateway_local || marker) {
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
                if (!bootstrap_exchange(c->bootstrap_addresses[server],query,size,answer,length)) {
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
            now_ms+20<ai_client_deadline(started)) {
            bool spare=false;
            for (unsigned j=0;j<AI_STANDBYS;j++)
                if (*reserve[j] && !ai_blocked(&state.reserve[j],now_ms)) spare=true;
            if (!spare) {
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
                               ai_client_deadline(started),resume_at);
            pthread_mutex_unlock(&cache_lock);
            pthread_rwlock_unlock(&hosts_lock);
            return rc;
        }
    }
    pthread_mutex_unlock(&cache_lock);
    pthread_rwlock_unlock(&hosts_lock);
    if (cached) { c->last_path="cache"; return 0; }
    int result;
    if (group_route) {
        c->last_path = "group";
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
    if (dns_now_ms()>=c->request_deadline) return -1;
    result=profile_exchange(c,query,size,answer,length,parsed.type==12);
    /* Mirror the worker's SERVFAIL only for a real attempted reverse lookup.
     * Queue expiration, profile backoff and diagnostics never seed the cache. */
    if (result && parsed.type==12 && resume_at && *c->last_upstream) {
        memcpy(answer,query,parsed.end);
        dns_put16(answer+2,0x8082|(dns_u16(query+2)&0x0110));
        memset(answer+6,0,6);
        *length=parsed.end;
        result=0;
    }
done:
    if (!result || ai_profile) {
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
                } else if (cache_store(&shared->cache,query,size,answer,*length,now,c->max_ttl)>0) {
                    cache_set_trace(&shared->cache,query,size,c->last_path,c->last_upstream);
                    if (ai_profile) cache_mark_ai(&shared->cache,query,size,ai_profile);
                }
            } else if (cache_stale_ai(&shared->cache,query,size,ai_profile,answer,length,now)) {
                const char *source;
                cache_get_trace(&shared->cache,query,size,&c->last_origin,&source);
                snprintf(c->upstream_copy,sizeof(c->upstream_copy),"%s",source);
                c->last_upstream=c->upstream_copy;
                c->last_path="cache";
                if (resume_at) ai_stats[ai_profile].stale++;
                c->last_origin="stale";
                result=0;
            }
        }
        if (ai_profile && resume_at && generation==shared->generation &&
            circuits[ai_profile].revision==state.revision &&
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
static void decorate_event(struct json_object *event,struct configuration *c) {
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

static int listen_address(const char *text, int type) {
    char host[256], port[6];
    const char *start=text, *colon;
    if (*start=='[') {
        start++; colon=strchr(start,']');
        if (!colon || colon[1]!=':') return -1;
        if (copy_value(port,sizeof(port),colon+2)) return -1;
    } else {
        colon=strrchr(start,':');
        if (!colon || copy_value(port,sizeof(port),colon+1)) return -1;
    }
    size_t size=(size_t)(colon-start);
    if (size>=sizeof(host)) return -1;
    memcpy(host,start,size); host[size]=0;
    struct addrinfo hints={0}, *addr=NULL;
    hints.ai_socktype=type; hints.ai_flags=AI_NUMERICHOST|AI_NUMERICSERV|AI_PASSIVE;
    if (getaddrinfo(*host ? host : NULL,port,&hints,&addr)) return -1;
    int fd=socket(addr->ai_family,type,0);
    if (fd>=0) {
        int enabled=1;
        setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&enabled,sizeof(enabled));
        if (bind(fd,addr->ai_addr,addr->ai_addrlen) ||
            (type==SOCK_STREAM && listen(fd,16))) { close(fd); fd=-1; }
    }
    freeaddrinfo(addr); return fd;
}
static int socket_io(int fd,uint8_t *data,size_t length,bool write) {
    while (length) {
        ssize_t n=write ? send(fd,data,length,MSG_NOSIGNAL) : recv(fd,data,length,0);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) return -1;
        data+=n; length-=(size_t)n;
    }
    return 0;
}

static int control_listen(const char *config, char path[108]) {
    if (strlen(config)+5>=108) return -1;
    snprintf(path,108,"%s.sock",config);
    struct sockaddr_un addr={0};
    addr.sun_family=AF_UNIX;
    strcpy(addr.sun_path,path);
    struct stat info;
    if (!lstat(path,&info)) {
        if (!S_ISSOCK(info.st_mode)) return -1;
        int probe=socket(AF_UNIX,SOCK_STREAM,0);
        if (probe<0) return -1;
        int active=connect(probe,(struct sockaddr *)&addr,sizeof(addr));
        int error=errno; close(probe);
        if (!active || (error!=ECONNREFUSED && error!=ENOENT)) return -1;
        if (unlink(path)) return -1;
    }
    int fd=socket(AF_UNIX,SOCK_STREAM,0);
    if (fd<0) return -1;
    if (bind(fd,(struct sockaddr *)&addr,sizeof(addr)) ||
        chmod(path,0600) || listen(fd,8)) {
        close(fd); return -1;
    }
    return fd;
}
static size_t query_parameter(const char *url,const char *name,char *out,size_t capacity) {
    const char *start=strchr(url,'?');
    out[0]=0;
    if (!start) return 0;
    size_t n=strlen(name);
    while (*start) {
        start++;
        if (!strncmp(start,name,n) && start[n]=='=') {
            start+=n+1;
            size_t used=0;
            while (*start && *start!='&' && used+1<capacity) {
                unsigned c=(unsigned char)*start++;
                if (c=='%' && start[0] && start[1]) {
                    char hex[3]={start[0],start[1],0},*end;
                    unsigned long decoded=strtoul(hex,&end,16);
                    if (*end || decoded==0) break;
                    c=(unsigned)decoded; start+=2;
                } else if (c=='+') c=' ';
                out[used++]=(char)c;
            }
            out[used]=0; return used;
        }
        start=strchr(start,'&');
        if (!start) break;
    }
    return 0;
}
struct json_object *process_resources(void) {
    struct json_object *result=json_object_new_object();
    FILE *file=fopen("/proc/self/status","r");
    uint64_t rss=0,anonymous=0,file_backed=0;
    if (file) {
        char line[256]; unsigned long long value;
        while (fgets(line,sizeof(line),file)) {
            if (sscanf(line,"VmRSS: %llu",&value)==1) rss=(uint64_t)value;
            else if (sscanf(line,"RssAnon: %llu",&value)==1) anonymous=(uint64_t)value;
            else if (sscanf(line,"RssFile: %llu",&value)==1) file_backed=(uint64_t)value;
        }
        fclose(file);
    }
    json_object_object_add(result,"available",json_object_new_boolean(rss>0));
    json_number(result,"rss_kib",rss); json_number(result,"anonymous_kib",anonymous);
    json_number(result,"file_kib",file_backed);
    static uint64_t last_at,last_cpu;
    static double percent;
    static bool sampled;
    struct timespec cpu;
    uint64_t now=dns_now_ms();
    if (!clock_gettime(CLOCK_PROCESS_CPUTIME_ID,&cpu)) {
        uint64_t ns=(uint64_t)cpu.tv_sec*1000000000+(uint64_t)cpu.tv_nsec;
        if (last_at && now-last_at>=1000) {
            long cores=sysconf(_SC_NPROCESSORS_ONLN);
            percent=(double)(ns-last_cpu)/((now-last_at)*10000.0*(cores>0 ? cores : 1));
            if (percent>100) percent=100;
            sampled=true; last_at=now; last_cpu=ns;
        } else if (!last_at) { last_at=now; last_cpu=ns; }
    }
    json_object_object_add(result,"cpu_percent",sampled ? json_object_new_double(percent) : NULL);
    return result;
}
static void append_server_health(struct json_object *servers,const char *url,const char *pool,
                                 const struct upstream_health *health) {
    struct json_object *server=json_object_new_object();
    json_string(server,"server",url);
    json_string(server,"pool",pool);
    json_string(server,"state",!health->checks ? "unknown" : health->failed ? "down" : "up");
    json_number(server,"checks",health->checks);
    json_number(server,"failures",health->failures);
    json_number(server,"successes",health->checks-health->failures);
    json_number(server,"timeouts",health->timeouts);
    json_number(server,"connect_ms",health->connect_ms);
    json_object_object_add(server,"connected",json_object_new_boolean(health->connected &&
        time(NULL)-health->checked<90));
    json_object_object_add(server,"reused",json_object_new_boolean(health->reused));
    json_object_object_add(server,"tls_verified",json_object_new_boolean(health->last_success!=0 && !health->certificate_error));
    const char *protocol=!strncmp(url,"h3://",5) ? "doh3" : !strncmp(url,"https://",8) ? "doh" :
                         !strncmp(url,"quic://",7) ? "doq" : "dot";
    json_string(server,"transport",protocol);
    json_number(server,"latency_ms",health->latency_ms);
    json_timestamp(server,"checked",health->checked);
    json_timestamp(server,"last_success",health->last_success);
    json_timestamp(server,"last_failure",health->last_failure);
    char text[512];
    if (health->probe_error.stage) {
        json_string(server,"last_probe_tls_error",tls_failure_text(&health->probe_error,text,sizeof(text)));
        json_timestamp(server,"last_probe_tls_at",health->probe_error_at);
        json_object_object_add(server,"probe_tls_failed",json_object_new_boolean(health->probe_error_active));
    }
    json_string(server,"last_error",health->tls_error.stage ? tls_failure_text(&health->tls_error,text,sizeof(text)) :
                health->certificate_error ? "Ошибка сертификата TLS" :
                health->timed_out ? "Тайм-аут DNS" : health->failed ? "Ошибка обмена DNS" : "");
    json_object_array_add(servers,server);
}
static void add_upstreams(struct json_object *result,struct configuration *c) {
    struct json_object *servers=json_object_new_array();
    json_object_object_add(result,"upstreams",servers);
    pthread_mutex_lock(&health_lock);
    for (unsigned pool=0;pool<3;pool++) {
        if (pool<2 && c->gateway_mode && !c->gateway_fallback) continue;
        struct upstream *list=pool==2 ? c->gateways : pool ? c->fallbacks : c->upstreams;
        size_t count=pool==2 ? (c->gateway_mode ? c->gateway_count : 0) : pool ? c->fallback_count : c->upstream_count;
        for (size_t i=0;i<count;i++) {
            append_server_health(servers,list[i].url,pool==1 ? "reserve" : "primary",&list[i].health);
            struct json_object *row=json_object_array_get_idx(servers,json_object_array_length(servers)-1);
            if (pool==2) json_object_object_add(row,"gateway",json_object_new_boolean(true));
            if (pool_prefers_fast(c,pool) && i==c->choices[pool].index && !list[i].health.failed) {
                json_string(row,"preferred_reason",c->choices[pool].reason ? c->choices[pool].reason : "order");
            }
        }
    }
    for (size_t i=0;i<c->group_server_count;i++)
        append_server_health(servers,c->group_servers[i].url,"group",&c->group_servers[i].status);
    pthread_mutex_unlock(&health_lock);
}
static void handle_control(int listener,struct configuration *c,struct configuration *inspector,struct host_table *hosts) {
    int fd=accept(listener,NULL,NULL);
    if (fd<0) return;
    struct timeval timeout={1,0};
    setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout));
    setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));
    char request[12288]; size_t size=0; char *body=NULL;
    while (size+1<sizeof(request)) {
        ssize_t n=recv(fd,request+size,sizeof(request)-size-1,0);
        if (n<=0) break;
        size+=(size_t)n; request[size]=0;
        body=strstr(request,"\r\n\r\n");
        if (body) break;
    }
    if (!body) { close(fd); return; }
    *body=0; body+=4;
    size_t content_length=0;
    char *length_header=strstr(request,"\r\nContent-Length:");
    if (!length_header) length_header=strstr(request,"\r\ncontent-length:");
    if (length_header) {
        char *end;
        unsigned long parsed=strtoul(strchr(length_header,':')+1,&end,10);
        if (parsed>2048 || (*end && *end!='\r')) { close(fd); return; }
        content_length=(size_t)parsed;
    }
    size_t offset=(size_t)(body-request);
    if (offset+content_length>=sizeof(request) ||
        (size<offset+content_length && socket_io(fd,(uint8_t *)request+size,
                                               offset+content_length-size,false))) {
        close(fd); return;
    }
    body[content_length]=0;
    char method[8],target[2048];
    if (sscanf(request,"%7s %2047s",method,target)!=2) { close(fd); return; }
    struct json_object *result=NULL;
    int status=200;
    bool journal_export=!strcmp(method,"GET") && !strcmp(target,"/journal");
    if (journal_export) {
        pthread_mutex_lock(&telemetry_lock);
        result=telemetry_journal_rows(c->telemetry);
        pthread_mutex_unlock(&telemetry_lock);
    } else if (!strcmp(method,"GET") && (!strncmp(target,"/runtime?",9) || !strcmp(target,"/runtime") ||
                                 !strncmp(target,"/snapshot?",10) || !strcmp(target,"/snapshot"))) {
        char limit[16],offset_text[16],search[256],path[64],summary[8];
        query_parameter(target,"limit",limit,sizeof(limit));
        query_parameter(target,"offset",offset_text,sizeof(offset_text));
        query_parameter(target,"q",search,sizeof(search));
        query_parameter(target,"path",path,sizeof(path));
        query_parameter(target,"summary",summary,sizeof(summary));
        int count=*limit ? atoi(limit) : 50;
        if (count<=0 || count>100) count=50;
        if (!strcmp(summary,"1")) count=0;
        int skip=atoi(offset_text); if (skip<0) skip=0;
        pthread_mutex_lock(&telemetry_lock);
        result=telemetry_snapshot(c->telemetry,count,skip,search,path);
        pthread_mutex_unlock(&telemetry_lock);
        json_string(result,"profile",c->gateway_mode ? "gateway" : "normal");
        json_object_object_add(result,"gateway_local",json_object_new_boolean(c->gateway_local));
        json_object_object_add(result,"gateway_fallback",json_object_new_boolean(c->gateway_fallback));
        json_timestamp(result,"now",time(NULL));
        struct json_object *resources=process_resources();
        json_number(result,"rss_kib",json_object_get_int64(json_object_object_get(resources,"rss_kib")));
        json_object_object_add(result,"dns_resources",resources);
        pthread_mutex_lock(&cache_lock);
        json_number(result,"cache_entries",c->cache.used);
        pthread_mutex_unlock(&cache_lock);
        add_upstreams(result,c);
    } else if (!strcmp(method,"GET") && !strcmp(target,"/upstreams")) {
        result=json_object_new_object();
        add_upstreams(result,c);
    } else if (!strcmp(method,"GET") && !strcmp(target,"/ai-profiles")) {
        result=json_object_new_object();
        pthread_rwlock_rdlock(&hosts_lock);
        struct dns_ai_profiles profiles = hosts->ai_profiles;
        json_number(result,"profiles",profiles.legacy);
        json_number(result,"profiles_grok",profiles.grok);
        struct json_object *errors = json_object_new_object();
        struct json_object *failed = json_object_new_object();
        J *statistics=json_object_new_object();
        pthread_mutex_lock(&cache_lock);
        uint64_t now = dns_now_ms();
        for (unsigned i=1;i<DNS_AI_PROFILE_COUNT;i++) {
            if (!dns_ai_profiles_have(profiles, i) || !hosts->ai_routes[i]) continue;
            char key[12];
            snprintf(key, sizeof(key), "%u", i);
            json_string(result,key,hosts->ai_routes[i]);
            if (hosts->ai_service_failed[i]) json_object_object_add(failed,key,json_object_new_boolean(true));
            const struct ai_stats *s=&ai_stats[i];
            J *stats=json_object_new_object(),*ready=json_object_new_array();
            json_number(stats,"transport",s->transport);
            json_number(stats,"refused",s->refused);
            json_number(stats,"servfail",s->servfail);
            json_number(stats,"protected_dns",s->protected_dns);
            json_number(stats,"service",s->service);
            json_number(stats,"standby",s->standby);
            json_number(stats,"stale",s->stale);
            json_number(stats,"exhausted",s->exhausted);
            json_number(stats,"skipped",s->skipped);
            if (circuits[i].primary.until>now)
                json_number(stats,"pause_seconds",(circuits[i].primary.until-now+999)/1000);
            if (s->wake_ms && now-s->wake_ms<=60000) json_number(stats,"wake_ms",s->wake_ms);
            for (unsigned j=0;j<AI_STANDBYS;j++)
                if (hosts->ai_standby[i][j] && hosts->ai_standby_until[i][j]>time(NULL) &&
                    !ai_blocked(&circuits[i].reserve[j],now))
                    json_object_array_add(ready,json_object_new_string(hosts->ai_standby[i][j]));
            m_add(stats,"available",ready);
            m_add(statistics,key,stats);
            const struct ai_failures *f = ai_failures[i];
            if (!f) continue;
            if (now - f->times[2] > 60000) {
                free(ai_failures[i]);
                ai_failures[i] = NULL;
            } else if (ai_recent_failures(f, now)) {
                struct json_object *sample = json_object_new_object();
                json_string(sample, "name", f->name);
                json_number(sample, "type", f->type);
                json_number(sample, "at_ms", f->times[2]);
                json_object_object_add(errors, key, sample);
            }
        }
        pthread_mutex_unlock(&cache_lock);
        json_object_object_add(result, "errors", errors);
        json_object_object_add(result, "service_failed", failed);
        m_add(result,"statistics",statistics);
        pthread_rwlock_unlock(&hosts_lock);
    } else if (!strcmp(method,"GET") && !strcmp(target,"/ping")) {
        result=json_object_new_object();
        json_object_object_add(result,"running",json_object_new_boolean(true));
    } else if (!strcmp(method,"POST") && !strcmp(target,"/ai-health")) {
        J *state = read_ai_state(c->hosts);
        if (json_object_is_type(state,json_type_object)) {
            pthread_rwlock_wrlock(&hosts_lock);
            apply_ai_state(hosts,state,false);
            pthread_rwlock_unlock(&hosts_lock);
        } else status=503;
        if (state) json_object_put(state);
        result=json_object_new_object();
    } else if (!strcmp(method,"POST") && !strcmp(target,"/ai-routes")) {
        atomic_store(&routing,true);
        result=json_object_new_object();
    } else if (!strcmp(method,"POST") && !strcmp(target,"/reload")) {
        atomic_store(&reloading,true);
        result=json_object_new_object();
        json_object_object_add(result,"requested",json_object_new_boolean(true));
    } else if (!strcmp(method,"POST") && !strcmp(target,"/explain")) {
        struct json_object *payload=json_tokener_parse(body);
        struct json_object *domain=NULL,*type=NULL;
        if (!payload || !json_object_is_type(payload,json_type_object) ||
            !json_object_object_get_ex(payload,"domain",&domain) ||
            !json_object_is_type(domain,json_type_string) ||
            !json_object_object_get_ex(payload,"type",&type) ||
            !json_object_is_type(type,json_type_string)) status=400;
        uint8_t query[512];
        uint8_t *answer=NULL;
        size_t query_size=0,answer_size=0;
        if (status==200) {
            const char *name=json_object_get_string(domain),*record=json_object_get_string(type);
            unsigned code=!strcmp(record,"A") ? 1 : !strcmp(record,"AAAA") ? 28 :
                          !strcmp(record,"HTTPS") ? 65 : !strcmp(record,"SVCB") ? 64 : 0;
            if (code && strchr(name,'.'))
                query_size=dns_make_question(query,name,(uint16_t)code,0);
            if (!query_size) status=400;
            else answer=malloc(DNS_MAX_PACKET);
            if (!answer && status==200) status=500;
        }
        if (status==200) {
            struct timespec start,end;
            clock_gettime(CLOCK_MONOTONIC,&start);
            if (resolve(inspector,hosts,query,query_size,answer,DNS_MAX_PACKET,&answer_size,
                        dns_now_ms(),NULL,true,NULL)) {
                memcpy(answer,query,query_size);
                dns_put16(answer+2,0x8182); answer_size=query_size;
            }
            clock_gettime(CLOCK_MONOTONIC,&end);
            double elapsed=(end.tv_sec-start.tv_sec)*1000.0+(end.tv_nsec-start.tv_nsec)/1000000.0;
            result=telemetry_event(query,query_size,answer,answer_size,inspector->last_path,inspector->last_rule,
                inspector->last_source,inspector->last_group,inspector->last_upstream,"",true,elapsed);
            decorate_event(result,inspector);
            pthread_mutex_lock(&telemetry_lock);
            telemetry_record(c->telemetry,result);
            if (result) {
                struct json_object *copy=NULL;
                if (!json_object_deep_copy(result,&copy,NULL)) {
                    json_object_put(result); result=copy;
                } else { json_object_put(result); result=NULL; }
            }
            pthread_mutex_unlock(&telemetry_lock);
            if (result) {
                json_string(result,"profile",c->gateway_mode ? "gateway" : "normal");
                json_object_object_add(result,"gateway_local",json_object_new_boolean(c->gateway_local));
            }
        }
        if (payload) json_object_put(payload);
        free(answer);
        if (!result) { result=json_object_new_object(); json_string(result,"error","invalid diagnostic request"); }
    } else if (!strcmp(method,"POST") && !strcmp(target,"/cache")) {
        pthread_mutex_lock(&cache_lock);
        cache_clear(&c->cache); c->generation++;
        pthread_mutex_unlock(&cache_lock);
        result=json_object_new_object();
        json_object_object_add(result,"ok",json_object_new_boolean(true));
    } else if (!strcmp(method,"POST") && !strcmp(target,"/journal")) {
        struct json_object *payload=json_tokener_parse(body);
        pthread_mutex_lock(&telemetry_lock);
        if (!payload || !json_object_is_type(payload,json_type_object)) status=400;
        else {
            struct json_object *enabled=NULL;
            if (json_object_object_get_ex(payload,"enabled",&enabled)) {
                if (!json_object_is_type(enabled,json_type_boolean)) status=400;
                else c->telemetry->logging=json_object_get_boolean(enabled);
            }
            if (status==200 && json_object_get_boolean(json_object_object_get(payload,"clear")))
                telemetry_clear(c->telemetry);
        }
        pthread_mutex_unlock(&telemetry_lock);
        if (payload) json_object_put(payload);
        result=json_object_new_object();
        json_object_object_add(result,"ok",json_object_new_boolean(status==200));
    } else { status=404; result=json_object_new_object(); json_string(result,"error","unsupported endpoint"); }
    if (!result) { close(fd); return; }
    const char *text=json_object_to_json_string_ext(result,JSON_C_TO_STRING_PLAIN);
    char header[256];
    int n=snprintf(header,sizeof(header),"HTTP/1.1 %d %s\r\nContent-Type: application/json\r\n"
        "Cache-Control: no-store\r\nConnection: close\r\nContent-Length: %zu\r\n\r\n",
        status,status==200 ? "OK" : "Error",strlen(text));
    if (n>0 && n<(int)sizeof(header) && !socket_io(fd,(uint8_t *)header,(size_t)n,true))
        socket_io(fd,(uint8_t *)text,strlen(text),true);
    if (journal_export) pthread_mutex_lock(&telemetry_lock);
    json_object_put(result);
    if (journal_export) pthread_mutex_unlock(&telemetry_lock);
    close(fd);
}

enum job_priority { JOB_AI, JOB_NORMAL, JOB_PTR, JOB_PROBE };
struct dns_job {
    struct dns_flight *waiting,*owner;
    enum job_priority priority;
    int fd;
    bool tcp,probe,share_ptr;
    unsigned pool,tcp_queries;
    size_t index,size;
    uint64_t group_revision,tcp_deadline,started,resume_at;
    uint8_t *query;
    struct sockaddr_storage peer;
    socklen_t peer_size;
};
struct control_context {
    int listener;
    struct configuration *config,*inspector;
    struct host_table *hosts;
};
static void maintain_connections(struct configuration *config, bool service_quic);
static void *control_run(void *opaque) {
    struct control_context *context=opaque;
    while (!stopping) {
        maintain_connections(context->inspector, true);
        struct pollfd ready={context->listener,POLLIN,0};
        if (poll(&ready,1,100)>0 && (ready.revents&POLLIN))
            handle_control(context->listener,context->config,context->inspector,context->hosts);
    }
    return NULL;
}
static void answer_udp(int fd,const struct sockaddr_storage *peer,socklen_t peer_size,
                       const uint8_t *query,size_t query_size,uint8_t *answer,size_t size) {
    if (!query || query_size<12) return;
    if (size>dns_udp_limit(query,query_size)) {
        struct dns_question question;
        if (!dns_question(query,query_size,&question)) {
            uint16_t flags=dns_u16(answer+2)|0x0200;
            memcpy(answer,query,question.end); size=question.end;
            dns_put16(answer+2,flags); memset(answer+6,0,6);
        }
    }
    sendto(fd,answer,size,0,(const struct sockaddr *)peer,peer_size);
}
static size_t fast_local(struct configuration *config,struct host_table *hosts,
                         struct dns_job *job,uint8_t *answer) {
    const uint8_t *query=job->query;
    size_t size=job->size;
    job->priority=JOB_NORMAL;
    struct dns_question q;
    if (dns_question(query,size,&q) || dns_validate(query,size) || (dns_u16(query+2)&0xf800)) return false;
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
    if (!config->gateway_mode || config->gateway_local || marker)
        local=hosts_answer(hosts,query,size,answer,DNS_MAX_PACKET,&length,&rule,&exclusion);
    if (local==1 && logging) {
        event=telemetry_event(query,size,answer,length,"hosts",rule,hosts_metadata(hosts,rule,'o'),
                              hosts_metadata(hosts,rule,'g'),"",peer_text,false,0);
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
            else if (!marker && hosts_route(hosts,q.name,&group) && group && hosts_metadata(hosts,group,'a'))
                job->priority=JOB_AI;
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
    else telemetry_count_reply(config->telemetry,&q,local==1 ? "hosts" : "cache",dns_u16(answer+2)&15,0,false);
    if (event) json_object_put(event);
    pthread_mutex_unlock(&telemetry_lock);
    dns_put16(answer+2,dns_u16(answer+2)|0x0080);
    return length;
}
enum { WORKER_COUNT=4, PTR_LIMIT=2, JOB_LIMIT=128, QUEUE_BYTES=256*1024 };
struct worker_pool {
    pthread_mutex_t mutex;
    pthread_cond_t ready;
    struct dns_job jobs[JOB_LIMIT];
    size_t count,bytes,waiting_count,waiting_bytes;
    unsigned active_normal,active_ptr,normal_limit;
    int reuse[2];
    bool shutdown;
    struct configuration *root;
    struct host_table *hosts;
};
struct dns_worker {
    struct worker_pool *pool;
    struct configuration *config;
    unsigned number;
    pthread_t thread;
};
static struct configuration *clone_config(struct configuration *root) {
    struct configuration *copy=malloc(sizeof(*copy));
    if (!copy) return NULL;
    memcpy(copy,root,sizeof(*copy)); copy->shared=root; copy->attempts=NULL;
    copy->route_server = NULL;
    copy->group_servers=NULL; copy->group_server_count=0;
    copy->upstreams=malloc(root->upstream_count*sizeof(*copy->upstreams));
    copy->fallbacks=root->fallback_count ? malloc(root->fallback_count*sizeof(*copy->fallbacks)) : NULL;
    copy->gateways=root->gateway_count ? malloc(root->gateway_count*sizeof(*copy->gateways)) : NULL;
    if (!copy->upstreams || (root->fallback_count && !copy->fallbacks) || (root->gateway_count && !copy->gateways)) {
        free(copy->upstreams); free(copy->fallbacks); free(copy->gateways); free(copy); return NULL;
    }
    memcpy(copy->upstreams,root->upstreams,root->upstream_count*sizeof(*copy->upstreams));
    if (root->fallback_count) memcpy(copy->fallbacks,root->fallbacks,root->fallback_count*sizeof(*copy->fallbacks));
    if (root->gateway_count) memcpy(copy->gateways,root->gateways,root->gateway_count*sizeof(*copy->gateways));
    for (size_t i=0;i<copy->bootstrap_count;i++) copy->bootstrap_addresses[i]=copy->bootstrap[i];
    /* Each worker owns its sessions. The HOSTS, cache and journal are shared. */
    for (unsigned pool=0;pool<3;pool++) {
        struct upstream *list=pool==0 ? copy->upstreams : pool==1 ? copy->fallbacks : copy->gateways;
        size_t count=pool==0 ? copy->upstream_count : pool==1 ? copy->fallback_count : copy->gateway_count;
        if (!list) continue;
        for (size_t i=0;i<count;i++) {
            list[i].tls=NULL; list[i].quic=NULL; list[i].fd=-1;
        }
    }
    return copy;
}
static void free_clone(struct configuration *copy) {
    if (!copy) return;
    if (copy->attempts) json_object_put(copy->attempts);
    for (size_t i=0;i<copy->upstream_count;i++) upstream_free(&copy->upstreams[i]);
    for (size_t i=0;i<copy->fallback_count;i++) upstream_free(&copy->fallbacks[i]);
    for (size_t i=0;i<copy->gateway_count;i++) upstream_free(&copy->gateways[i]);
    if (copy->route_server) {
        upstream_free(copy->route_server);
        free(copy->route_server);
    }
    free(copy->upstreams); free(copy->fallbacks); free(copy->gateways);
    free(copy);
}
static void maintain_connections(struct configuration *config, bool service_quic) {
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
/* Admission happens after framing, before a worker can block on network I/O.
 * Reserve queue space for AI and leave one worker free for latency-sensitive work. */
static bool enqueue(struct worker_pool *pool,struct dns_job job) {
    uint8_t ptr_key[PTR_KEY_CAP];
    size_t key_size=0;
    if (job.share_ptr && !job.resume_at) {
        struct dns_question q;
        if (!dns_question(job.query,job.size,&q))
            key_size=cache_ptr_key(&q,job.query,job.size,ptr_key);
    }
    pthread_mutex_lock(&pool->mutex);
    size_t limit=job.priority==JOB_PTR ? JOB_LIMIT/2 : job.priority==JOB_AI ? JOB_LIMIT : JOB_LIMIT-16;
    size_t budget=job.priority==JOB_AI ? QUEUE_BYTES : QUEUE_BYTES-65536;
    bool accepted=pool->count<limit && !pool->shutdown && pool->bytes+job.size<=budget;
    if (accepted && job.resume_at) {
        accepted=pool->waiting_count<64 && job.size<=65536-pool->waiting_bytes;
        if (accepted) {
            pool->waiting_count++;
            pool->waiting_bytes+=job.size;
        }
    }
    if (accepted) {
        /* AI joins after its route/circuit checks in resolve(). The other
         * clients must join here, even when both PTR slots are already busy. */
        if (!job.probe && !job.resume_at && job.priority!=JOB_AI && job.size>=12) {
            bool owner;
            pthread_mutex_lock(&cache_lock);
            struct dns_flight *f=flight_join(0,pool->root->generation,job.query,job.size,ptr_key,key_size,&owner);
            if (owner) job.owner=f;
            else job.waiting=f;
            pthread_mutex_unlock(&cache_lock);
        }
        pool->bytes+=job.size;
        pool->jobs[pool->count++]=job;
        pthread_cond_broadcast(&pool->ready);
    }
    pthread_mutex_unlock(&pool->mutex);
    return accepted;
}

static void release_slot(struct worker_pool *pool,struct dns_job *job,
                         struct configuration *config,const uint8_t *answer,size_t length) {
    pthread_mutex_lock(&pool->mutex);
    if (job->owner) {
        pthread_mutex_lock(&cache_lock);
        flight_finish(job->owner,answer,length,config->last_path,config->last_origin,config->last_upstream);
        pthread_mutex_unlock(&cache_lock);
        job->owner=NULL;
    }
    if (job->priority==JOB_PTR) pool->active_ptr--;
    if (job->priority!=JOB_AI) pool->active_normal--;
    pthread_cond_broadcast(&pool->ready);
    pthread_mutex_unlock(&pool->mutex);
}

static size_t next_job(struct worker_pool *pool,unsigned worker,uint64_t now,uint64_t *wait) {
    size_t selected=pool->count;
    for (size_t i=0;i<pool->count;i++) {
        struct dns_job *job=&pool->jobs[i];
        if (job->resume_at>now) {
            if (job->resume_at-now<*wait) *wait=job->resume_at-now;
            continue;
        }
        if (job->probe && (job->pool*64+job->index)%WORKER_COUNT!=worker) continue;
        /* Profile zero completes under the pool lock. AI followers use
         * their existing per-client deadlines and resume timers. */
        if (job->waiting && !job->waiting->profile && !job->waiting->done) continue;
        if (job->priority==JOB_AI) return i;
        if (pool->active_normal>=pool->normal_limit) continue;
        if (job->priority==JOB_PTR && pool->active_ptr>=PTR_LIMIT) continue;
        /* FIFO among eligible non-AI requests, including scheduled probes. */
        if (selected==pool->count) selected=i;
    }
    return selected;
}


/* The listener owns incomplete TCP frames and idle keep-alives. Workers get
 * only complete questions and return the connection after writing a reply. */
enum { TCP_INPUTS=64, TCP_BUFFER_LIMIT=256*1024 };
struct tcp_peer {
    int fd;
    unsigned queries;
    uint64_t deadline;
};
struct tcp_input {
    struct tcp_peer peer;
    uint64_t expires,started;
    size_t size,used;
    uint8_t header[2],*data;
    bool writing;
};
struct tcp_inputs {
    struct tcp_input slots[TCP_INPUTS];
    size_t count,bytes;
};

static void tcp_watch(struct tcp_inputs *inputs,struct tcp_peer peer) {
    if (inputs->count==TCP_INPUTS) { close(peer.fd); return; }
    inputs->slots[inputs->count++]=(struct tcp_input){
        .peer=peer,.expires=dns_now_ms()+(peer.queries ? 200 : 2000)
    };
}

static void tcp_remove(struct tcp_inputs *inputs,size_t i,bool handed_off) {
    struct tcp_input *in=&inputs->slots[i];
    inputs->bytes-=in->size;
    if (!handed_off) { close(in->peer.fd); free(in->data); }
    inputs->slots[i]=inputs->slots[--inputs->count];
}

/* 0 waits for more bytes, 1 hands a complete frame to the dispatcher. */
static int tcp_read_frame(struct tcp_inputs *inputs,struct tcp_input *in) {
    for (;;) {
        uint8_t *p=in->data ? in->data : in->header;
        size_t left=(in->data ? in->size : 2)-in->used;
        ssize_t n=recv(in->peer.fd,p+in->used,left,MSG_DONTWAIT);
        if (n<0 && errno==EINTR) continue;
        if (n<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) return 0;
        if (n<=0) return -1;
        if (!in->started) {
            in->started=dns_now_ms();
            /* The short keep-alive timeout applies only between frames. */
            in->expires=in->started+2000;
        }
        in->used+=(size_t)n;
        if ((size_t)n<left) continue;
        if (in->data) return 1;
        size_t size=dns_u16(in->header);
        if (size<12 || size>TCP_BUFFER_LIMIT-inputs->bytes || !(in->data=malloc(size))) return -1;
        inputs->bytes+=size;
        in->size=size;
        in->used=0;
    }
}

static int tcp_flush(struct tcp_inputs *inputs,struct tcp_input *in) {
    ssize_t n=send(in->peer.fd,in->data+in->used,in->size-in->used,MSG_DONTWAIT|MSG_NOSIGNAL);
    if (n<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK)) return 0;
    if (n<=0) return -1;
    in->used+=(size_t)n;
    if (in->used<in->size) return 0;
    if (++in->peer.queries>=16 || dns_now_ms()>=in->peer.deadline) return -1;
    inputs->bytes-=in->size;
    free(in->data);
    struct tcp_peer peer=in->peer;
    *in=(struct tcp_input){.peer=peer,.expires=dns_now_ms()+200};
    return 0;
}

static void tcp_dispatch(struct tcp_inputs *inputs,size_t i,struct worker_pool *pool,uint8_t *answer) {
    struct tcp_input *in=&inputs->slots[i];
    if (in->writing) {
        if (tcp_flush(inputs,in)<0) tcp_remove(inputs,i,false);
        return;
    }
    int result=tcp_read_frame(inputs,in);
    if (result<=0) {
        if (result<0) tcp_remove(inputs,i,false);
        return;
    }
    struct dns_job job={.tcp=true,.fd=in->peer.fd,.tcp_queries=in->peer.queries,
        .tcp_deadline=in->peer.deadline,.started=in->started,.query=in->data,.size=in->size};
    job.peer_size=sizeof(job.peer);
    if (getpeername(job.fd,(struct sockaddr *)&job.peer,&job.peer_size)) {
        tcp_remove(inputs,i,false);
        return;
    }
    size_t length=fast_local(pool->root,pool->hosts,&job,answer);
    if (!length) {
        bool accepted=enqueue(pool,job);
        tcp_remove(inputs,i,accepted);
        return;
    }
    /* A blocked local reader must not stall the UDP listener or other clients. */
    size_t size=length+2;
    if (size>TCP_BUFFER_LIMIT-inputs->bytes+in->size) { tcp_remove(inputs,i,false); return; }
    uint8_t *data=realloc(in->data,size);
    if (!data) { tcp_remove(inputs,i,false); return; }
    inputs->bytes=inputs->bytes-in->size+size;
    in->data=data;
    in->size=size;
    in->used=0;
    in->writing=true;
    in->expires=dns_now_ms()+2000;
    dns_put16(data,(uint16_t)length);
    memcpy(data+2,answer,length);
    if (tcp_flush(inputs,in)<0) tcp_remove(inputs,i,false);
}

static void receive_clients(struct worker_pool *pool,struct tcp_inputs *inputs,int udp,int tcp,
                            uint8_t *query,uint8_t *answer) {
    struct pollfd ready[3+TCP_INPUTS]={{udp,POLLIN,0},{tcp,POLLIN,0},{pool->reuse[0],POLLIN,0}};
    for (size_t i=0;i<inputs->count;i++) {
        struct tcp_input *in=&inputs->slots[i];
        ready[3+i]=(struct pollfd){in->peer.fd,in->writing ? POLLOUT : POLLIN,0};
    }
    if (poll(ready,3+inputs->count,100)<0) return;
    uint64_t now=dns_now_ms();
    for (size_t i=inputs->count;i--;) {
        if (now>=inputs->slots[i].expires) tcp_remove(inputs,i,false);
        else if (ready[3+i].revents) tcp_dispatch(inputs,i,pool,answer);
    }
    if (ready[2].revents&POLLIN) {
        struct tcp_peer peer;
        while (recv(pool->reuse[0],&peer,sizeof(peer),0)==sizeof(peer)) tcp_watch(inputs,peer);
    }
    if (ready[1].revents&POLLIN) {
        int fd=accept(tcp,NULL,NULL);
        if (fd>=0) {
            struct timeval timeout={2,0};
            setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&timeout,sizeof(timeout));
            tcp_watch(inputs,(struct tcp_peer){fd,0,now+8000});
        }
    }
    if (ready[0].revents&POLLIN) {
        struct dns_job job={.fd=udp,.peer_size=sizeof(job.peer),.query=query,.started=now};
        ssize_t n=recvfrom(udp,query,DNS_MAX_PACKET,0,(struct sockaddr *)&job.peer,&job.peer_size);
        if (n<12) return;
        job.size=(size_t)n;
        size_t length=fast_local(pool->root,pool->hosts,&job,answer);
        if (length) {
            answer_udp(udp,&job.peer,job.peer_size,query,job.size,answer,length);
            return;
        }
        job.query=malloc(job.size);
        if (!job.query) return;
        memcpy(job.query,query,job.size);
        if (!enqueue(pool,job)) free(job.query);
    }
}


static void publish_probe(struct configuration *c,struct upstream *server,unsigned pool,size_t index) {
    struct configuration *root=shared_config(c);
    struct upstream *target=pool==0 ? &root->upstreams[index] : pool==1 ? &root->fallbacks[index] : &root->gateways[index];
    pthread_mutex_lock(&health_lock);
    record_health(&target->health,&server->health);
    bool report=record_probe(&target->health,&server->health);
    if (!server->health.failed) {
        root->retry_after=0;
        root->recovery_cursor=0;
        root->previous_profile_failure=false;
    }
    select_server(root,pool,index,dns_now_ms());
    pthread_mutex_unlock(&health_lock);
    if (report) log_probe(server,pool==2 ? "gateway" : pool ? "reserve" : "primary",index);
}
/* Refresh one previously served stale question in place of the ordinary
 * scheduled probe. Never send it to another group or to the default pool. */
static void probe_group(struct configuration *config,struct host_table *hosts,
                        struct upstream *server,uint64_t revision,uint8_t *answer) {
    struct configuration *root=shared_config(config);
    uint8_t question[512];
    size_t size=0,length=0;
    unsigned profile=0;
    uint64_t generation=0;
    if (server->public_only) {
        pthread_rwlock_rdlock(&hosts_lock);
        pthread_mutex_lock(&cache_lock);
        generation=root->generation;
        for (unsigned i=1;i<DNS_AI_PROFILE_COUNT;i++) {
            if (!hosts->ai_routes[i] || strcmp(hosts->ai_routes[i],server->url)) continue;
            size=cache_refresh_ai(&root->cache,i,question,cache_now());
            if (size) { profile=i; break; }
        }
        pthread_mutex_unlock(&cache_lock);
        pthread_rwlock_unlock(&hosts_lock);
    }
    if (!size) size=dns_make_question(question,"example.com",1,0);
    int rc=group_server_exchange(config,server,revision,question,size,answer,&length,dns_now_ms()+3000,NULL,false,false);
    /* A transport-only outage with no spare can recover on the existing
     * health probe. A generic lookup must never clear a service verdict. */
    if (server->public_only && !rc && !(answer[3]&15) && dns_u16(answer+6)) {
        pthread_rwlock_rdlock(&hosts_lock);
        pthread_mutex_lock(&cache_lock);
        if (generation==root->generation) {
            for (unsigned i=1;i<DNS_AI_PROFILE_COUNT;i++) {
                if (!hosts->ai_routes[i] || strcmp(hosts->ai_routes[i],server->url) ||
                    (profile && profile!=i)) continue;
                bool spare=false;
                for (unsigned j=0;j<AI_STANDBYS;j++)
                    if (hosts->ai_standby_until[i][j]>time(NULL) &&
                        !ai_blocked(&circuits[i].reserve[j],dns_now_ms())) spare=true;
                if (!spare) {
                    circuits[i].primary=(struct ai_circuit){0};
                    circuits[i].retry_at=0;
                }
            }
        }
        pthread_mutex_unlock(&cache_lock);
        pthread_rwlock_unlock(&hosts_lock);
    }
    if (!profile || (rc && rc!=UPSTREAM_DNS_ERROR)) return;
    if (rc==UPSTREAM_DNS_ERROR && ((answer[3]&15)==5 || temporary_reply(answer,length))) return;
    pthread_mutex_lock(&cache_lock);
    time_t now=cache_now();
    if (generation==root->generation &&
        !cache_get(&root->cache,question,size,answer,&length,now)) {
        cache_forget(&root->cache,question,size);
        if (!rc && cache_store(&root->cache,question,size,answer,length,now,root->max_ttl)>0) {
            cache_set_trace(&root->cache,question,size,"group",server->url);
            cache_mark_ai(&root->cache,question,size,profile);
        }
    }
    pthread_mutex_unlock(&cache_lock);
}
static void *worker_run(void *opaque) {
    struct dns_worker *worker=opaque;
    struct worker_pool *pool=worker->pool;
    struct configuration *config=worker->config,*root=pool->root;
    /* Send the TCP length with its payload. Separate small sends can leave
     * the payload waiting for a delayed ACK on a reused connection. */
    uint8_t *frame=malloc(DNS_MAX_PACKET+2);
    if (!frame) return NULL;
    uint8_t *answer=frame+2;
    uint64_t next_idle_check=dns_now_ms()+250,next_spare_check=0;
    for (;;) {
        pthread_mutex_lock(&pool->mutex);
        size_t selected=0;
        for (;;) {
            uint64_t now=dns_now_ms(),wait=250;
            /* Broadcasts can indefinitely postpone the normal idle wakeup.
             * Only the owning worker frees expired sessions. Keep network
             * maintenance off the busy path and outside the queue lock. */
            if (now>=next_idle_check) {
                pthread_mutex_unlock(&pool->mutex);
                maintain_connections(config, false);
                if (!worker->number) maintain_routes(false);
                next_idle_check=now+250;
                pthread_mutex_lock(&pool->mutex);
                continue;
            }
            wait=next_idle_check-now;
            selected=next_job(pool,worker->number,now,&wait);
            if (selected<pool->count || pool->shutdown) break;
            if (worker->number==3 && !pool->count && pool->active_normal<WORKER_COUNT-1 && !stopping && now>=next_spare_check) {
                pool->active_normal++;
                pthread_mutex_unlock(&pool->mutex);
                prepare_spare(config,pool->hosts,answer);
                next_spare_check=dns_now_ms()+500;
                pthread_mutex_lock(&pool->mutex);
                pool->active_normal--;
                pthread_cond_broadcast(&pool->ready);
                continue;
            }
            struct timespec wake;
            clock_gettime(CLOCK_MONOTONIC,&wake);
            wake.tv_nsec+=(long)wait*1000000;
            if (wake.tv_nsec>=1000000000) { wake.tv_nsec-=1000000000; wake.tv_sec++; }
            int result=pthread_cond_timedwait(&pool->ready,&pool->mutex,&wake);
            if (result==ETIMEDOUT) {
                pthread_mutex_unlock(&pool->mutex);
                maintain_connections(config, true);
                if (!worker->number) maintain_routes(false);
                next_idle_check=dns_now_ms()+250;
                pthread_mutex_lock(&pool->mutex);
            }
        }
        if (pool->shutdown && !pool->count) { pthread_mutex_unlock(&pool->mutex); break; }
        struct dns_job job=pool->jobs[selected];
        pool->bytes-=job.size;
        if (job.priority==JOB_PTR) pool->active_ptr++;
        if (job.priority!=JOB_AI) pool->active_normal++;
        if (job.resume_at) {
            pool->waiting_count--;
            pool->waiting_bytes-=job.size;
            job.resume_at=0;
        }
        pool->count--;
        if (selected<pool->count)
            memmove(&pool->jobs[selected],&pool->jobs[selected+1],(pool->count-selected)*sizeof(job));
        pthread_mutex_unlock(&pool->mutex);
        if (job.probe) {
            struct upstream group;
            struct upstream *server;
            if (job.group_revision) {
                pthread_mutex_lock(&health_lock);
                bool ready=root->group_revision==job.group_revision && job.index<root->group_server_count &&
                           !upstream_init(&group,root->group_servers[job.index].url);
                if (ready) {
                    group.public_only=root->group_servers[job.index].public_only;
                    group.short_idle=group.public_only;
                }
                pthread_mutex_unlock(&health_lock);
                if (!ready) {
                    release_slot(pool,&job,config,NULL,0);
                    continue;
                }
                server=&group;
            } else server=job.pool==0 ? &config->upstreams[job.index] :
                          job.pool==1 ? &config->fallbacks[job.index] : &config->gateways[job.index];
            if (job.group_revision) {
                probe_group(config,pool->hosts,server,job.group_revision,answer);
                if (server->public_only && (server->tls || server->quic)) {
                    struct upstream *warm=malloc(sizeof(*warm));
                    if (warm) {
                        *warm=*server;
                        warm->short_idle=server->health.connect_ms<AI_RECOVERY_CLIENT_MS/2;
                        return_route(warm);
                    } else upstream_free(server);
                } else upstream_free(server);
            } else {
                uint8_t question[512]; size_t size=dns_make_question(question,"example.com",1,0),length=0;
                struct bootstrap_servers boot={config->bootstrap_addresses,config->bootstrap_count};
                upstream_exchange(server,&boot,*config->cafile ? config->cafile : NULL,
                                  question,size,answer,&length,dns_now_ms()+3000);
                publish_probe(config,server,job.pool,job.index);
            }
            release_slot(pool,&job,config,NULL,0);
            continue;
        }
        size_t response_size=0;
        if (!job.started) job.started=dns_now_ms();
        bool logging=atomic_load(&root->telemetry->logging);
        int result=resolve(config,pool->hosts,job.query,job.size,answer,DNS_MAX_PACKET,&response_size,
                           job.started,&job.resume_at,logging,&job.waiting);
        if (result==GROUP_DEFERRED && job.resume_at && enqueue(pool,job)) {
            job.owner=NULL; /* still owned by the queued job */
            release_slot(pool,&job,config,NULL,0);
            continue;
        }
        if (job.waiting) {
            pthread_mutex_lock(&cache_lock);
            flight_release(job.waiting);
            job.waiting=NULL;
            pthread_mutex_unlock(&cache_lock);
        }
        if (result) {
            struct dns_question q;
            if (dns_question(job.query,job.size,&q)) {
                memset(answer,0,12); dns_put16(answer,dns_u16(job.query));
                dns_put16(answer+2,0x8081|(dns_u16(job.query+2)&0x0110));
                response_size=12;
            } else {
                memcpy(answer,job.query,q.end); response_size=q.end;
                unsigned code=dns_validate(job.query,job.size) || (dns_u16(job.query+2)&0xf800) ? 1 : 2;
                dns_put16(answer+2,0x8080|code|(dns_u16(job.query+2)&0x0110)); memset(answer+6,0,6);
            }
        }
        dns_put16(answer+2,dns_u16(answer+2)|0x0080);
        release_slot(pool,&job,config,answer,response_size);
        double elapsed=(double)(dns_now_ms()-job.started);
        if (logging) {
            char peer[64]="";
            getnameinfo((struct sockaddr *)&job.peer,job.peer_size,peer,sizeof(peer),NULL,0,NI_NUMERICHOST);
            struct json_object *event=telemetry_event(job.query,job.size,answer,response_size,
                config->last_path,config->last_rule,config->last_source,config->last_group,
                config->last_upstream,peer,false,elapsed);
            decorate_event(event,config);
            pthread_mutex_lock(&telemetry_lock);
            telemetry_record(root->telemetry,event);
            if (event) json_object_put(event);
            pthread_mutex_unlock(&telemetry_lock);
        } else {
            struct dns_question q;
            if (!dns_question(job.query,job.size,&q)) {
                pthread_mutex_lock(&telemetry_lock);
                telemetry_count_reply(root->telemetry,&q,config->last_path,dns_u16(answer+2)&15,elapsed,config->ai_request);
                pthread_mutex_unlock(&telemetry_lock);
            }
        }
        if (job.tcp) {
            dns_put16(frame,(uint16_t)response_size);
            int failed=socket_io(job.fd,frame,response_size+2,true);
            struct tcp_peer peer={job.fd,job.tcp_queries+1,job.tcp_deadline};
            if (failed || stopping || peer.queries>=16 || dns_now_ms()>=peer.deadline ||
                send(pool->reuse[1],&peer,sizeof(peer),MSG_NOSIGNAL)!=sizeof(peer)) close(job.fd);
        } else answer_udp(job.fd,&job.peer,job.peer_size,job.query,job.size,answer,response_size);
        free(job.query);
    }
    free(frame); return NULL;
}

int core_validate_file(const char *path) {
    struct configuration *c=calloc(1,sizeof(*c));
    if(!c)return -1;
    if(config_read(path,c)){free(c);return -1;}
    struct host_table hosts={0};char error[256];
    int r=hosts_load(c->hosts,&hosts,error,sizeof(error));
    hosts_free(&hosts);config_free(c);free(c);return r;
}
int main(int argc,char **argv) {
    setlocale(LC_CTYPE,"C.UTF-8");
    if(argc>1 && !strcmp(argv[1],"check-config"))return argc==4&&!strcmp(argv[2],"-c")?core_validate_file(argv[3])!=0:2;
    if(argc>1 && !strcmp(argv[1],"dns")){argc--;argv++;}
    else if(argc>1 && argv[1][0]!='-')return manager_main(argc,argv);
    if (argc==2 && !strcmp(argv[1],"-version")) {
        puts("SmartDNS Manager " SMARTDNS_VERSION); return 0;
    }
    if (argc!=3 || strcmp(argv[1],"-c")) {
        fputs("usage: smartdns-core -c CONFIG\n",stderr); return 2;
    }
    struct configuration *config=calloc(1,sizeof(*config));
    struct host_table hosts={0};
    char error[256]={0};
    if (!config || config_read(argv[2],config)) {
        fputs("invalid DNS configuration\n",stderr); free(config); return 1;
    }
    if (transport_init(*config->cafile ? config->cafile : NULL)) {
        fputs("cannot load TLS trust store\n",stderr);
        config_free(config); free(config); transport_cleanup(); return 1;
    }
    if (hosts_load(config->hosts,&hosts,error,sizeof(error))) {
        fprintf(stderr,"HOSTS: %s\n",error);
        config_free(config); free(config); transport_cleanup(); return 1;
    }
    load_ai_routes(config->hosts,&hosts);
    if (update_group_servers(config,&hosts)<0) {
        fputs("cannot allocate group DNS status\n",stderr);
        hosts_free(&hosts); config_free(config); free(config); transport_cleanup(); return 1;
    }
    int udp=listen_address(config->listen,SOCK_DGRAM), tcp=listen_address(config->listen,SOCK_STREAM);
    char control_path[108];
    int control=control_listen(argv[2],control_path);
    uint8_t *query=malloc(DNS_MAX_PACKET), *answer=malloc(DNS_MAX_PACKET);
    if (udp<0 || tcp<0 || control<0 || !query || !answer) {
        fputs("cannot allocate DNS listener\n",stderr);
        if (udp>=0) close(udp);
        if (tcp>=0) close(tcp);
        if (control>=0) { close(control); unlink(control_path); }
        hosts_free(&hosts); config_free(config); free(config); free(query); free(answer);
        transport_cleanup(); return 1;
    }
    struct configuration *inspector=clone_config(config);
    struct worker_pool pool={.reuse={-1,-1}};
    struct tcp_inputs inputs={0};
    if (socketpair(AF_UNIX,SOCK_DGRAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0,pool.reuse)) stopping=1;
    pool.root=config; pool.hosts=&hosts;
    pool.normal_limit=WORKER_COUNT-(hosts.ai_profiles.legacy || hosts.ai_profiles.grok);
    pthread_mutex_init(&pool.mutex,NULL);
    pthread_condattr_t ready_attr;
    pthread_condattr_init(&ready_attr);
    pthread_condattr_setclock(&ready_attr,CLOCK_MONOTONIC);
    pthread_cond_init(&pool.ready,&ready_attr);
    pthread_condattr_destroy(&ready_attr);
    struct dns_worker workers[WORKER_COUNT]={0};
    pthread_attr_t attributes;
    pthread_attr_init(&attributes); pthread_attr_setstacksize(&attributes,256*1024);
    size_t started_workers=0;
    for (size_t i=0;i<WORKER_COUNT;i++) {
        workers[i].pool=&pool; workers[i].config=clone_config(config); workers[i].number=(unsigned)i;
        if (!workers[i].config || pthread_create(&workers[i].thread,&attributes,worker_run,&workers[i])) {
            free_clone(workers[i].config); break;
        }
        started_workers++;
    }
    pthread_attr_destroy(&attributes);
    if (!inspector || started_workers!=WORKER_COUNT) stopping=1;
    struct control_context control_context={control,config,inspector,&hosts};
    pthread_t control_thread;
    bool control_started=false;
    if (!stopping && !pthread_create(&control_thread,NULL,control_run,&control_context)) control_started=true;
    else stopping=1;
    struct sigaction signals={0};
    signals.sa_handler=signal_handler; sigemptyset(&signals.sa_mask);
    sigaction(SIGTERM,&signals,NULL); sigaction(SIGINT,&signals,NULL); sigaction(SIGHUP,&signals,NULL);
    signal(SIGPIPE,SIG_IGN);
    if (control_started)
        fprintf(stderr,"SmartDNS started: PID %ld, %s\n",(long)getpid(),config->listen);
    else
        fprintf(stderr,"SmartDNS startup failed: %zu of 4 DNS workers, no control thread\n",
                started_workers);
    uint64_t next_probe=dns_now_ms()+2000,round_end=next_probe+30000;
    uint64_t next_prune=dns_now_ms()+30000;
    unsigned probe_pool=0; size_t probe_index=0;
    while (!stopping) {
        if (dns_now_ms()>=next_prune) {
            pthread_mutex_lock(&cache_lock);
            cache_prune(&config->cache,cache_now());
            pthread_mutex_unlock(&cache_lock);
            next_prune=dns_now_ms()+30000;
        }
        if (atomic_exchange(&routing,false) && refresh_ai_routes(config,&hosts)<0)
            fputs("AI route update rejected\n",stderr);
        if (atomic_exchange(&reloading,false)) {
            struct host_table replacement={0};
            if (hosts_load(config->hosts,&replacement,error,sizeof(error))) fprintf(stderr,"reload rejected: %s\n",error);
            else {
                load_ai_routes(config->hosts,&replacement);
                int groups_changed=update_group_servers(config,&replacement);
                if (groups_changed<0) {
                    fputs("reload rejected: cannot allocate group DNS status\n",stderr);
                    hosts_free(&replacement);
                    continue;
                }
                pthread_rwlock_wrlock(&hosts_lock);
                struct host_table old=hosts; hosts=replacement;
                pthread_mutex_lock(&cache_lock);
                for (unsigned i=1;i<DNS_AI_PROFILE_COUNT;i++) {
                    if (!old.ai_routes[i] || !hosts.ai_routes[i] || strcmp(old.ai_routes[i],hosts.ai_routes[i]))
                        circuits[i]=(struct ai_runtime){0};
                    else memset(circuits[i].reserve,0,sizeof(circuits[i].reserve));
                    if (ai_failures[i] && (!old.ai_routes[i] || !hosts.ai_routes[i] ||
                        strcmp(old.ai_routes[i], hosts.ai_routes[i]))) {
                        free(ai_failures[i]);
                        ai_failures[i] = NULL;
                    }
                }
                cache_clear(&config->cache); config->generation++;
                pthread_mutex_unlock(&cache_lock);
                pthread_rwlock_unlock(&hosts_lock);
                pthread_mutex_lock(&pool.mutex);
                pool.normal_limit=WORKER_COUNT-(hosts.ai_profiles.legacy || hosts.ai_profiles.grok);
                pthread_cond_broadcast(&pool.ready);
                pthread_mutex_unlock(&pool.mutex);
                hosts_free(&old);
                if (groups_changed) {
                    probe_pool=0; probe_index=0;
                    next_probe=dns_now_ms(); round_end=next_probe+30000;
                }
            }
        }
        if (dns_now_ms()>=next_probe) {
            size_t counts[]={config->gateway_mode && !config->gateway_fallback ? 0 : config->upstream_count,
                             config->gateway_mode && !config->gateway_fallback ? 0 : config->fallback_count,
                             config->gateway_mode ? config->gateway_count : 0,config->group_server_count};
            while (probe_pool<4 && probe_index>=counts[probe_pool]) { probe_pool++; probe_index=0; }
            if (probe_pool<4) {
                struct dns_job job={0}; job.probe=true; job.priority=JOB_PROBE; job.pool=probe_pool; job.index=probe_index++;
                if (probe_pool==3) job.group_revision=config->group_revision;
                enqueue(&pool,job); next_probe=dns_now_ms()+200;
            } else {
                next_probe=round_end; round_end+=30000; probe_pool=0; probe_index=0;
                if (next_probe<dns_now_ms()) next_probe=dns_now_ms()+200;
            }
        }
        receive_clients(&pool,&inputs,udp,tcp,query,answer);
    }
    while (inputs.count) tcp_remove(&inputs,inputs.count-1,false);
    int terminating_signal=atomic_load(&stop_signal);
    if (terminating_signal)
        fprintf(stderr,"SmartDNS stopping: signal %d\n",terminating_signal);
    pthread_mutex_lock(&pool.mutex);
    pool.shutdown=true;
    while (pool.count) {
        struct dns_job *job=&pool.jobs[--pool.count];
        pthread_mutex_lock(&cache_lock);
        flight_release(job->waiting);
        flight_finish(job->owner,NULL,0,"upstream","","");
        pthread_mutex_unlock(&cache_lock);
        free(job->query);
        if (job->tcp) close(job->fd);
    }
    pthread_cond_broadcast(&pool.ready); pthread_mutex_unlock(&pool.mutex);
    for (size_t i=0;i<started_workers;i++) {
        pthread_join(workers[i].thread,NULL); free_clone(workers[i].config);
    }
    if (pool.reuse[0]>=0) {
        struct tcp_peer peer;
        while (recv(pool.reuse[0],&peer,sizeof(peer),0)==sizeof(peer)) close(peer.fd);
        close(pool.reuse[0]); close(pool.reuse[1]);
    }
    if (control_started) pthread_join(control_thread,NULL);
    maintain_routes(true);
    for (unsigned i=1;i<DNS_AI_PROFILE_COUNT;i++) free(ai_failures[i]);
    pthread_mutex_destroy(&pool.mutex); pthread_cond_destroy(&pool.ready);
    free_clone(inspector);
    close(udp); close(tcp); close(control); unlink(control_path); free(query); free(answer);
    hosts_free(&hosts); config_free(config); free(config);
    transport_cleanup();
    return started_workers==WORKER_COUNT && control_started ? 0 : 1;
}
