/* SPDX-License-Identifier: MIT */
#include "dns_internal.h"

int socket_io(int fd,uint8_t *data,size_t length,bool write) {
    while (length) {
        ssize_t n=write ? send(fd,data,length,MSG_NOSIGNAL) : recv(fd,data,length,0);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) return -1;
        data+=n; length-=(size_t)n;
    }
    return 0;
}

int control_listen(const char *config, char path[108]) {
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
/* Control requests are serialized by the core IPC loop. */
static struct { uint64_t count,wait_us,hold_us; } journal_locks[3];

static struct journal_view *pin_journal(struct telemetry *t,int kind,size_t offset,size_t limit) {
    uint64_t before=clock_us(CLOCK_MONOTONIC);
    pthread_mutex_lock(&telemetry_lock);
    uint64_t acquired=clock_us(CLOCK_MONOTONIC);
    struct journal_view *v=telemetry_pin(t,offset,limit);
    uint64_t held=clock_us(CLOCK_MONOTONIC)-acquired;
    pthread_mutex_unlock(&telemetry_lock);
    journal_locks[kind].count++;
    if (held>journal_locks[kind].hold_us) journal_locks[kind].hold_us=held;
    if (acquired-before>journal_locks[kind].wait_us) journal_locks[kind].wait_us=acquired-before;
    return v;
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
static struct json_object *append_server_health(struct json_object *servers,const char *url,const char *pool,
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
    enum dnssec_status dnssec=upstream_dnssec_status(health,dns_now_ms());
    if (dnssec!=DNSSEC_UNKNOWN || health->dnssec_retry)
        json_string(server,"dnssec",dnssec==DNSSEC_VALIDATING ? "validating" :
                    dnssec==DNSSEC_REJECTED ? "rejected" : dnssec==DNSSEC_LOCAL ? "local" : "unknown");
    if (health->probe_http_version)
        json_string(server,"probe_http_version",health->probe_http_version==2 ? "HTTP/2" : "HTTP/1.1");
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
    return server;
}
static void add_upstreams(struct json_object *result,struct configuration *c) {
    struct json_object *servers=json_object_new_array();
    json_object_object_add(result,"upstreams",servers);
    struct server_sample {
        struct upstream_health health;
        const char *url,*pool,*preferred;
        char *group_url;
        bool gateway;
    };
    pthread_mutex_lock(&health_lock);
    size_t capacity=c->upstream_count+c->fallback_count+c->gateway_count+c->group_server_count;
    struct server_sample *samples=calloc(capacity,sizeof(*samples));
    size_t used=0;
    bool ok=samples || !capacity;
    for (unsigned pool=0;ok && pool<3;pool++) {
        if (pool<2 && c->gateway_mode && !c->gateway_fallback) continue;
        struct upstream *list=pool==2 ? c->gateways : pool ? c->fallbacks : c->upstreams;
        size_t count=pool==2 ? (c->gateway_mode ? c->gateway_count : 0) : pool ? c->fallback_count : c->upstream_count;
        for (size_t i=0;i<count;i++) {
            struct server_sample *sample=&samples[used++];
            sample->url=list[i].url;
            sample->health=list[i].health;
            sample->pool=pool==1 ? "reserve" : "primary";
            sample->gateway=pool==2;
            if (pool_prefers_fast(c,pool) && i==c->choices[pool].index && !list[i].health.failed)
                sample->preferred=c->choices[pool].reason ? c->choices[pool].reason : "order";
        }
    }
    /* A group reload can replace its URL strings after we release the lock. */
    for (size_t i=0;ok && i<c->group_server_count;i++) {
        struct server_sample *sample=&samples[used++];
        sample->group_url=strdup(c->group_servers[i].url);
        sample->url=sample->group_url;
        sample->health=c->group_servers[i].status;
        sample->pool="group";
        ok=sample->url!=NULL;
    }
    pthread_mutex_unlock(&health_lock);
    if (!ok) json_string(result,"error","Insufficient memory for server status");
    for (size_t i=0;i<used;i++) {
        struct server_sample *sample=&samples[i];
        if (ok) {
            struct json_object *row=append_server_health(servers,sample->url,sample->pool,&sample->health);
            if (sample->gateway) json_object_object_add(row,"gateway",json_object_new_boolean(true));
            if (sample->preferred) json_string(row,"preferred_reason",sample->preferred);
        }
        free(sample->group_url);
    }
    free(samples);
}
static void handle_control(struct worker_pool *pool,int listener,struct configuration *c,struct configuration *inspector,struct host_table *hosts) {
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
    char *journal_body=NULL;
    bool journal_export=!strcmp(method,"GET") && !strcmp(target,"/journal");
    if (!strcmp(method,"GET") && !strcmp(target,"/watchdog")) {
        result=json_object_new_object();
        pthread_mutex_lock(&health_lock);
        const char *state=watchdog_state(c,dns_now_ms());
        pthread_mutex_unlock(&health_lock);
        json_string(result,"state",state);
        json_object_object_add(result,"stock_allowed",json_object_new_boolean(!c->gateway_mode || c->gateway_fallback));
    } else if (journal_export) {
        struct journal_view *v=pin_journal(c->telemetry,2,0,SIZE_MAX);
        if (v) journal_body=telemetry_export_view(v);
        telemetry_unpin(v);
    } else if (!strcmp(method,"GET") && (!strncmp(target,"/journal-page?",14) || !strncmp(target,"/runtime?",9) || !strcmp(target,"/runtime") ||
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
        if (!strncmp(target,"/journal-page?",14)) {
            bool filtered=*search || *path;
            struct journal_view *v=pin_journal(c->telemetry,filtered ? 1 : 0,
                                               filtered ? 0 : (size_t)skip,filtered ? SIZE_MAX : (size_t)count);
            if (v) journal_body=telemetry_journal_page(v,count,skip,search,path);
            telemetry_unpin(v);
        } else {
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
            J *locks=json_object_new_object();
            const char *names[]={"page","search","export"};
            for (int i=0;i<3;i++) {
                J *row=json_object_new_object();
                json_number(row,"count",journal_locks[i].count);
                json_number(row,"max_wait_us",journal_locks[i].wait_us);
                json_number(row,"max_hold_us",journal_locks[i].hold_us);
                json_object_object_add(locks,names[i],row);
            }
            json_object_object_add(result,"journal_locks",locks);
            pool_snapshot(pool,result);
            network_snapshot(result);
            add_upstreams(result,c);
        }
    } else if (!strcmp(method,"GET") && !strcmp(target,"/upstreams")) {
        result=json_object_new_object();
        add_upstreams(result,c);
    } else if (!strcmp(method,"GET") && !strcmp(target,"/ai-profiles")) {
        result=json_object_new_object();
        pthread_rwlock_rdlock(&hosts_lock);
        struct dns_ai_profiles profiles = hosts->ai_profiles;
        json_number(result,"profiles",profiles.legacy);
        json_number(result,"profiles_grok",profiles.grok);
        json_number(result,"profiles_openrouter",profiles.openrouter);
        json_number(result,"profiles_mixed",profiles.mixed);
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
            struct ai_interval clients=ai_client_totals(&s->quality,now);
            json_number(stats,"client_exchanges",clients.exchanges);
            json_number(stats,"client_timeouts",clients.timeouts);
            json_number(stats,"transport",s->transport);
            json_number(stats,"timeouts",s->timeouts);
            json_number(stats,"refused",s->refused);
            json_number(stats,"servfail",s->servfail);
            json_number(stats,"protected_dns",s->protected_dns);
            json_number(stats,"service",s->service);
            json_number(stats,"standby",s->standby);
            json_number(stats,"stale",s->stale);
            json_number(stats,"exhausted",s->exhausted);
            json_number(stats,"skipped",s->skipped);
            json_number(stats,"queue_expired",s->queue_expired);
            bool slow=ai_slow_transport(&circuits[i].recent,now);
            m_flag(stats,"slow_transport",slow);
            m_flag(stats,"unstable",slow || ai_unstable(&circuits[i].recent,now) ||
                   ai_blocked(&circuits[i].primary,now));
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
                        dns_now_ms(),0,NULL,true,NULL)) {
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
            struct json_object *enabled=NULL,*capacity=NULL;
            bool set_enabled=json_object_object_get_ex(payload,"enabled",&enabled);
            bool resize=json_object_object_get_ex(payload,"capacity",&capacity);
            if ((set_enabled && !json_object_is_type(enabled,json_type_boolean)) ||
                (resize && !telemetry_valid_capacity(capacity))) status=400;
            else if (resize && !telemetry_resize(c->telemetry,json_object_get_int(capacity))) status=500;
            else if (set_enabled) c->telemetry->logging=json_object_get_boolean(enabled);
            if (status==200 && json_object_get_boolean(json_object_object_get(payload,"clear")))
                telemetry_clear(c->telemetry);
        }
        pthread_mutex_unlock(&telemetry_lock);
        if (payload) json_object_put(payload);
        result=json_object_new_object();
        json_object_object_add(result,"ok",json_object_new_boolean(status==200));
    } else { status=404; result=json_object_new_object(); json_string(result,"error","unsupported endpoint"); }
    if (!result && !journal_body) { close(fd); return; }
    const char *text=journal_body ? journal_body : json_object_to_json_string_ext(result,JSON_C_TO_STRING_PLAIN);
    char header[256];
    int n=snprintf(header,sizeof(header),"HTTP/1.1 %d %s\r\nContent-Type: application/json\r\n"
        "Cache-Control: no-store\r\nConnection: close\r\nContent-Length: %zu\r\n\r\n",
        status,status==200 ? "OK" : "Error",strlen(text));
    if (n>0 && n<(int)sizeof(header) && !socket_io(fd,(uint8_t *)header,(size_t)n,true))
        socket_io(fd,(uint8_t *)text,strlen(text),true);
    free(journal_body);
    json_object_put(result);
    close(fd);
}

void *control_run(void *opaque) {
    struct control_context *context=opaque;
    while (!stopping) {
        maintain_connections(context->inspector, true);
        struct pollfd ready={context->listener,POLLIN,0};
        if (poll(&ready,1,100)>0 && (ready.revents&POLLIN))
            handle_control(context->pool,context->listener,context->config,context->inspector,context->hosts);
    }
    return NULL;
}
