/* SPDX-License-Identifier: MIT */
#include "dns_internal.h"

_Atomic bool stopping, reloading, routing;
pthread_rwlock_t hosts_lock=PTHREAD_RWLOCK_INITIALIZER;
pthread_mutex_t cache_lock=PTHREAD_MUTEX_INITIALIZER;
/* Guarded by cache_lock; allocated only after errors on an applied AI route. */
struct ai_failures *ai_failures[DNS_AI_PROFILE_COUNT];
struct ai_runtime circuits[DNS_AI_PROFILE_COUNT];
struct ai_stats ai_stats[DNS_AI_PROFILE_COUNT];
pthread_mutex_t telemetry_lock=PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t health_lock=PTHREAD_MUTEX_INITIALIZER;
static _Atomic int stop_signal;
static void signal_handler(int signal) {
    if (signal == SIGHUP) reloading = 1;
    else {
        stop_signal=signal;
        stopping=1;
    }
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
        /* Optional receive timestamps; older kernels may omit the ancillary data. */
        setsockopt(fd,SOL_SOCKET,SO_TIMESTAMPNS,&enabled,sizeof(enabled));
        setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&enabled,sizeof(enabled));
        if (bind(fd,addr->ai_addr,addr->ai_addrlen) ||
            (type==SOCK_STREAM && listen(fd,16))) { close(fd); fd=-1; }
    }
    freeaddrinfo(addr); return fd;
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
    pool.reserve_ai=dns_ai_profiles_any(hosts.ai_profiles);
    pool.normal_limit=WORKER_COUNT-pool.reserve_ai;
    pthread_mutex_init(&pool.mutex,NULL);
    pthread_condattr_t ready_attr;
    pthread_condattr_init(&ready_attr);
    pthread_condattr_setclock(&ready_attr,CLOCK_MONOTONIC);
    pthread_cond_init(&pool.ready,&ready_attr);
    pthread_condattr_destroy(&ready_attr);
    struct dns_worker workers[WORKER_MAX]={0};
    pool.workers=workers;
    /* Never clone a live configuration while workers update its health/cache. */
    pool.seed=clone_config(config);
    size_t started_workers=0;
    while (started_workers<WORKER_COUNT && !pool_start(&pool,(unsigned)started_workers))
        started_workers++;
    pool.live=pool.peak=(unsigned)started_workers;
    if (!inspector || started_workers!=WORKER_COUNT) stopping=1;
    struct control_context control_context={&pool,control,config,inspector,&hosts};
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
    bool check_network=!getenv("SDM_NO_NETWORK_PROBES");
    struct sockaddr_in targets[3]={{.sin_family=AF_INET,.sin_port=htons(443)},
                                   {.sin_family=AF_INET,.sin_port=htons(443)}};
    inet_pton(AF_INET,"1.1.1.1",&targets[0].sin_addr);
    inet_pton(AF_INET,"8.8.8.8",&targets[1].sin_addr);
    targets[2]=targets[0];
    targets[2].sin_port=htons(53);
    while (!stopping) {
        if (check_network) network_tick(config->gateway_mode ? NULL : targets);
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
                pthread_rwlock_wrlock(&hosts_lock);
                int groups_changed=update_group_servers(config,&replacement);
                if (groups_changed<0) {
                    pthread_rwlock_unlock(&hosts_lock);
                    fputs("reload rejected: invalid group DNS configuration or out of memory\n",stderr);
                    hosts_free(&replacement);
                    continue;
                }
                struct host_table old=hosts; hosts=replacement;
                pthread_mutex_lock(&cache_lock);
                for (unsigned i=1;i<DNS_AI_PROFILE_COUNT;i++) {
                    if (!old.ai_routes[i] || !hosts.ai_routes[i] || strcmp(old.ai_routes[i],hosts.ai_routes[i])) {
                        circuits[i]=(struct ai_runtime){0};
                        ai_stats[i].quality=(struct ai_quality){0};
                        free(ai_failures[i]);
                        ai_failures[i] = NULL;
                    } else memset(circuits[i].reserve,0,sizeof(circuits[i].reserve));
                }
                cache_clear(&config->cache); config->generation++;
                pthread_mutex_unlock(&cache_lock);
                pthread_rwlock_unlock(&hosts_lock);
                pthread_mutex_lock(&pool.mutex);
                pool.reserve_ai=dns_ai_profiles_any(hosts.ai_profiles);
                pool.normal_limit=pool.live-pool.reserve_ai;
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
                if (probe_pool==3) {
                    if (config->group_servers[job.index].default_probe) continue;
                    job.group_revision=config->group_revision;
                }
                enqueue(&pool,job); next_probe=dns_now_ms()+200;
            } else {
                next_probe=round_end; round_end+=30000; probe_pool=0; probe_index=0;
                if (next_probe<dns_now_ms()) next_probe=dns_now_ms()+200;
            }
        }
        receive_clients(&pool,&inputs,udp,tcp,query,answer);
    }
    network_tick(NULL);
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
    for (size_t i=0;i<pool.live;i++) {
        pthread_join(workers[i].thread,NULL); free_clone(workers[i].config);
    }
    free_clone(pool.seed);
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
