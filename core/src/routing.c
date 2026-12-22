/* SPDX-License-Identifier: MIT */
#include "dns_internal.h"

struct group_health *find_group_server(struct group_health *list,size_t count,const char *key) {
    for (size_t i=0;i<count;i++) if (!strcmp(list[i].key,key)) return &list[i];
    return NULL;
}
J *read_ai_state(const char *hosts_path) {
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
void apply_ai_state(struct host_table *hosts, J *state, bool load_routes) {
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
                    (was_down || verified>hosts->ai_verified[i]) &&
                    !ai_unstable(&live->recent,dns_now_ms()) &&
                    !ai_slow_transport(&live->recent,dns_now_ms())) {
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
void load_ai_routes(const char *hosts_path, struct host_table *hosts) {
    if (!(dns_ai_profiles_any(hosts->ai_profiles))) return;
    J *state = read_ai_state(hosts_path);
    apply_ai_state(hosts, state, true);
    if (state) json_object_put(state);
}
/* Reconcile with the applied snapshot. Keep counters for endpoints that survive reload. */
/* A profile owns ordering, never connections. All its groups share endpoint
 * indices, including addresses used by other profiles. */
static int register_group_server(struct group_health **list,size_t *count,size_t *capacity,
                                 const char *url,bool ai,bool named) {
    struct upstream parsed;
    if (upstream_init(&parsed,url)) return -1;
    char key[2048];
    upstream_key(&parsed,key);
    struct group_health *entry=find_group_server(*list,*count,key);
    if (!entry) {
        if (*count==*capacity) {
            size_t n=*capacity ? *capacity*2 : 8;
            struct group_health *tmp=realloc(*list,n*sizeof(*tmp));
            if (!tmp) return -1;
            *capacity=n; *list=tmp;
        }
        entry=&(*list)[(*count)++];
        *entry=(struct group_health){.url=strdup(url),.key=strdup(key)};
        if (!entry->key || !entry->url) return -1;
    }
    entry->public_only|=ai;
    entry->named|=named;
    if (named && !entry->public_only) profile_local_literal(&entry->status,parsed.host);
    return (int)(entry-*list);
}

struct named_profile *named_find(struct named_profile *p,const char *id) {
    for (;p;p=p->next) if (!strcmp(p->id,id)) return p;
    return NULL;
}
static int read_named_profile(const struct host_meta *meta,struct named_profile **profiles,
                              struct group_health **list,size_t *count,size_t *capacity) {
    if (!m_id(meta->name) || named_find(*profiles,meta->name)) return -1;
    struct named_profile *p=calloc(1,sizeof(*p));
    if (!p) return -1;
    strcpy(p->id,meta->name);
    p->next=*profiles; *profiles=p;
    char *text=strdup(meta->value),*state=NULL;
    if (!text) return -1;
    char *mode=strtok_r(text," \t",&state),*n=strtok_r(NULL," \t",&state),*end;
    int result=-1;
    if (!mode || (strcmp(mode,"fastest") && strcmp(mode,"ordered")) || !n) goto done;
    unsigned long primary=strtoul(n,&end,10);
    if (*end || primary<1 || primary>64) goto done;
    for (char *url=strtok_r(NULL," \t",&state);url;url=strtok_r(NULL," \t",&state)) {
        struct named_pool *pool=&p->pool[p->pool[0].count>=primary];
        if (pool->count>=64) goto done;
        int idx=register_group_server(list,count,capacity,url,false,true);
        if (idx<0) goto done;
        pool->index[pool->count++]=(size_t)idx;
    }
    if (p->pool[0].count!=primary) goto done;
    if (!strcmp(mode,"fastest")) for (unsigned j=0;j<2;j++) {
        struct named_pool *pool=&p->pool[j];
        if (pool->count>1 && !(pool->samples=calloc(pool->count,sizeof(*pool->samples)))) goto done;
    }
    result=0;
done:
    free(text);
    return result;
}

/* health_lock protects all choices. A measurement is shared, but switching
 * thresholds are evaluated against each pool's own preferred server. */
void named_sample(struct configuration *root,size_t index,bool probe) {
    struct upstream_health *status=&root->group_servers[index].status;
    for (struct named_profile *p=root->profiles;p;p=p->next) {
        for (unsigned j=0;j<2;j++) {
            struct named_pool *pool=&p->pool[j];
            if (!pool->samples) continue;
            struct upstream_health *samples[64];
            size_t match=SIZE_MAX;
            for (size_t i=0;i<pool->count;i++) {
                samples[i]=&pool->samples[i];
                samples[i]->failed=root->group_servers[pool->index[i]].status.failed;
                if (pool->index[i]==index) match=i;
            }
            if (match==SIZE_MAX) continue;
            samples[match]->latency_ms=status->latency_ms;
            upstream_select_health(&pool->choice,samples,pool->count,probe ? match : SIZE_MAX,dns_now_ms());
        }
    }
}

int update_group_servers(struct configuration *c,const struct host_table *hosts) {
    struct group_health *next=NULL;
    struct named_profile *profiles=NULL;
    size_t count=0,capacity=0,profile_count=0;
    if (hosts->has_group_routes) {
        for (size_t i=0;i<hosts->meta_count;i++) {
            const struct host_meta *meta=&hosts->meta[i];
            if (meta->kind=='p') {
                if (++profile_count>64 || read_named_profile(meta,&profiles,&next,&count,&capacity)) goto failed;
                continue;
            }
            const char *url = meta->kind == 'u' ? meta->value :
                              meta->kind == 'a' ? hosts->ai_routes[dns_ai_profile(meta->value)] : NULL;
            if (url && register_group_server(&next,&count,&capacity,url,meta->kind=='a',false)<0) goto failed;
        }
        for (size_t i=0;i<hosts->meta_count;i++)
            if (hosts->meta[i].kind=='r' && !named_find(profiles,hosts->meta[i].value)) goto failed;
    }
    pthread_mutex_lock(&health_lock);
    bool changed=count!=c->group_server_count;
    for (struct named_profile *p=profiles;p;p=p->next) {
        struct named_profile *old=named_find(c->profiles,p->id);
        if (!old || !next || !c->group_servers) continue;
        for (unsigned j=0;j<2;j++) {
            struct named_pool *pool=&p->pool[j],*prev=&old->pool[j];
            if (!pool->samples || !prev->samples || pool->count!=prev->count) continue;
            size_t k=0;
            while (k<pool->count && !strcmp(next[pool->index[k]].key,c->group_servers[prev->index[k]].key)) k++;
            if (k==pool->count) {
                pool->choice=prev->choice;
                memcpy(pool->samples,prev->samples,k*sizeof(*pool->samples));
            }
        }
    }
    free_named_profiles(c->profiles);
    c->profiles=profiles;
    for (size_t i=0;i<count;i++) {
        if (next[i].named && !next[i].public_only && (!c->gateway_mode || c->gateway_fallback)) {
            for (size_t j=0;j<c->upstream_count;j++)
                if (!strcmp(next[i].url,c->upstreams[j].url)) next[i].default_probe=true;
            for (size_t j=0;j<c->fallback_count;j++)
                if (!strcmp(next[i].url,c->fallbacks[j].url)) next[i].default_probe=true;
        }
        struct group_health *previous=find_group_server(c->group_servers,c->group_server_count,next[i].key);
        if (previous) {
            next[i].status=previous->status;
            next[i].instance=previous->instance;
            next[i].retry_after=previous->retry_after;
            next[i].wait_on_timeout=previous->wait_on_timeout;
        } else next[i].instance=++c->next_group_instance;
        if (!changed && (!c->group_servers || strcmp(c->group_servers[i].url,next[i].url) ||
                         c->group_servers[i].public_only != next[i].public_only ||
                         c->group_servers[i].named != next[i].named)) changed=true;
    }
    free_group_servers(c->group_servers,c->group_server_count);
    c->group_servers=next;
    c->group_server_count=count;
    if (changed) c->group_revision++;
    pthread_mutex_unlock(&health_lock);
    return changed;
failed:
    free_named_profiles(profiles);
    free_group_servers(next,count);
    return -1;
}

/* Only the main loop publishes group servers. Borrow immutable HOSTS metadata,
 * stage replacement URLs, then invalidate only the owners that changed. */
int refresh_ai_routes(struct configuration *c,struct host_table *hosts) {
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
        ai_stats[i].quality=(struct ai_quality){0};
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
