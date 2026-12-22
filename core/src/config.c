/* SPDX-License-Identifier: MIT */
#include "dns_internal.h"

#include "default_upstreams.h"
/* A literal local DNS is explicitly configured, even before its first
 * background sample (including immediately after a named profile reload). */
void profile_local_literal(struct upstream_health *health,const char *host) {
    uint8_t bytes[16];
    if ((inet_pton(AF_INET,host,bytes)==1 || inet_pton(AF_INET6,host,bytes)==1) &&
        !dns_public_address(host)) {
        health->dnssec=DNSSEC_LOCAL;
        health->dnssec_until=UINT64_MAX;
    }
}

void free_group_servers(struct group_health *list, size_t count) {
    for (size_t i=0;i<count;i++) {
        free(list[i].url);
        free(list[i].key);
    }
    free(list);
}
void free_named_profiles(struct named_profile *p) {
    while (p) {
        struct named_profile *next=p->next;
        free(p->pool[0].samples);
        free(p->pool[1].samples);
        free(p);
        p=next;
    }
}
void config_free(struct configuration *c) {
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
    free_named_profiles(c->profiles);
    free(c->upstreams); free(c->fallbacks); free(c->gateways);
}
int copy_value(char *to, size_t capacity, const char *from) {
    if (!*from || strlen(from) >= capacity) return -1;
    strcpy(to, from); return 0;
}
int config_read(const char *path, struct configuration *c) {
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
            if (!gateway) profile_local_literal(&(*servers)[*count].health,(*servers)[*count].host);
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
            /* Older installations contain min_ttl. Never extend authoritative TTLs. */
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
            struct json_object *capacity=json_object_object_get(saved,"query_log_capacity");
            if (json_object_is_type(capacity,json_type_int) && json_object_get_int64(capacity)==8192) telemetry_resize(c->telemetry,4096);
            else if (telemetry_valid_capacity(capacity)) telemetry_resize(c->telemetry,json_object_get_int(capacity));
            if (saved) json_object_put(saved);
        }
    }
done:
    free(line); fclose(file);
    if (result) config_free(c);
    return result;
}

struct configuration *clone_config(struct configuration *root) {
    struct configuration *copy=malloc(sizeof(*copy));
    if (!copy) return NULL;
    memcpy(copy,root,sizeof(*copy)); copy->shared=root; copy->attempts=NULL;
    copy->route_server = NULL;
    copy->group_servers=NULL; copy->group_server_count=0; copy->profiles=NULL;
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
void free_clone(struct configuration *copy) {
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
int core_validate_file(const char *path) {
    struct configuration *c=calloc(1,sizeof(*c));
    if(!c)return -1;
    if(config_read(path,c)){free(c);return -1;}
    struct host_table hosts={0};char error[256];
    int r=hosts_load(c->hosts,&hosts,error,sizeof(error));
    hosts_free(&hosts);config_free(c);free(c);return r;
}
