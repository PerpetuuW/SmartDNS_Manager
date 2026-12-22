/* SPDX-License-Identifier: MIT */
#include "telemetry.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

bool ai_recent_failures(const struct ai_failures *f, uint64_t now) {
    return f && f->times[0] && f->times[2] - f->times[0] <= 60000 &&
           now - f->times[2] <= 60000;
}

void ai_note_reply(struct ai_failures **slot, const struct dns_question *q, int rcode, uint64_t now) {
    if (q->class_id != 1 || (q->type != 1 && q->type != 28 && q->type != 64 && q->type != 65))
        return;
    struct ai_failures *f = *slot;
    if (rcode != -1 && rcode != 2 && rcode != 5) {
        if (f && (now - f->times[2] > 60000 ||
                  (q->type == f->type && !strcmp(q->name, f->name)))) {
            free(f);
            *slot = NULL;
        }
        return;
    }
    if (strpbrk(q->name, "*:/") || !*q->name) return;
    if (!f && !(f = *slot = calloc(1, sizeof(*f)))) return;
    /* Only escalate a specific sample after repeated failures of that
     * question. Profile-wide transport failures have their own wake signal. */
    if (q->type!=f->type || strcmp(q->name,f->name))
        memset(f->times,0,sizeof(f->times));
    f->times[0] = f->times[1];
    f->times[1] = f->times[2];
    f->times[2] = now;
    snprintf(f->name, sizeof(f->name), "%s", q->name);
    f->type = q->type;
}

void json_string(struct json_object *o, const char *key, const char *value) {
    json_object_object_add(o,key,json_object_new_string(value ? value : ""));
}
void json_number(struct json_object *o, const char *key, int64_t value) {
    json_object_object_add(o,key,json_object_new_int64(value));
}
void json_timestamp(struct json_object *o, const char *key, time_t value) {
    if (!value) { json_string(o,key,"0001-01-01T00:00:00Z"); return; }
    struct tm tm;
    char text[32];
    if (!gmtime_r(&value,&tm) || !strftime(text,sizeof(text),"%Y-%m-%dT%H:%M:%SZ",&tm)) text[0]=0;
    json_string(o,key,text);
}
void telemetry_init(struct telemetry *t) {
    memset(t,0,sizeof(*t)); t->started=time(NULL);
    t->capacity=DNS_JOURNAL_CAPACITY;
    atomic_init(&t->logging,false);
}
struct journal_entry {
    const char *path, *search, *wire;
    size_t wire_size;
    atomic_uint refs;
    bool diagnostic;
    char domain[];
};
static void release_entry(struct journal_entry *e) {
    if (e && atomic_fetch_sub_explicit(&e->refs,1,memory_order_acq_rel)==1) free(e);
}

void telemetry_clear(struct telemetry *t) {
    if (t->events)
        for (size_t i=0;i<t->capacity;i++) release_entry(t->events[i]);
    free(t->events);
    t->events=NULL;
    t->next=t->used=0;
}
bool telemetry_valid_capacity(struct json_object *value) {
    if (!json_object_is_type(value,json_type_int)) return false;
    int64_t n=json_object_get_int64(value);
    return n==1024 || n==2048 || n==4096;
}

/* Called under the journal lock, or before workers start. Move only pointers. */
bool telemetry_resize(struct telemetry *t,size_t capacity) {
    if (t->capacity==capacity) return true;
    if (t->events) {
        struct journal_entry **slots=calloc(capacity,sizeof(*slots));
        if (!slots) return false;
        size_t keep=t->used<capacity ? t->used : capacity;
        size_t first=(t->next+t->capacity-keep)%t->capacity;
        for (size_t i=0;i<keep;i++) {
            size_t pos=(first+i)%t->capacity;
            slots[i]=t->events[pos];
            t->events[pos]=NULL;
        }
        telemetry_clear(t);
        t->events=slots;
        t->used=keep;
        t->next=keep%capacity;
    }
    t->capacity=capacity;
    return true;
}
static const char *path_names[]={"hosts","cache","upstream","fallback","gateway","gateway_fallback","ntp","group","private_ptr","truncated_query"};
static const char *type_names[]={"A","AAAA","PTR","HTTPS","SVCB","MX","CNAME","NS","SOA",
    "TXT","SRV","DS","DNSKEY","RRSIG","CAA","ANY","OPT","OTHER"};
static const uint16_t type_numbers[]={1,28,12,65,64,15,5,2,6,16,33,43,48,46,257,255,41};
static const char *type_name(uint16_t type) {
    for (size_t i=0;i<sizeof(type_numbers)/sizeof(type_numbers[0]);i++)
        if (type_numbers[i]==type) return type_names[i];
    return "OTHER";
}
static const char *const reply_names[]={"NOERROR","FORMERR","SERVFAIL","NXDOMAIN","NOTIMP","REFUSED","OTHER"};

struct json_object *telemetry_event(const uint8_t *query,size_t query_size,
    const uint8_t *answer,size_t size,const char *path,const char *rule,
    const char *source,const char *group,const char *upstream,
    const char *peer,bool diagnostic,double milliseconds) {
    struct dns_question q;
    if (dns_question(query,query_size,&q)) return NULL;
    struct json_object *event=json_object_new_object();
    if (!event) return NULL;
    json_timestamp(event,"time",time(NULL));
    json_string(event,"domain",q.name); json_string(event,"type",type_name(q.type));
    json_string(event,"path",path); json_string(event,"rule",rule);
    json_string(event,"source",source); json_string(event,"group",group);
    json_string(event,"upstream",upstream); json_string(event,"peer",peer);
    json_object_object_add(event,"diagnostic",json_object_new_boolean(diagnostic));
    json_object_object_add(event,"milliseconds",json_object_new_double(milliseconds));
    unsigned code=size>=12 ? dns_u16(answer+2)&15 : 2;
    unsigned ede=(query[3]&16) ? 0 : dns_validation_ede(answer,size);
    if (ede) json_number(event,"dnssec_ede",ede);
    if (!(query[2]&1) || code==1 || code==2 || code==5)
        json_object_object_add(event,"rd",json_object_new_boolean((query[2]&1)!=0));
    if (q.type==12 && code==2) {
        /* Retain the proxy's request shape, never EDNS option payloads. */
        json_number(event,"ptr_flags",dns_u16(query+2));
        if (dns_u16(query+10) && query_size>=q.end+11 && !query[q.end] && dns_u16(query+q.end+1)==41) {
            json_number(event,"ptr_edns_flags",dns_u16(query+q.end+7));
            json_number(event,"ptr_options_bytes",dns_u16(query+q.end+9));
            size_t pos=q.end+11;
            char codes[64]="";
            size_t used=0;
            while (query_size-pos>=4 && sizeof(codes)-used>=7) {
                unsigned code=dns_u16(query+pos),len=dns_u16(query+pos+2);
                if (len>query_size-pos-4) break;
                used+=(size_t)snprintf(codes+used,sizeof(codes)-used,"%s%u",used?",":"",code);
                pos+=4+len;
            }
            if (used) json_string(event,"ptr_option_codes",codes);
        }
    }
    json_string(event,"rcode",reply_names[code<6 ? code : 6]);
    struct json_object *answers=json_object_new_array();
    json_object_object_add(event,"answers",answers);
    struct dns_question reply;
    if (size<12 || dns_question(answer,size,&reply)) return event;
    size_t pos=reply.end;
    for (unsigned i=0;i<dns_u16(answer+6) && json_object_array_length(answers)<16;i++) {
        char name[DNS_MAX_NAME],ip[INET6_ADDRSTRLEN];
        if (dns_name(answer,size,&pos,name) || pos+10>size) break;
        unsigned type=dns_u16(answer+pos),length=dns_u16(answer+pos+8);
        pos+=10;
        if (pos+length>size) break;
        if ((type==1 && length==4) || (type==28 && length==16)) {
            if (inet_ntop(type==1 ? AF_INET : AF_INET6,answer+pos,ip,sizeof(ip)))
                json_object_array_add(answers,json_object_new_string(ip));
        } else if (type==5) {
            size_t target=pos;
            if (!dns_name(answer,size,&target,name)) {
                char cname[DNS_MAX_NAME+7];
                snprintf(cname,sizeof(cname),"CNAME %s",name);
                json_object_array_add(answers,json_object_new_string(cname));
            }
        }
        pos+=length;
    }
    return event;
}
static void count_query(struct telemetry *t,const char *path,const char *type,bool failed,bool dnssec,double milliseconds,bool ai,
                        const char *note,bool shared,bool delayed) {
    bool local=!strcmp(path,"hosts") || !strcmp(path,"private_ptr"),cached=!strcmp(path,"cache");
    bool truncated=!strcmp(path,"truncated_query");
    bool remote=!local && !cached && !truncated;
    if (truncated) failed=false; /* Client format error, no upstream exchange. */
    if (dnssec) { t->dnssec_refusals++; failed=false; }
    t->shared_replies+=shared;
    t->ready_cache+=cached && !shared && !delayed;
    t->total++;
    t->duration+=milliseconds;
    t->errors+=failed; t->local+=local; t->cached+=cached; t->remote+=remote;
    if (failed && !strcmp(type,"PTR")) {
        t->ptr_errors++;
        if (cached) t->cached_ptr_errors++;
    } else if (failed && ai) {
        t->ai_errors++;
        if (note && !strcmp(note,"attempted")) t->ai_attempted++;
        else if (note && !strcmp(note,"coalesced")) t->ai_coalesced++;
        else if (note && !strcmp(note,"queue_timeout")) t->ai_queued++;
        else if (note && (!strcmp(note,"endpoint_pause") || !strcmp(note,"profile_pause"))) t->ai_paused++;
    }
    t->type_a+=!strcmp(type,"A"); t->type_aaaa+=!strcmp(type,"AAAA");
    t->type_other+=strcmp(type,"A")!=0 && strcmp(type,"AAAA")!=0;
    for (size_t i=0;i<sizeof(path_names)/sizeof(*path_names);i++)
        if (!strcmp(path,path_names[i])) { t->paths[i]++; break; }
    for (size_t i=0;i<18;i++) if (!strcmp(type,type_names[i])) { t->types[i]++; break; }
    time_t minute=time(NULL)/60;
    struct telemetry_bucket *b=&t->buckets[(size_t)minute%1440];
    if (b->minute!=minute) { memset(b,0,sizeof(*b)); b->minute=minute; }
    struct error_peak *p=&t->current_peak;
    if (b->minute!=p->minute) *p=(struct error_peak){.minute=minute};
    if (failed) {
        if (!strcmp(type,"PTR")) p->ptr++;
        else if (ai) p->ai++;
    }
    b->total++; b->errors+=failed; b->local+=local; b->cache+=cached; b->remote+=remote;
    if (b->errors>=5) {
        if (failed && b->errors==5) t->peak_next=(t->peak_next+1)%16;
        p->total=b->total;
        p->errors=b->errors;
        t->peaks[t->peak_next]=*p;
    }
}
void telemetry_count_reply(struct telemetry *t,const struct dns_question *q,const char *path,
                           const uint8_t *query, const uint8_t *answer, size_t size, double milliseconds,bool ai,const char *note,bool shared,bool delayed) {
    if (dns_service_marker(q->name)) return;
    t->sequence++;
    unsigned rcode=size>=12 ? answer[3]&15 : 2;
    bool dnssec=!(query[3]&16) && dns_validation_ede(answer,size);
    if (!(query[2]&1)) t->rd0_replies[rcode<6 ? rcode : 6]++;
    count_query(t,path,type_name(q->type),rcode==1 || rcode==2 || rcode==5,dnssec,milliseconds,ai,note,shared,delayed);
}
/* One allocation per retained row. Keep searchable strings separately so a
 * filtered page only decodes rows it actually returns. */
static const char *event_string(struct json_object *event,const char *key) {
    const char *value=json_object_get_string(json_object_object_get(event,key));
    return value ? value : "";
}
static char *append_string(char *dst,const char *value) {
    size_t size=strlen(value)+1;
    memcpy(dst,value,size);
    return dst+size;
}
static struct journal_entry *pack_event(struct json_object *event) {
    const char *domain=event_string(event,"domain"), *path=event_string(event,"path");
    const char *peer=event_string(event,"peer");
    size_t wire_size;
    const char *wire=json_object_to_json_string_length(event,JSON_C_TO_STRING_PLAIN,&wire_size);
    if (!wire) return NULL;
    struct json_object *answers=json_object_object_get(event,"answers");
    size_t count=json_object_is_type(answers,json_type_array) ? json_object_array_length(answers) : 0;
    size_t size=sizeof(struct journal_entry)+strlen(domain)+strlen(path)+strlen(peer)+wire_size+4;
    for (size_t i=0;i<count;i++) size+=strlen(json_object_get_string(json_object_array_get_idx(answers,i)))+1;
    struct journal_entry *entry=malloc(size);
    if (!entry) return NULL;
    char *dst=append_string(entry->domain,domain);
    entry->path=dst;
    dst=append_string(dst,path);
    entry->search=dst;
    dst=append_string(dst,peer);
    for (size_t i=0;i<count;i++) dst=append_string(dst,json_object_get_string(json_object_array_get_idx(answers,i)));
    atomic_init(&entry->refs,1);
    entry->wire=dst;
    entry->wire_size=wire_size;
    memcpy(dst,wire,wire_size+1);
    entry->diagnostic=json_object_get_boolean(json_object_object_get(event,"diagnostic"));
    return entry;
}
void telemetry_record(struct telemetry *t,struct json_object *event) {
    if (!event) return;
    bool diagnostic=json_object_get_boolean(json_object_object_get(event,"diagnostic"));
    const char *domain=json_object_get_string(json_object_object_get(event,"domain"));
    bool marker=domain && dns_service_marker(domain);
    if (marker) return;
    json_number(event,"id",++t->sequence);
    if (!diagnostic) {
        const char *path=json_object_get_string(json_object_object_get(event,"path"));
        const char *code=json_object_get_string(json_object_object_get(event,"rcode"));
        const char *type=json_object_get_string(json_object_object_get(event,"type"));
        struct json_object *rd=NULL;
        if (json_object_object_get_ex(event,"rd",&rd) && !json_object_get_boolean(rd)) {
            unsigned i=0;
            while (i<6 && strcmp(code,reply_names[i])) i++;
            t->rd0_replies[i]++;
        }
        bool failed=!strcmp(code,"SERVFAIL") || !strcmp(code,"REFUSED") || !strcmp(code,"FORMERR");
        bool shared=json_object_get_boolean(json_object_object_get(event,"waited_for_reply"));
        bool delayed=json_object_get_int64(json_object_object_get(event,"deferred_ms"))>0 ||
                     !strcmp(event_string(event,"origin"),"stale") ||
                     json_object_get_boolean(json_object_object_get(event,"expired_cache"));
        count_query(t,path,type,failed,json_object_object_get(event,"dnssec_ede")!=NULL,
                    json_object_get_double(json_object_object_get(event,"milliseconds")),
                    json_object_get_boolean(json_object_object_get(event,"dns_ai")),
                    json_object_get_string(json_object_object_get(event,"ai_note")),shared,delayed);
    }
    if (t->logging) {
        if (!t->events) t->events=calloc(t->capacity,sizeof(*t->events));
        if (!t->events) return;
        struct journal_entry *entry=pack_event(event);
        if (!entry) return;
        release_entry(t->events[t->next]);
        t->events[t->next]=entry;
        t->next=(t->next+1)%t->capacity;
        if (t->used<t->capacity) t->used++;
    }
}

static const struct journal_entry *recent_entry(const struct telemetry *t,size_t i) {
    return t->events[(t->next+t->capacity-1-i)%t->capacity];
}
/* Pin immutable rows while holding the ring lock. Scans, allocation of the
 * response and JSON copying then proceed concurrently with DNS writers. */
struct journal_view *telemetry_pin(const struct telemetry *t,size_t offset,size_t limit) {
    size_t count=offset<t->used ? t->used-offset : 0;
    if (count>limit) count=limit;
    struct journal_view *v=malloc(sizeof(*v)+count*sizeof(*v->rows));
    if (!v) return NULL;
    v->count=count; v->retained=t->used; v->capacity=t->capacity; v->logging=t->logging;
    for (size_t i=0;i<count;i++) {
        struct journal_entry *e=t->events[(t->next+t->capacity-1-offset-i)%t->capacity];
        atomic_fetch_add_explicit(&e->refs,1,memory_order_relaxed);
        v->rows[i]=e;
    }
    return v;
}

void telemetry_unpin(struct journal_view *v) {
    if (!v) return;
    for (size_t i=0;i<v->count;i++) release_entry(v->rows[i]);
    free(v);
}

char *telemetry_export_view(const struct journal_view *v) {
    size_t size=3;
    for (size_t i=0;i<v->count;i++) size+=v->rows[i]->wire_size+(i!=0);
    char *array=malloc(size);
    if (!array) return NULL;
    char *dst=array;
    *dst++='[';
    for (size_t i=0;i<v->count;i++) {
        const struct journal_entry *entry=v->rows[i];
        if (i) *dst++=',';
        memcpy(dst,entry->wire,entry->wire_size);
        dst+=entry->wire_size;
    }
    *dst++=']';
    *dst=0;
    return array;
}

char *telemetry_journal_export(const struct telemetry *t) {
    struct journal_view *v=telemetry_pin(t,0,SIZE_MAX);
    char *result=v ? telemetry_export_view(v) : NULL;
    telemetry_unpin(v);
    return result;
}

static bool contains_search(const char *text,const char *search,size_t length) {
    for (; text && *text; text++)
        if (!strncasecmp(text,search,length)) return true;
    return false;
}

static bool matches_search(const struct journal_entry *entry,const char *search,size_t length) {
    if (contains_search(entry->domain,search,length)) return true;
    for (const char *p=entry->search;p<entry->wire;p+=strlen(p)+1)
        if (contains_search(p,search,length)) return true;
    return false;
}

static bool journal_mask(const char *search,size_t search_length,char *pattern) {
    bool mask=search_length>1 && search_length<DNS_MAX_NAME+2 &&
              (search[0]=='*' || search[search_length-1]=='*');
    if (mask) {
        for (size_t i=0;i<search_length;i++) pattern[i]=(char)tolower((unsigned char)search[i]);
        pattern[search_length]=0;
    }
    return mask;
}

static bool journal_matches(const struct journal_entry *entry,const char *search,const char *path,
                            const char *pattern,size_t search_length,bool mask) {
    return !((*path && strcmp(path,entry->path)) ||
            (mask ? !hosts_pattern_matches(pattern,entry->domain) :
             search_length && !matches_search(entry,search,search_length)));
}

char *telemetry_journal_page(const struct journal_view *v,int limit,int offset,const char *search,const char *path) {
    const struct journal_entry *rows[100];
    size_t used=0,bytes=0,filtered=0,length=strlen(search);
    char pattern[DNS_MAX_NAME+2],header[192];
    bool mask=journal_mask(search,length,pattern);
    if (limit<0 || limit>100 || offset<0) return NULL;
    if (!length && !*path) {
        filtered=v->retained;
        for (size_t i=0;i<v->count && used<(size_t)limit;i++)
            rows[used++]=v->rows[i];
    } else {
        for (size_t i=0;i<v->count;i++) {
            const struct journal_entry *entry=v->rows[i];
            if (!journal_matches(entry,search,path,pattern,length,mask)) continue;
            if (filtered++>=(size_t)offset && used<(size_t)limit) rows[used++]=entry;
        }
    }
    int n=snprintf(header,sizeof(header),"{\"logging\":%s,\"capacity\":%zu,\"retained\":%zu,"
                   "\"filtered\":%zu,\"offset\":%d,\"limit\":%d,\"rows\":[",
                   v->logging?"true":"false",v->capacity,v->retained,filtered,offset,limit);
    for (size_t i=0;i<used;i++) bytes+=rows[i]->wire_size+(i!=0);
    char *body=malloc((size_t)n+bytes+3);
    if (!body) return NULL;
    memcpy(body,header,n);
    char *dst=body+n;
    for (size_t i=0;i<used;i++) {
        if (i) *dst++=',';
        memcpy(dst,rows[i]->wire,rows[i]->wire_size);
        dst+=rows[i]->wire_size;
    }
    memcpy(dst,"]}",3);
    return body;
}

struct json_object *telemetry_snapshot(struct telemetry *t,int limit,int offset,
                                      const char *search,const char *path) {
    struct json_object *out=json_object_new_object(), *rows=json_object_new_array();
    struct json_object *paths=json_object_new_object(), *types=json_object_new_object();
    struct json_object *buckets=json_object_new_array(), *top=json_object_new_object();
    json_object_object_add(out,"rows",rows); json_object_object_add(out,"paths",paths);
    json_object_object_add(out,"types",types); json_object_object_add(out,"buckets",buckets);
    json_object_object_add(out,"top_domains",top);
    json_timestamp(out,"started",t->started);
    json_number(out,"uptime_seconds",time(NULL)-t->started);
    json_number(out,"total",t->total); json_number(out,"errors",t->errors);
    struct json_object *rd0=json_object_new_object();
    for (unsigned i=0;i<7;i++) json_number(rd0,reply_names[i],t->rd0_replies[i]);
    json_object_object_add(out,"rd0_replies",rd0);
    json_number(out,"ready_cache",t->ready_cache);
    json_number(out,"shared_replies",t->shared_replies);
    json_number(out,"attempt_timeouts",t->attempt_timeouts);
    json_number(out,"rd0_attempt_timeouts",t->rd0_attempt_timeouts);
    struct json_object *errors=json_object_new_object();
    json_number(errors,"ptr",t->ptr_errors);
    json_number(errors,"dns_ai",t->ai_errors);
    json_number(errors,"other",t->errors-t->ptr_errors-t->ai_errors);
    json_object_object_add(out,"error_counts",errors);
    struct json_object *ai=json_object_new_object();
    json_number(ai,"attempted",t->ai_attempted);
    json_number(ai,"coalesced",t->ai_coalesced);
    json_number(ai,"paused",t->ai_paused);
    json_number(ai,"queued",t->ai_queued);
    json_number(ai,"other",t->ai_errors-t->ai_attempted-t->ai_coalesced-t->ai_paused-t->ai_queued);
    json_object_object_add(out,"dns_ai_errors",ai);
    json_number(out,"dnssec_refusals",t->dnssec_refusals);
    json_number(out,"cached_ptr_errors",t->cached_ptr_errors);
    json_number(out,"capacity",t->capacity); json_number(out,"retained",t->used);
    json_number(out,"offset",offset); json_number(out,"limit",limit);
    json_object_object_add(out,"logging",json_object_new_boolean(t->logging));
    json_object_object_add(out,"mean_ms",json_object_new_double(t->total ? t->duration/t->total : 0));
    for (size_t i=0;i<sizeof(path_names)/sizeof(*path_names);i++)
        json_number(paths,path_names[i],t->paths[i]);
    for (size_t i=0;i<18;i++) if (t->types[i]) json_number(types,type_names[i],t->types[i]);
    int count=0;
    char pattern[DNS_MAX_NAME+2];
    size_t search_length=strlen(search);
    bool mask=journal_mask(search,search_length,pattern);
    for (size_t i=0;limit>0 && i<t->used;i++) {
        const struct journal_entry *entry=recent_entry(t,i);
        const char *domain=entry->domain;
        if (!entry->diagnostic) {
            int64_t n=json_object_get_int64(json_object_object_get(top,domain));
            json_number(top,domain,n+1);
        }
        if (!journal_matches(entry,search,path,pattern,search_length,mask)) continue;
        if (count>=offset && json_object_array_length(rows)<(size_t)limit) {
            struct json_object *copy=json_tokener_parse(entry->wire);
            if (copy) json_object_array_add(rows,copy);
        }
        count++;
    }
    json_number(out,"filtered",count);
    struct json_object *peaks=json_object_new_array();
    json_object_object_add(out,"error_peaks",peaks);
    for (unsigned i=0;i<16;i++) {
        const struct error_peak *p=&t->peaks[(t->peak_next+16-i)%16];
        if (!p->errors) break;
        struct json_object *o=json_object_new_object();
        json_timestamp(o,"at",p->minute*60);
        json_number(o,"total",p->total); json_number(o,"errors",p->errors);
        json_number(o,"ptr",p->ptr); json_number(o,"dns_ai",p->ai);
        json_object_array_add(peaks,o);
    }
    time_t now=time(NULL)/60;
    for (int i=1439;i>=0;i--) {
        const struct telemetry_bucket *b=&t->buckets[(size_t)(now-i)%1440];
        if (b->minute!=now-i || !b->total) continue;
        struct json_object *o=json_object_new_object();
        json_number(o,"minute",b->minute); json_number(o,"total",b->total);
        json_number(o,"local",b->local); json_number(o,"cache",b->cache);
        json_number(o,"remote",b->remote); json_number(o,"errors",b->errors);
        json_object_array_add(buckets,o);
    }
    return out;
}
