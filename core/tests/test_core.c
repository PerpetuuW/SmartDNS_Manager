/* SPDX-License-Identifier: MIT */
#include "core.h"
#include "cache.h"
#include "ai_runtime.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static size_t question(uint8_t *packet, const char *name, uint16_t type) {
    memset(packet, 0, 512);
    dns_put16(packet, 123); dns_put16(packet+2, 256); dns_put16(packet+4, 1);
    size_t pos = 12;
    for (const char *start = name; *start;) {
        const char *dot = strchr(start, '.');
        size_t n = dot ? (size_t)(dot-start) : strlen(start);
        packet[pos++] = (uint8_t)n;
        memcpy(packet+pos, start, n); pos += n;
        start += n; if (*start) start++;
    }
    packet[pos++] = 0; dns_put16(packet+pos, type); dns_put16(packet+pos+2, 1);
    return pos+4;
}
int main(void) {
    char path[] = "/tmp/smartdns-c11-test-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    FILE *file = fdopen(fd, "w");
    assert(file);
    fputs("# smartdns-owner dual.test subscription\n"
          "# smartdns-group dual.test auto:001\n"
          "# smartdns-group *.test zone\n"
          "# smartdns-group-dns zone tls://dns.example\n"
          "# smartdns-group *googlevideo.com stream\n"
          "# smartdns-group *edge.googlevideo.com narrow\n"
          "# smartdns-group *.media.googlevideo.com narrow\n"
          "# smartdns-group cdn.media.googlevideo.com stream\n"
          "# smartdns-group *lord* stream\n"
          "# smartdns-group lord* narrow\n"
          "# smartdns-group *overlord* narrow\n"
          "# smartdns-group-dns stream tls://stream.example\n"
          "# smartdns-group-dns narrow tls://narrow.example\n"
          "# smartdns-exclude *skip.test\n"
          "# smartdns-exclude *omit*\n"
          "# smartdns-exclude allowed.deep.test\n"
          "# smartdns-exclude *.except.deep.test\n"
          "1.1.1.1 dual.test\n2606:4700:4700::1111 dual.test\n"
          "9.9.9.9 *.deep.test\n8.8.8.8 *.test\n", file);
    assert(fclose(file) == 0);
    struct host_table table = {0};
    char error[256] = {0};
    assert(hosts_load(path, &table, error, sizeof(error)) == 0);
    assert(!strcmp(hosts_metadata(&table, "dual.test", 'o'), "subscription"));
    const char *group = NULL;
    assert(!strcmp(hosts_route(&table, "site.test", &group), "tls://dns.example"));
    assert(!strcmp(group, "zone"));
    assert(!hosts_route(&table, "test", &group));
    const struct { const char *name, *id; } routes[] = {
        {"googlevideo.com","stream"}, {"a.b.googlevideo.com","stream"},
        {"fakegooglevideo.com",NULL}, {"x.fakegooglevideo.com",NULL},
        {"googlevideo.com.other",NULL}, {"edge.googlevideo.com","narrow"},
        {"a.edge.googlevideo.com","narrow"}, {"media.googlevideo.com","stream"},
        {"a.media.googlevideo.com","narrow"}, {"cdn.media.googlevideo.com","stream"},
        {"lordcdn.example","narrow"}, {"cdn.lord.example","stream"},
        {"myoverlord.example","narrow"}, {"lord.googlevideo.com","stream"},
        {"lord.test","zone"}, {"lord.deep.test","zone"}, {"ordinary.example",NULL}
    };
    for (size_t i=0; i<sizeof(routes)/sizeof(routes[0]); ++i) {
        const char *id = NULL;
        const char *url = hosts_route(&table,routes[i].name,&id);
        if (routes[i].id) assert(url && id && !strcmp(id,routes[i].id));
        else assert(!url && !id);
    }
    assert(hosts_pattern_matches("*skip.test","skip.test"));
    assert(!hosts_pattern_matches("*skip.test","notskip.test"));
    assert(hosts_pattern_matches("*omit*","x.omit.test"));
    assert(!hosts_pattern_matches("omit*","x.omit.test"));
    const struct { const char *name; uint16_t type; int handled; unsigned answers; } cases[] = {
        {"dual.test", 1, 1, 1}, {"dual.test", 28, 1, 1}, {"dual.test", 65, 1, 0},
        {"one.deep.test", 1, 1, 1}, {"deep.test", 1, 1, 1},
        {"allowed.deep.test", 1, 0, 0}, {"x.except.deep.test", 28, 0, 0},
        {"skip.test",1,0,0}, {"x.skip.test",1,0,0}, {"notskip.test",1,1,1},
        {"omit.test",1,0,0}, {"lord.deep.test",1,1,1},
        {"test", 1, 0, 0}, {"outside.example", 1, 0, 0},
    };
    uint8_t query[512], answer[512];
    for (size_t i = 0; i < sizeof(cases)/sizeof(cases[0]); i++) {
        size_t n = question(query, cases[i].name, cases[i].type), size = 0;
        const char *rule, *exclude;
        int found = hosts_answer(&table, query, n, answer, sizeof(answer), &size, &rule, &exclude);
        assert(found == cases[i].handled);
        if (found) {
            assert(dns_u16(answer+6) == cases[i].answers);
            uint32_t ttl;
            assert(dns_age(answer, size, 5, &ttl) == 0);
            if (cases[i].answers) assert(ttl == 60);
        }
    }
    for (size_t n = 0; n < 12; n++) {
        struct dns_question q;
        assert(dns_question(query, n, &q) == -1);
    }
    query[12] = 0xc0; query[13] = 12;
    struct dns_question q;
    assert(dns_question(query, 14, &q) == -1);
    file = fopen(path, "w");
    assert(file); fputs("bad-address bad.test\n", file); fclose(file);
    struct host_table rejected = {0};
    assert(hosts_load(path, &rejected, error, sizeof(error)) == -1);
    assert(table.count == 4);
    hosts_free(&table); unlink(path);
    struct dns_cache cache;
    assert(cache_init(&cache, 2) == 0);
    {
        size_t n=question(query,"10.2.0.192.in-addr.arpa",12),out=0;
        memcpy(answer,query,n);
        dns_put16(answer+2,0x8182);
        assert(!cache_store(&cache,query,n,answer,n,100,60));
        const char *server="tls://test.example";
        const char *origin,*source;
        struct dns_question reverse;
        assert(!dns_question(query,n,&reverse));
        assert(cache_ptr_failure(&cache,query,n,answer,n,100,60,server)==1);
        dns_put16(query,0x4211);
        assert(cache_client_reply(&cache,&reverse,query,n,answer,&out,104,&origin,&source)==1);
        assert(!strcmp(origin,"ptr_failure") && !strcmp(source,server));
        assert(out==n && dns_u16(answer)==0x4211 && (answer[3]&15)==2);
        assert(cache_ptr_failure(&cache,query,n,answer,n,104,60,server)==2);
        assert(!cache_client_reply(&cache,&reverse,query,n,answer,&out,105,NULL,NULL));
        query[3]|=0x10;
        assert(!cache_client_reply(&cache,&reverse,query,n,answer,&out,101,NULL,NULL));
        assert(!cache_ptr_failure(&cache,query,n,answer,n,105,60,server));
        query[3]=0;
        dns_put16(query+n-4,1);
        assert(!cache_ptr_failure(&cache,query,n,answer,n,105,60,server));
        dns_put16(query+n-4,12);
        const uint8_t opt[]={0,0,41,4,208,0,0,128,0,0,0};
        query[11]=1;
        memcpy(query+n,opt,sizeof(opt));
        query[3]=0x20;
        assert(cache_ptr_failure(&cache,query,n+sizeof(opt),answer,n,105,60,server)==1);
        query[n+7]=0;
        assert(!cache_client_reply(&cache,&reverse,query,n+sizeof(opt),answer,&out,106,NULL,NULL));
        query[n+7]=128;
        query[3]=0;
        assert(!cache_client_reply(&cache,&reverse,query,n+sizeof(opt),answer,&out,106,NULL,NULL));
        query[3]=0x20;
        query[n-6]='A';
        query[n+3]=16; query[n+4]=0;
        uint8_t cookie[]={0,10,0,8,1,2,3,4,5,6,7,8};
        query[n+10]=sizeof(cookie);
        memcpy(query+n+11,cookie,sizeof(cookie));
        size_t extended=n+11+sizeof(cookie);
        assert(cache_client_reply(&cache,&reverse,query,extended,answer,&out,106,&origin,&source));
        assert(out==n+11 && answer[n-6]=='A' && answer[n+7]==128 && !dns_u16(answer+n+9));
        assert(dns_u16(answer+2)==0x8182 && !dns_validate(answer,out));
        query[n+12]=8; /* ECS cannot share an earlier failure. */
        assert(!cache_client_reply(&cache,&reverse,query,extended,answer,&out,106,NULL,NULL));
        assert(!cache_ptr_failure(&cache,query,extended,answer,out,106,60,server));
        cache_clear(&cache);
        const uint8_t ecs[]={0,8,0,8,0,1,32,0,192,0,2,1};
        memcpy(query+n+11,ecs,sizeof(ecs));
        assert(cache_ptr_failure(&cache,query,extended,answer,out,106,60,server)==1);
        assert(cache_client_reply(&cache,&reverse,query,extended,answer,&out,107,NULL,NULL));
        assert(out==n+11 && !dns_u16(answer+n+9));
        query[extended-1]=2;
        assert(!cache_client_reply(&cache,&reverse,query,extended,answer,&out,107,NULL,NULL));
        query[n+12]=3;
        assert(!cache_client_reply(&cache,&reverse,query,extended,answer,&out,107,NULL,NULL));
        query[n+12]=10;
        cache_clear(&cache);
        assert(!cache_client_reply(&cache,&reverse,query,extended,answer,&out,106,NULL,NULL));
        const uint8_t ede[]={0,15,0,2,0,6};
        memcpy(answer+out,ede,sizeof(ede));
        answer[n+10]=sizeof(ede);
        assert(!cache_ptr_failure(&cache,query,extended,answer,out+sizeof(ede),106,60,server));
        answer[out+5]=23;
        assert(cache_ptr_failure(&cache,query,extended,answer,out+sizeof(ede),106,2,server)==1);
        assert(cache_client_reply(&cache,&reverse,query,extended,answer,&out,107,NULL,NULL));
        assert(!cache_client_reply(&cache,&reverse,query,extended,answer,&out,108,NULL,NULL));
        cache_clear(&cache);
    }
    size_t query_size = question(query, "cache.test", 1);
    memcpy(answer, query, query_size);
    dns_put16(answer+2, 0x8180); dns_put16(answer+6, 1);
    size_t pos = query_size;
    dns_put16(answer+pos, 0xc00c); dns_put16(answer+pos+2, 1);
    dns_put16(answer+pos+4, 1); dns_put32(answer+pos+6, 60);
    dns_put16(answer+pos+10, 4); memset(answer+pos+12, 1, 4);
    assert(cache_store(&cache, query, query_size, answer, pos+16, 100, 86400) == 1);
    {
        /* A full answer table cannot prevent failure coalescing, and
         * marker churn must not evict a valid answer or inflate its count. */
        struct dns_cache tiny;
        assert(!cache_init(&tiny,1));
        assert(cache_store(&tiny,query,query_size,answer,pos+16,100,86400)==1);
        uint8_t ptr[512],fail[512];
        size_t len=question(ptr,"10.2.0.192.in-addr.arpa",12),out=0;
        struct dns_question reverse;
        for (int i=0;i<32;i++) {
            ptr[13]='1'+i/10;
            ptr[14]='0'+i%10;
            memcpy(fail,ptr,len);
            dns_put16(fail+2,0x8182);
            assert(cache_ptr_failure(&tiny,ptr,len,fail,len,101,5,"test")==1);
            assert(!dns_question(ptr,len,&reverse));
            assert(cache_client_reply(&tiny,&reverse,ptr,len,fail,&out,102,NULL,NULL)==1);
        }
        assert(tiny.used==1);
        cache_prune(&tiny,106);
        assert(tiny.used==1 && cache_get(&tiny,query,query_size,fail,&out,107)==1);
        assert(!cache_client_reply(&tiny,&reverse,ptr,len,fail,&out,107,NULL,NULL));
        cache_free(&tiny);
    }
    dns_put16(query, 456);
    size_t cached_size = 0;
    assert(cache_get(&cache, query, query_size, answer, &cached_size, 110) == 1);
    assert(dns_u16(answer) == 456 && dns_u32(answer+pos+6) == 50);
    assert(cache_get(&cache, query, query_size, answer, &cached_size, 160) == 0);
    assert(cache_get(&cache, query, query_size, answer, &cached_size, 99) == 0);
    {
        struct dns_cache normal;
        uint8_t stale[512];
        assert(!cache_init(&normal,2));
        assert(cache_store(&normal,query,query_size,answer,pos+16,100,1)==1);
        cache_mark_normal(&normal,query,query_size);
        cache_prune(&normal,160);
        assert(cache_stale_normal(&normal,query,query_size,stale,&cached_size,160));
        assert(!dns_u32(stale+pos+6) && dns_u16(stale)==456);
        assert(!cache_stale_ai(&normal,query,query_size,1,stale,&cached_size,160));
        assert(!cache_stale_normal(&normal,query,query_size,stale,&cached_size,161));
        assert(!strcmp(cache_stale_miss(&normal,query,query_size,161),"expired"));
        cache_prune(&normal,161);
        assert(!strcmp(cache_stale_miss(&normal,query,query_size,161),"missing"));
        assert(normal.used==0);
        cache_free(&normal);
    }
    cache_mark_ai(&cache,query,query_size,1);
    /* A colliding lookup must use a free way before discarding a stale AI address. */
    {
        struct dns_cache tiny;
        assert(!cache_init(&tiny,2));
        assert(cache_store(&tiny,query,query_size,answer,pos+16,100,1)==1);
        cache_mark_ai(&tiny,query,query_size,1);
        uint8_t collision[512];
        memcpy(collision,query,query_size);
        collision[13]^=2;
        assert(cache_store(&tiny,collision,query_size,answer,pos+16,102,60)==1);
        assert(tiny.used==2);
        assert(cache_stale_ai(&tiny,query,query_size,1,answer,&cached_size,102));
        assert(!dns_u32(answer+pos+6));
        cache_free(&tiny);
    }
    cache_prune(&cache,161);
    assert(!cache_stale_ai(&cache,query,query_size,2,answer,&cached_size,161));
    assert(cache_stale_ai(&cache,query,query_size,1,answer,&cached_size,759));
    assert(!dns_u32(answer+pos+6) && dns_u16(answer)==456);
    uint8_t refresh[512];
    assert(cache_refresh_ai(&cache,1,refresh,759)==query_size);
    assert(!memcmp(refresh+2,query+2,query_size-2)); /* The client changed its ID. */
    assert(!cache_stale_ai(&cache,query,query_size,1,answer,&cached_size,760));
    cache_prune(&cache,760);
    assert(!cache.used);
    dns_put32(answer+pos+6,60);
    answer[3]|=32;
    assert(cache_store(&cache,query,query_size,answer,pos+16,100,86400)==1);
    cache_mark_ai(&cache,query,query_size,1);
    assert(!cache_stale_ai(&cache,query,query_size,1,answer,&cached_size,161));
    /* AD answers must be evicted on route changes despite being ineligible for stale use. */
    cache_clear_ai(&cache,2);
    assert(cache.used==1);
    cache_clear_ai(&cache,1);
    assert(!cache.used);
    /* Absolute deadlines for a full Grok chain and a fast initial refusal. */
    assert(ai_attempt_deadline(1000,1700,0,4)==1350);
    assert(ai_attempt_deadline(1350,1700,1,4)==1467);
    assert(ai_attempt_deadline(1467,1700,2,4)==1584);
    assert(ai_attempt_deadline(1584,1700,3,4)==1700);
    assert(ai_attempt_deadline(1020,1700,1,4)==(AI_EXCHANGE_MS==700 ? 1350 : 1247));
    assert(ai_attempt_deadline(1350,1700,1,3)==1525);
    assert(ai_attempt_deadline(1350,1700,1,2)==1700);
    assert(ai_attempt_deadline(1600,1700,1,4)==1634);
    assert(ai_attempt_deadline(1701,1700,1,4)==1700);
    struct ai_window sporadic={0};
    struct ai_quality quality={0};
    assert(!ai_client_totals(&quality,1).exchanges);
    for (unsigned i=0;i<290;i++) ai_record_client(&quality,i<3,1000+i);
    struct ai_interval measured=ai_client_totals(&quality,299999);
    assert(measured.exchanges==290 && measured.timeouts==3);
    assert(!ai_client_totals(&quality,300000).exchanges);
    ai_record_client(&quality,false,300001);
    measured=ai_client_totals(&quality,300002);
    assert(measured.exchanges==1 && !measured.timeouts);
    ai_sample(&sporadic,false,true,1);
    ai_sample(&sporadic,false,false,20000);
    assert(!ai_slow_transport(&sporadic,20000));
    ai_sample(&sporadic,false,true,60000);
    assert(!ai_unstable(&sporadic,60000) && ai_slow_transport(&sporadic,60000));
    assert(!ai_slow_transport(&sporadic,300001));
    for (unsigned i=0;i<8;i++) ai_sample(&sporadic,true,false,60001+i);
    assert(!ai_slow_transport(&sporadic,60010));
    struct ai_window window={0};
    ai_sample(&window,false,false,1);
    ai_sample(&window,true,false,2);
    assert(!ai_unstable(&window,2));
    ai_sample(&window,false,false,3);
    ai_sample(&window,true,false,4);
    assert(ai_unstable(&window,30000));
    assert(!ai_unstable(&window,30001));
    ai_sample(&window,true,false,5);
    ai_sample(&window,true,false,6);
    assert(ai_unstable(&window,6));
    ai_sample(&window,true,false,7);
    assert(!ai_unstable(&window,7));
    ai_sample(&window,true,false,8);
    ai_sample(&window,false,false,9);
    assert(!ai_unstable(&window,9));
    ai_sample(&window,false,false,10);
    assert(ai_unstable(&window,10));
    struct ai_circuit circuit={0};
    ai_outcome(&circuit,false,1);
    ai_outcome(&circuit,false,2);
    assert(!ai_blocked(&circuit,2));
    ai_outcome(&circuit,false,3);
    assert(ai_blocked(&circuit,300002) && !ai_blocked(&circuit,300003));
    ai_outcome(&circuit,false,300003);
    assert(ai_blocked(&circuit,2100002) && !ai_blocked(&circuit,2100003));
    ai_outcome(&circuit,true,2100003);
    assert(!circuit.failures && !circuit.until);
    assert(ai_penalty(&circuit)==4);
    for (int i=0;i<7;i++) ai_outcome(&circuit,true,2100004+i);
    assert(!ai_penalty(&circuit));
    /* A retry may join a live owner, never a different profile or generation. */
    bool lead=false;
    assert(!flight_join(1,1,query,query_size,NULL,0,NULL));
    struct dns_flight *flight=flight_join(1,1,query,query_size,NULL,0,&lead);
    assert(flight && lead && !flight_join(1,2,query,query_size,NULL,0,NULL));
    assert(!flight_join(2,1,query,query_size,NULL,0,NULL));
    struct dns_flight *retry=flight_join(1,1,query,query_size,NULL,0,NULL);
    assert(retry==flight);
    flight_finish(flight,query,query_size,"group","","upstream");
    assert(retry->done && retry->length==query_size && !memcmp(retry->reply,query,query_size));
    assert(!flight_join(1,1,query,query_size,NULL,0,NULL));
    flight_release(retry);
    cache_clear(&cache);
    assert(cache_get(&cache, query, query_size, answer, &cached_size, 110) == 0);

    /* A negative AAAA reply with a literal dot in one SOA mailbox label. */
    static const uint8_t negative_aaaa[] = {
        0x00, 0x00, 0x81, 0x80, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00,
        0x06, 0x6e, 0x6f, 0x74, 0x69, 0x66, 0x79, 0x04, 0x61, 0x74, 0x6f, 0x6c,
        0x02, 0x72, 0x75, 0x00, 0x00, 0x1c, 0x00, 0x01, 0xc0, 0x13, 0x00, 0x06,
        0x00, 0x01, 0x00, 0x00, 0x00, 0xbe, 0x00, 0x2b, 0x06, 0x6e, 0x73, 0x33,
        0x2d, 0x6c, 0x32, 0x03, 0x6e, 0x69, 0x63, 0xc0, 0x18, 0x07, 0x69, 0x74,
        0x2e, 0x61, 0x74, 0x6f, 0x6c, 0xc0, 0x13, 0x78, 0x3a, 0x6b, 0x06, 0x00,
        0x00, 0x05, 0xa0, 0x00, 0x00, 0x1c, 0x20, 0x00, 0x12, 0x75, 0x00, 0x00,
        0x00, 0x02, 0x58,
    };
    struct dns_question negative_question;
    assert(!dns_question(negative_aaaa, sizeof(negative_aaaa), &negative_question));
    assert(negative_question.type == 28 && dns_u16(negative_aaaa + 6) == 0);
    assert(!dns_validate(negative_aaaa, sizeof(negative_aaaa)));
    memcpy(query, negative_aaaa, negative_question.end);
    dns_put16(query + 2, 0x0100);
    dns_put16(query + 8, 0);
    assert(cache_store(&cache, query, negative_question.end, negative_aaaa,
                       sizeof(negative_aaaa), 100, 86400) == 1);
    assert(cache_get(&cache, query, negative_question.end, answer, &cached_size, 105) == 1);
    assert(dns_u32(answer + negative_question.end + 6) == 185);
    assert(!cache_get(&cache, query, negative_question.end, answer, &cached_size, 290));
    uint8_t short_negative[sizeof(negative_aaaa)];
    memcpy(short_negative,negative_aaaa,sizeof(short_negative));
    dns_put32(short_negative+sizeof(short_negative)-4,10);
    assert(cache_store(&cache,query,negative_question.end,short_negative,sizeof(short_negative),300,86400)==1);
    assert(cache_get(&cache,query,negative_question.end,answer,&cached_size,309)==1);
    assert(dns_u32(answer+negative_question.end+6)==1);
    assert(!cache_get(&cache,query,negative_question.end,answer,&cached_size,310));
    const unsigned profiles[]={1,2,4,40};
    for (unsigned index=0;index<4;index++) {
        unsigned profile=profiles[index];
        assert(cache_store(&cache,query,negative_question.end,short_negative,sizeof(short_negative),400,5)==1);
        cache_mark_ai(&cache,query,negative_question.end,profile);
        assert(cache_get(&cache,query,negative_question.end,answer,&cached_size,404)==1);
        assert(dns_u32(answer+negative_question.end+6)==1);
        assert(!cache_get(&cache,query,negative_question.end,answer,&cached_size,405));
        assert(!cache_stale_ai(&cache,query,negative_question.end,profile,answer,&cached_size,405));
        cache_clear_ai(&cache,profile);
    }
    short_negative[negative_question.end+3]=2;
    assert(!cache_store(&cache,query,negative_question.end,short_negative,sizeof(short_negative),500,60));
    short_negative[negative_question.end+3]=6;
    /* A positive answer to a SOA query uses the record TTL. */
    dns_put16(short_negative+6,1);
    dns_put16(short_negative+8,0);
    dns_put16(short_negative+negative_question.end-4,6);
    uint32_t soa_ttl=0;
    assert(!dns_age(short_negative,sizeof(short_negative),0,&soa_ttl) && soa_ttl==190);
    assert(dns_validate(negative_aaaa, sizeof(negative_aaaa) - 1) == -1);
    cache_free(&cache);
    assert(hosts_load("builtin", &table, error, sizeof(error)) == 0);
    assert(table.count > 0);
    hosts_free(&table);
    puts("C11 DNS wire, IPv4/IPv6 HOSTS, wildcard precedence, exclusions and invalid reload passed");
    return 0;
}
