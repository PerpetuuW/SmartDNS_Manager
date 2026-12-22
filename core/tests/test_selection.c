/* SPDX-License-Identifier: MIT */
#include "../src/dns_internal.h"
#include <assert.h>
#include <string.h>

pthread_mutex_t health_lock=PTHREAD_MUTEX_INITIALIZER;

static void test_incidents(void) {
    struct sockaddr_in addr[3]={0};
    int sockets[2];
    for (int i=0;i<2;i++) {
        addr[i].sin_family=AF_INET;
        addr[i].sin_addr.s_addr=htonl(INADDR_LOOPBACK);
        sockets[i]=socket(AF_INET,SOCK_STREAM,0);
        socklen_t len=sizeof(addr[i]);
        assert(sockets[i]>=0 && !bind(sockets[i],(struct sockaddr *)&addr[i],len));
        assert(!getsockname(sockets[i],(struct sockaddr *)&addr[i],&len));
    }
    /* One listening socket and one bound but refusing connections. */
    assert(!listen(sockets[0],1));
    struct upstream s={.health={.failed=true,.timed_out=true}};
    strcpy(s.host,"dual.test");
    s.protocol=DNS_DOQ;
    observe_network(&s,false);
    s.protocol=DNS_DOT;
    observe_network(&s,false);
    s.protocol=DNS_DOQ;
    strcpy(s.host,"other.test");
    observe_network(&s,false);
    struct json_object *snap=json_object_new_object();
    network_snapshot(snap);
    assert(!json_object_array_length(json_object_object_get(snap,"network_history")));
    uint64_t start=dns_now_ms();
    network_pool_growth(start-5,1700);
    network_set_probe_start(0,start-200);
    network_set_probe_start(2,start-50);
    strcpy(s.host,"private.test");
    observe_network(&s,true);
    network_set_probe_start(0,0);
    network_set_probe_start(2,0);
    network_wait_result(true,"missing",32,800,start,&(struct dns_job){.received_us=1,.prequeue_us=275});
    int udp=socket(AF_INET,SOCK_DGRAM,0);
    addr[2].sin_family=AF_INET;
    addr[2].sin_addr.s_addr=htonl(INADDR_LOOPBACK);
    socklen_t slen=sizeof(addr[2]);
    assert(udp>=0 && !bind(udp,(struct sockaddr *)&addr[2],slen));
    assert(!getsockname(udp,(struct sockaddr *)&addr[2],&slen));
    network_tick(addr);
    struct sockaddr_in client;
    uint8_t packet[512];
    ssize_t received=recvfrom(udp,packet,sizeof(packet)-16,MSG_DONTWAIT,(struct sockaddr *)&client,&slen);
    assert(received>12);
    packet[2]|=0x80;
    dns_put16(packet+6,1);
    const uint8_t rr[]={0xc0,12,0,1,0,1,0,0,0,30,0,4,192,0,2,1};
    memcpy(packet+received,rr,sizeof(rr));
    assert(sendto(udp,packet,received+sizeof(rr),0,(struct sockaddr *)&client,slen)>0);
    close(udp);
    for (int i=0;i<20;i++) {
        network_tick(addr);
        poll(NULL,0,1);
    }
    network_tick(NULL);
    close(sockets[0]); close(sockets[1]);
    s.health=(struct upstream_health){0};
    observe_network(&s,false);
    network_wait_result(false,NULL,91,902,start,NULL);
    network_wait_result(false,NULL,999,999,dns_now_ms()+1,NULL);
    network_snapshot(snap);
    struct json_object *events=json_object_object_get(snap,"network_history");
    assert(json_object_array_length(events)==1);
    struct json_object *event=json_object_array_get_idx(events,0);
    assert(!json_object_get_boolean(json_object_object_get(event,"active")));
    assert(!strcmp(json_object_get_string(json_object_object_get(event,"tcp_cloudflare")),"ok"));
    assert(!strcmp(json_object_get_string(json_object_object_get(event,"tcp_google")),"failed"));
    assert(!strcmp(json_object_get_string(json_object_object_get(event,"dns_cloudflare")),"ok"));
    assert(json_object_get_int(json_object_object_get(json_object_object_get(event,"stale_reasons"),"missing"))==1);
    assert(json_object_get_int(json_object_object_get(event,"stale_misses"))==1);
    assert(json_object_get_int(json_object_object_get(event,"max_prequeue_us"))==275);
    assert(json_object_get_int(json_object_object_get(event,"prequeue_samples"))==1);
    assert(json_object_get_int(json_object_object_get(event,"growth_us"))==1700);
    assert(json_object_get_int(json_object_object_get(event,"growth_offset_ms"))<=-5);
    assert(json_object_get_int(json_object_object_get(event,"max_queue_ms"))==91);
    assert(json_object_get_int(json_object_object_get(event,"queue_samples"))==2);
    assert(json_object_get_int(json_object_object_get(event,"max_deferred_ms"))==902);
    assert(json_object_object_get(json_object_object_get(event,"transports"),"DoT"));
    assert(!strstr(json_object_to_json_string(snap),"private.test"));
    assert(json_object_get_int(json_object_object_get(event,"active_probes"))==2);
    assert(json_object_get_int64(json_object_object_get(event,"oldest_probe_ms"))>=200);
    s.health.failed=s.health.timed_out=true;
    observe_network(&s,false);
    network_pause(&(struct configuration){0});
    network_snapshot(snap);
    event=json_object_array_get_idx(json_object_object_get(snap,"network_history"),0);
    assert(json_object_object_get(event,"active_probes") &&
           !json_object_get_int(json_object_object_get(event,"active_probes")));
    assert(json_object_object_get(event,"oldest_probe_ms") &&
           !json_object_get_int64(json_object_object_get(event,"oldest_probe_ms")));
    s.health=(struct upstream_health){0};
    observe_network(&s,false);
    for (int i=0;i<10;i++) {
        network_pause(&(struct configuration){0});
        observe_network(&s,false);
    }
    network_snapshot(snap);
    assert(json_object_array_length(json_object_object_get(snap,"network_history"))==8);
    json_object_put(snap);
}

static void test_watchdog(void) {
    struct upstream servers[3]={0};
    struct configuration c={0};
    assert(!strcmp(watchdog_state(&c,100),"unknown"));
    c.upstreams=servers; c.upstream_count=1;
    c.fallbacks=servers+1; c.fallback_count=1;
    c.gateways=servers+2; c.gateway_count=1;
    watchdog_sample(&servers[0].health,false,100);
    assert(!strcmp(watchdog_state(&c,101),"unknown"));
    watchdog_sample(&servers[1].health,false,110);
    watchdog_sample(&servers[2].health,true,110);
    assert(!strcmp(watchdog_state(&c,111),"down"));
    assert(!strcmp(watchdog_state(&c,90100),"unknown"));
    watchdog_sample(&servers[1].health,true,90101);
    assert(!strcmp(watchdog_state(&c,90102),"up"));
    c.gateway_mode=true;
    watchdog_sample(&servers[2].health,false,90103);
    assert(!strcmp(watchdog_state(&c,90104),"down"));
    c.gateway_fallback=true;
    assert(!strcmp(watchdog_state(&c,90104),"up"));
}

static void test_reserve_order(void) {
    struct upstream main[2]={0}, reserve[2]={0};
    struct configuration c={.upstreams=main,.upstream_count=2,.fallbacks=reserve,.fallback_count=2};
    main[0].protocol=DNS_DOH3;
    main[1].protocol=DNS_DOT;
    main[0].health=(struct upstream_health){.failed=true,.timed_out=true,.last_failure=90};
    reserve[1].health.last_success=80;
    assert(!recent_reserve(&c,100)); /* Another primary remains untested. */
    main[1].health=main[0].health;
    assert(recent_reserve(&c,100)==2);
    assert(!recent_reserve(&c,106)); /* Retry the primaries. */
    reserve[1].health.failed=true;
    assert(!recent_reserve(&c,100));
    reserve[1].health.failed=false;
    main[1].health.failed=false;
    assert(!recent_reserve(&c,100)); /* Primary recovered. */
}

int main(void) {
    test_reserve_order();
    test_watchdog();
    test_incidents();
    struct upstream servers[3] = {0};
    struct pool_choice choice = {0}, reserve = {0};
    servers[0].health.latency_ms = 80;
    servers[1].health.latency_ms = 30;
    servers[2].health.latency_ms = 78;
    for (unsigned round = 0; round < 3; round++) {
        for (size_t i = 0; i < 3; i++)
            upstream_select(&choice, servers, 3, i, 30000 * round);
        assert(choice.index == 0);
    }
    upstream_select(&choice, servers, 3, 1, 90000);
    assert(choice.index == 1 && !strcmp(choice.reason, "latency"));
    servers[0].health.latency_ms = 1;
    for (unsigned i = 0; i < 12; i++)
        upstream_select(&choice, servers, 3, 0, 100000 + i);
    assert(choice.index == 1);
    upstream_select(&choice, servers, 3, 0, 210000);
    assert(choice.index == 0);
    servers[0].health.failed = true;
    upstream_select(&choice, servers, 3, SIZE_MAX, 210001);
    assert(choice.index == 1 && !strcmp(choice.reason, "failure"));
    servers[1].health.failed = servers[2].health.failed = true;
    upstream_select(&choice, servers, 3, SIZE_MAX, 210002);
    assert(choice.index == 1);
    upstream_select(&reserve, NULL, 0, SIZE_MAX, 210003);
    assert(reserve.index == 0 && !reserve.reason);
    struct upstream backups[2] = {0};
    backups[0].health.latency_ms = 80;
    backups[1].health.latency_ms = 72;
    for (unsigned round = 0; round < 6; round++) {
        upstream_select(&reserve, backups, 2, 0, round * 30000);
        upstream_select(&reserve, backups, 2, 1, round * 30000);
    }
    assert(reserve.index == 0 && !reserve.reason);
    backups[1].health.latency_ms = 12;
    for (unsigned round = 6; round < 12; round++)
        upstream_select(&reserve, backups, 2, 1, round * 30000);
    assert(reserve.index == 1 && !strcmp(reserve.reason, "latency"));
    backups[1].health.dnssec=DNSSEC_REJECTED;
    backups[1].health.dnssec_until=420000;
    backups[0].health.dnssec=DNSSEC_VALIDATING;
    backups[0].health.dnssec_until=660000;
    upstream_select(&reserve, backups, 2, SIZE_MAX, 330001);
    assert(reserve.index == 0 && !strcmp(reserve.reason, "dnssec"));
    assert(upstream_dnssec_status(&backups[1].health,419999)==DNSSEC_REJECTED);
    assert(upstream_dnssec_status(&backups[1].health,420000)==DNSSEC_UNKNOWN);
    assert(choice.index == 1 && !strcmp(choice.reason, "failure"));
    return 0;
}
