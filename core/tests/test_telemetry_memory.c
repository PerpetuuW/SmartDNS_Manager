/* SPDX-License-Identifier: MIT */
#include "telemetry.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if defined(__has_feature)
#if __has_feature(address_sanitizer)
#define SDM_CLANG_ASAN 1
#endif
#endif

static long resident_kib(void) {
    FILE *file = fopen("/proc/self/status", "r");
    if (!file) return -1;
    char line[256]; long rss = -1;
    while (fgets(line, sizeof(line), file))
        if (sscanf(line, "VmRSS: %ld", &rss) == 1) break;
    fclose(file); return rss;
}
static int counters_match(void) {
    struct telemetry quiet, logged;
    telemetry_init(&quiet);
    telemetry_init(&logged);
    logged.logging = true;
    const char *paths[] = {"hosts","cache","group","upstream","fallback","group","cache","group"};
    const unsigned types[] = {1,28,65,1,28,1,12,28};
    const unsigned codes[] = {0,3,1,2,5,0,2,2};
    for (size_t i = 0; i < sizeof(codes) / sizeof(*codes); i++) {
        uint8_t packet[512];
        const char *name = i == 5 ? "check.snapshot.smartdns.example.com" : "client.test";
        size_t size = dns_make_question(packet,name,types[i],1);
        struct dns_question q;
        if (dns_question(packet,size,&q)) return 0;
        dns_put16(packet+2,(i%2 ? 0x8180 : 0x8080)|codes[i]);
        struct json_object *event = telemetry_event(packet,size,packet,size,paths[i],"","","","","",false,i);
        if (i==7) json_object_object_add(event,"dns_ai",json_object_new_boolean(true));
        if (i==6 || i==7) json_object_object_add(event,"waited_for_reply",json_object_new_boolean(true));
        telemetry_record(&logged,event);
        json_object_put(event);
        telemetry_count_reply(&quiet,&q,paths[i],packet,packet,size,i,i==7,NULL,i==6 || i==7,false);
    }
    int ok = quiet.used == 0 && logged.used == 7 && quiet.sequence == logged.sequence &&
        quiet.rd0_replies[0]==1 && quiet.rd0_replies[1]==1 && quiet.rd0_replies[5]==1 && quiet.rd0_replies[2]==1 &&
        !memcmp(quiet.rd0_replies,logged.rd0_replies,sizeof(quiet.rd0_replies)) && quiet.total == 7 && quiet.errors == 5 && quiet.duration == logged.duration &&
        quiet.ptr_errors==1 && quiet.ai_errors==1 && quiet.cached_ptr_errors==1 &&
        logged.ptr_errors==1 && logged.ai_errors==1 && logged.cached_ptr_errors==1 &&
        quiet.ready_cache==1 && quiet.shared_replies==2 &&
        quiet.ready_cache==logged.ready_cache && quiet.shared_replies==logged.shared_replies &&
        quiet.cached == logged.cached && quiet.local == logged.local && quiet.remote == logged.remote &&
        !memcmp(quiet.paths,logged.paths,sizeof(quiet.paths)) && !memcmp(quiet.types,logged.types,sizeof(quiet.types));
    struct json_object *snap=telemetry_snapshot(&quiet,0,0,"","");
    struct json_object *peak=json_object_array_get_idx(json_object_object_get(snap,"error_peaks"),0);
    ok=ok && peak && json_object_get_int(json_object_object_get(peak,"errors"))==5 &&
       json_object_get_int(json_object_object_get(peak,"ptr"))==1 &&
       json_object_get_int(json_object_object_get(peak,"dns_ai"))==1 &&
       json_object_get_int(json_object_object_get(peak,"total"))==7;
    json_object_put(snap);
    telemetry_clear(&logged);
    return ok;
}
static bool search_match(struct telemetry *t, const char *text, const char *path,
                         int offset, int count, const char *domain) {
    struct json_object *snapshot = telemetry_snapshot(t,1,offset,text,path);
    struct json_object *rows = json_object_object_get(snapshot,"rows");
    struct json_object *row = json_object_array_get_idx(rows,0);
    const char *found = json_object_get_string(json_object_object_get(row,"domain"));
    bool ok = json_object_get_int(json_object_object_get(snapshot,"filtered")) == count &&
        json_object_get_int(json_object_object_get(snapshot,"capacity")) == 1024 &&
        json_object_get_int(json_object_object_get(snapshot,"retained")) == 1024 &&
        (domain ? found && !strcmp(domain,found) : !row);
    bool filtered=*text || *path;
    struct journal_view *view=telemetry_pin(t,filtered ? 0 : (size_t)offset,filtered ? SIZE_MAX : 1);
    char *wire=view ? telemetry_journal_page(view,1,offset,text,path) : NULL;
    telemetry_unpin(view);
    struct json_object *compact=wire ? json_tokener_parse(wire) : NULL;
    ok=ok && compact && json_object_equal(rows,json_object_object_get(compact,"rows")) &&
       json_object_get_int(json_object_object_get(compact,"filtered"))==count;
    free(wire);
    json_object_put(compact);
    json_object_put(snapshot);
    return ok;
}
int main(void) {
    if (!counters_match()) return 4;
    struct telemetry t;
    telemetry_init(&t);
    t.logging = true;
    for (unsigned i = 0; i <= DNS_JOURNAL_CAPACITY; i++) {
        struct json_object *event = json_object_new_object();
        char domain[64]; snprintf(domain, sizeof(domain), "domain-%u.test", i);
        json_string(event,"domain",domain); json_string(event,"peer","192.168.1.1");
        json_string(event,"path","cache"); json_string(event,"rcode","NOERROR");
        json_string(event,"type","A");
        struct json_object *answers = json_object_new_array();
        json_object_object_add(event,"answers",answers);
        json_object_array_add(answers,json_object_new_string("192.0.2.25"));
        if (i == 1 || i == DNS_JOURNAL_CAPACITY) {
            json_object_array_add(answers,json_object_new_string("CNAME cdn-alias.test"));
            json_object_array_add(answers,json_object_new_string("2001:db8::a"));
        }
        telemetry_record(&t,event); json_object_put(event);
    }
    if (!search_match(&t,"domain-0.test","",0,0,NULL) ||
        !search_match(&t,"DOMAIN-1.TEST","",0,1,"domain-1.test") ||
        !search_match(&t,"ALIAS.TEST","cache",1,2,"domain-1.test") ||
        !search_match(&t,"DB8::A","",1,2,"domain-1.test") ||
        !search_match(&t,"192.0.2.25","",1023,1024,"domain-1.test") ||
        !search_match(&t,"192.168.1.1","",1023,1024,"domain-1.test") ||
        !search_match(&t,"alias.test","hosts",0,0,NULL)) {
        fprintf(stderr,"Journal capacity, eviction or search results are incorrect\n");
        telemetry_clear(&t);
        return 5;
    }
    /* Export owns its bytes across ring eviction and clear. Nested diagnostics
     * and escaped strings must survive both the page and the full download. */
    struct json_object *special=json_tokener_parse(
        "{\"domain\":\"unique.test\",\"diagnostic\":true,\"path\":\"group\","
        "\"attempts\":[{\"ok\":false,\"ms\":1.25}]}");
    if (!special) return 7;
    json_string(special,"error","quoted \"TLS\"");
    telemetry_record(&t,special);
    char *exported=telemetry_journal_export(&t);
    struct json_object *page=telemetry_snapshot(&t,50,0,"*unique*","group");
    struct json_object *page_rows=json_object_object_get(page,"rows");
    bool same=json_object_array_length(page_rows)==1 &&
        json_object_equal(special,json_object_array_get_idx(page_rows,0));
    json_object_put(page);
    if (!exported || !same) return 8;
    long baseline = -1;
    for (unsigned i = 0; i < 5100; i++) {
        struct json_object *snapshot = telemetry_snapshot(&t,50,0,"","");
        const char *wire = json_object_to_json_string_ext(snapshot, JSON_C_TO_STRING_PLAIN);
        if (!wire || strlen(wire) < 1000) return 2;
        struct json_object *parsed = json_tokener_parse(wire);
        if (!parsed) return 3;
        json_object_put(parsed); json_object_put(snapshot);
        if (i == 999) baseline = resident_kib();
    }
    long final = resident_kib();
    struct journal_view *held=telemetry_pin(&t,0,1);
    telemetry_clear(&t);
    char *pinned=held ? telemetry_export_view(held) : NULL;
    telemetry_unpin(held);
    struct json_object *saved=pinned ? json_tokener_parse(pinned) : NULL;
    if (!saved || !json_object_equal(special,json_object_array_get_idx(saved,0))) return 10;
    free(pinned);
    json_object_put(saved);
    struct json_object *download=json_tokener_parse(exported);
    free(exported);
    if (!download || json_object_array_length(download)!=DNS_JOURNAL_CAPACITY ||
        !json_object_equal(special,json_object_array_get_idx(download,0))) return 9;
    json_object_put(special);
    json_object_put(download);
    if (t.used || t.next || t.total != DNS_JOURNAL_CAPACITY+1) return 6;
    long allowance = 1024;
#if defined(__SANITIZE_ADDRESS__) || defined(SDM_CLANG_ASAN)
    /* ASan's allocation metadata/shadow pages are outside the release heap. */
    allowance = 4096;
#endif
    if (baseline < 0 || final < 0 || final - baseline > allowance) {
        fprintf(stderr,"Repeated JSON snapshots grow RSS: %ld -> %ld KiB\n",baseline,final);
        return 1;
    }
    printf("5100 JSON snapshots: RSS %ld -> %ld KiB; stable\n",baseline,final);
    return 0;
}
