/* SPDX-License-Identifier: MIT */
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#include "manager.h"
#include <sys/socket.h>
#include <assert.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int fake_dns(struct upstream *, const struct bootstrap_servers *, const char *,
                    const uint8_t *, size_t, uint8_t[DNS_MAX_PACKET], size_t *, uint64_t);
static int fake_https(struct manager *, const char *, const char *, uint64_t,
                      struct buffer *, int *, bool *, size_t,const char *);
static int fake_exec(const char *, char *const[], struct buffer *, unsigned);
static J *fake_ipc(struct manager *, const char *, const char *, J *);
static int fake_list(struct manager *, const char *, J *, bool, struct buffer *, J **, int *);
static unsigned fake_elapsed, cold_full, cold_peer;
static uint64_t fake_now(void) { return 60000+fake_elapsed; }
#define dns_now_ms fake_now
#define upstream_exchange fake_dns
#define m_https_probe fake_https
#define m_exec_stdout fake_exec
#define m_ipc fake_ipc
#define m_fetch_dns_list fake_list
#include "../../manager/src/ai_catalog.c"
#include "../../manager/src/ai_probe.c"
#include "../../manager/src/ai_history.c"
#include "../../manager/src/ai_dns.c"
#define scan(...) scan_route(__VA_ARGS__,ROUTINE)
#undef dns_now_ms
#undef upstream_exchange
#undef m_https_probe
#undef m_exec_stdout
#undef m_ipc
#undef m_fetch_dns_list

static const char fast[] = "https://fast.example.net/dns-query";
static const char full[] = "https://full.example.net/dns-query";
static const char reserve[] = "https://reserve.example.net/dns-query";
static unsigned ipv6_checks, scans, reloads;
static bool expect_sample,unstable,no_spare,partial_pool,slow_transport,expect_early_refill;
static bool full_down, reserve_down, ipv6_only, ipv6_block, service_down;
static uint64_t signal_ms, wake_ms;
static unsigned sample_rcode;
enum aaaa_fixture { PUBLIC_V6, NO_V6_SOA, BARE, OPT_ONLY, ZERO_V6, REFUSAL, TIMEOUT };
static enum aaaa_fixture full_web, full_api;
static unsigned dns_checks;
static bool isolation_fixture;
static bool mixed_region, gemini_full_block, deny_second_web_ip;
static bool gemini_region_block, gemini_region_unknown, gemini_region_absent;
static bool gemini_unrelated_answer;
static const char *gemini_region_override;
static bool gemini_two_v6, gemini_first_v6_timeout, gemini_first_v6_cert;
static unsigned gemini_second_v6_calls, gemini_shell_delay, gemini_region_delay;
static const char *gemini_second_region;
static const char *challenge_url;
static bool challenge_new_ip, challenge_private_ip, challenge_region_denied;
static unsigned primary_dns_checks;
static const char *uncertain_web, *denied_web;
static bool claude_trace_challenge;
static enum evidence grok_evidence=AI_CONFIRMED;
static const char sample_name[] = "ws.chatgpt.com";
static const char *incident_host = sample_name;
static bool catalog_outage, independent_down;
static int standby_https_error;
static unsigned failures_left, calls;
static uint64_t latest_deadline;
static unsigned incident_checks;
static const char *running_url = "";
static const char grok_url[] = "tls://grok.example.net";
static bool grok_phase;
static unsigned fetched;
static const char catalog_fixture[] = "{\"schema\":2,\"providers\":[{\"id\":\"full\",\"name\":\"Full\","
    "\"endpoints\":[{\"protocol\":\"doh\",\"url\":\"https://full.example.net/dns-query\"}]}]}";

static int fake_dns(struct upstream *server, const struct bootstrap_servers *boot, const char *ca,
                    const uint8_t *query, size_t size, uint8_t wire[DNS_MAX_PACKET],
                    size_t *length, uint64_t deadline) {
    (void)boot; (void)ca; (void)deadline;
    struct dns_question question;
    assert(server->public_only && !dns_question(query, size, &question));
    dns_checks++;
    bool v6 = question.type == 28;
    if (v6) ipv6_checks++;
    bool first = !strcmp(server->url, fast), preferred = !strcmp(server->url, full);
    if (preferred) primary_dns_checks++;
    if (preferred && cold_full) { fake_elapsed+=cold_full; cold_full=0; }
    if (!strcmp(server->url,"tls://peer.example.net") && cold_peer) { fake_elapsed+=cold_peer; cold_peer=0; }
    if (independent_down && (!strcmp(server->url,reserve) || !strncmp(server->url,"tls://extra",11)))
        return -1;
    if (catalog_outage && !preferred) { server->health.timed_out = true; return -1; }
    if ((first && !strcmp(question.name, "generativelanguage.googleapis.com")) ||
        (preferred && full_down) || (!first && !preferred && reserve_down) || (ipv6_only && !v6))
        return -1;
    memcpy(wire, query, size);
    server->health.timed_out = false;
    if (!strcmp(question.name, incident_host)) {
        assert(deadline == fake_now() + AI_EXCHANGE_MS);
        incident_checks++;
    }
    if (preferred && !strcmp(question.name, incident_host) && sample_rcode == 16) {
        server->health.timed_out = true;
        return -1;
    }
    if (preferred && !strcmp(question.name, incident_host) && sample_rcode) {
        dns_put16(wire + 2, (uint16_t)(0x8180 | sample_rcode));
        *length = size;
        return 0;
    }
    dns_put16(wire + 2, 0x8180);
    enum aaaa_fixture fixture = PUBLIC_V6;
    if (preferred && v6) {
        if (!strcmp(question.name, "gemini.google.com")) fixture = full_web;
        if (!strcmp(question.name, "generativelanguage.googleapis.com")) fixture = full_api;
    }
    if (fixture == TIMEOUT) { server->health.timed_out = true; return -1; }
    if (fixture == REFUSAL) {
        dns_put16(wire + 2, 0x8185); *length = size;
        return UPSTREAM_DNS_ERROR;
    }
    if (fixture == BARE || fixture == OPT_ONLY || fixture == NO_V6_SOA) {
        *length = size;
        if (fixture == NO_V6_SOA) {
            dns_put16(wire + 8, 1);
            dns_put16(wire + size, 0xc00c);
            dns_put16(wire + size + 2, 6);
            dns_put16(wire + size + 4, 1);
            dns_put32(wire + size + 6, 60);
            dns_put16(wire + size + 10, 22);
            memset(wire + size + 12, 0, 22);
            *length += 34;
        } else if (fixture == OPT_ONLY) {
            dns_put16(wire + 10, 1);
            memset(wire + size, 0, 11);
            dns_put16(wire + size + 1, 41);
            dns_put16(wire + size + 3, 1232);
            *length += 11;
        }
        return 0;
    }
    dns_put16(wire + 6, 1);
    dns_put16(wire + size, 0xc00c);
    dns_put16(wire + size + 2, question.type);
    dns_put16(wire + size + 4, 1);
    dns_put32(wire + size + 6, 60);
    dns_put16(wire + size + 10, v6 ? 16 : 4);
    const char *address = preferred ? (v6 ? "2606:4700:4700::1001" : "1.0.0.1") :
                                      (v6 ? "2606:4700:4700::1111" : "1.1.1.1");
    if (!preferred && !v6 && challenge_new_ip && !strcmp(question.name,"gemini.google.com")) address="8.8.8.8";
    if (fixture == ZERO_V6) address = "::";
    assert(inet_pton(v6 ? AF_INET6 : AF_INET, address,
                      wire + size + 12) == 1);
    *length = size + 12 + (v6 ? 16 : 4);
    if (gemini_two_v6 && v6 && (!strcmp(question.name,"gemini.google.com") ||
                               !strcmp(question.name,"generativelanguage.googleapis.com"))) {
        memcpy(wire+*length,wire+size,28);
        assert(inet_pton(AF_INET6,"2001:4860:4860::8888",wire+*length+12)==1);
        dns_put16(wire+6,2);
        *length+=28;
    }
    if (gemini_unrelated_answer && !strcmp(question.name,"gemini.google.com")) {
        /* Replace the owner with the unrelated name at the end of the question. */
        size_t owner=12;
        owner+=wire[owner]+1;
        dns_put16(wire+size,(uint16_t)(0xc000|owner));
    }
    if (challenge_private_ip && !preferred && !v6 && !strcmp(question.name,"gemini.google.com")) {
        memcpy(wire+*length,wire+size,16);
        assert(inet_pton(AF_INET,"192.168.1.1",wire+*length+12)==1);
        dns_put16(wire+6,2);
        *length+=16;
    }
    if ((mixed_region || deny_second_web_ip) && !v6 && !strcmp(question.name, "chatgpt.com")) {
        memcpy(wire + *length, wire + size, 16);
        assert(inet_pton(AF_INET, "8.8.8.8", wire + *length + 12) == 1);
        dns_put16(wire + 6, 2);
        *length += 16;
    }
    server->health.latency_ms = first ? 1 : preferred ? 10 : 30;
    return 0;
}

static const char gemini_api_fixture[] =
    "{\"error\":{\"code\":400,\"status\":\"INVALID_ARGUMENT\",\"details\":["
    "{\"@type\":\"type.googleapis.com/google.rpc.ErrorInfo\",\"reason\":\"API_KEY_INVALID\","
    "\"domain\":\"googleapis.com\",\"metadata\":{\"service\":\"generativelanguage.googleapis.com\"}}]}}";
static const char gemini_shell_fixture[] =
    "<base href=\"https://gemini.google.com/\"><meta name=\"application-name\" content=\"Gemini\">"
    "<link rel=\"manifest\" href=\"_/BardChatUi/manifest.json\"><script>window.WIZ_global_data={};</script>";

static void region_fixture(struct buffer *body,const char *id,const char *country,const char *source,bool flag) {
    char frame[512];
    int n=snprintf(frame,sizeof(frame),
        "[[\"wrb.fr\",\"%s\",\"[[\\\"%s\\\",\\\"%s\\\",%s,null]]\",null,null,null,\"generic\"],"
        "[\"di\",55]]",id,country,source,flag?"true":"false");
    assert(n>0 && (size_t)n<sizeof(frame));
    assert(!m_printf(body,")]}'\n\n%d\n%s\n25\n[[\"e\",4,null,null,453]]\n",n+2,frame));
}

static int fake_https(struct manager *m, const char *url, const char *ip, uint64_t end,
                      struct buffer *body, int *status, bool *challenge, size_t prefix_limit,const char *form) {
    if (isolation_fixture)
        return m_https_probe(m,url,ip,dns_now_ms()+3000,body,status,challenge,prefix_limit,form);
    (void)m; (void)end;
    assert(m_public(ip));
    assert(body);
    calls++;
    latest_deadline=end;
    if (gemini_two_v6 && strstr(url,"google") && strchr(ip,':')) {
        if (!strcmp(ip,"2001:4860:4860::8888")) gemini_second_v6_calls++;
        else if (gemini_first_v6_cert) return PROBE_CERT;
        else if (gemini_first_v6_timeout) {
            assert(end>=fake_now());
            fake_elapsed+=(unsigned)(end-fake_now());
            return PROBE_TCP;
        }
    }
    if (failures_left) {
        failures_left--;
        return PROBE_TLS_RETRY;
    }
    if (standby_https_error && (!strcmp(ip,"1.1.1.1") || strstr(ip,"::1111"))) {
        m_error(m,"OpenSSL SSL_connect: test failure");
        return standby_https_error;
    }
    if (challenge_url && !strcmp(url,challenge_url) && strcmp(ip,"1.0.0.1") && !strstr(ip,"::1001")) {
        bool gemini=strstr(url,"gemini.google.com")!=NULL;
        const char *page=gemini ? "https://www.google.com/sorry/index" : "<title>Just a moment...</title>";
        *status=gemini ? 302 : 429;
        *challenge=!gemini;
        if (challenge_region_denied && gemini && !strchr(ip,':')) {
            *status=451;
            page="Gemini isn't supported in your country";
        }
        assert(!m_buffer(body,page,strlen(page)));
        return 0;
    }
    if (catalog_outage) {
        *status = 403;
        const char *page = "location is not supported";
        if (strstr(url, "/cdn-cgi/trace")) { *status = 200; page = "loc=RU\n"; }
        if (strstr(url, "openrouter.ai")) *status=451;
        if (strstr(url, "grok.com")) page = "<p>This service is not available in your region.</p>";
        assert(!m_buffer(body, page, strlen(page)));
        return 0;
    }
    if (service_down && strstr(url, "chatgpt.com") &&
        (!strcmp(ip, "1.0.0.1") || strstr(ip, "::1001"))) {
        *status = 503;
        return 0;
    }
    if (strstr(url, "/cdn-cgi/trace")) {
        if (claude_trace_challenge && strstr(url, "claude.ai")) {
            *status = 403;
            *challenge = true;
            return 0;
        }
        *status = 200;
        const char *text = ((ipv6_block && strchr(ip, ':')) || (mixed_region && !strcmp(ip, "8.8.8.8")))
                            ? "loc=RU\n" : "loc=DE\n";
        assert(!m_buffer(body, text, strlen(text)));
    } else if (strstr(url,"/_/BardChatUi/data/batchexecute")) {
        assert(form && !strcmp(form,gemini_location_form) && prefix_limit==0);
        if (gemini_region_delay) {
            if (fake_now()+gemini_region_delay>end) {
                fake_elapsed+=(unsigned)(end-fake_now());
                return PROBE_TLS_RETRY;
            }
            fake_elapsed+=gemini_region_delay;
        }
        *status=200;
        if (gemini_region_absent) {
            assert(!m_buffer(body,"{}",2));
            return 0;
        }
        const char *country=gemini_region_override ? gemini_region_override : "Germany";
        if (gemini_region_block && !strcmp(ip,"1.0.0.1")) country="Moscow, Russia";
        if (gemini_region_unknown && !strcmp(ip,"1.0.0.1")) country="Unknown";
        if (gemini_second_region && !strcmp(ip,"2001:4860:4860::8888")) country=gemini_second_region;
        region_fixture(body,"K4WWud",country,"SWML_DESCRIPTION_FROM_YOUR_INTERNET_ADDRESS",false);
    } else if (strstr(url, "gemini.google.com/app?hl=en")) {
        assert(!form);
        assert(prefix_limit == (96U << 10));
        if (gemini_shell_delay) {
            if (fake_now()+gemini_shell_delay>end) {
                fake_elapsed+=(unsigned)(end-fake_now());
                return PROBE_TLS_RETRY;
            }
            fake_elapsed+=gemini_shell_delay;
        }
        *status = 200;
        bool blocked = gemini_full_block && !strcmp(ip, "1.0.0.1");
        const char *page = blocked ? "BardChatUi \\\"45631641\\\":false," : gemini_shell_fixture;
        assert(!m_buffer(body, page, strlen(page)));
    } else if (strstr(url, "generativelanguage.googleapis.com")) {
        *status = 400;
        assert(!m_buffer(body, gemini_api_fixture, strlen(gemini_api_fixture)));
    } else if (strstr(url,"openrouter.ai/api/")) {
        const char *models="{\"data\":{\"count\":12}}";
        *status=200; assert(!m_buffer(body,models,strlen(models)));
    } else if (strstr(url, "grok.com/rest/app-chat/conversations")) {
        const char *reply = "{\"code\":16,\"message\":\"No credentials presented. [WKE=unauthenticated:no-credentials]\"}";
        *status = 401;
        if (grok_evidence == AI_BLOCKED) {
            *status = 403;
            reply = "<p>This service is not available in your region.</p>";
        } else if (grok_evidence == AI_UNKNOWN) {
            *status = 403;
            *challenge = true;
            reply = "<title>Just a moment...</title>";
        } else if (grok_evidence == AI_FAILED) reply = "{\"error\":\"unauthorized\"}";
        assert(!m_buffer(body, reply, strlen(reply)));
    } else {
        const char *page = NULL;
        *status = 200;
        if (!strcmp(url, "https://chatgpt.com/")) {
            assert(prefix_limit == (32U << 10));
            page = "<title>ChatGPT</title> {\"sessionRefreshOrigin\":\"https://chatgpt.com\",\"provider\":\"openai\"}";
            if (deny_second_web_ip && !strcmp(ip, "8.8.8.8")) {
                *status = 403;
                page = "{\"error\":{\"code\":\"unsupported_country_region_territory\"}}";
            }
        } else if (!strcmp(url, "https://claude.ai/login")) {
            assert(prefix_limit == (96U << 10));
            page = "<title>Claude</title><form><input type=\"email\"></form>";
        } else {
            if (!strcmp(url,"https://openrouter.ai/")) page="<title>OpenRouter</title>";
            else {
            assert(!strcmp(url, "https://grok.com/") && prefix_limit == (32U << 10));
            page = "<title>Grok</title><link rel=\"canonical\" href=\"https://grok.com\"/>";
            }
        }
        if (denied_web && strstr(url, denied_web)) {
            if (strstr(url, "claude.ai")) {
                *status = 302;
                page = "https://claude.com/app-unavailable-in-region#_";
            } else {
                page = "<title>Grok</title><p>This service is not available in your region.</p>";
            }
        }
        if (uncertain_web && strstr(url, uncertain_web) && (!strcmp(ip, "1.0.0.1") || strstr(ip, "::1001"))) {
            *status = 403;
            *challenge = true;
            page = "<title>Just a moment...</title>";
        }
        assert(!m_buffer(body, page, strlen(page)));
    }
    return 0;
}

bool m_manager_stopping(void) { return false; }
static int scan_failure;
static int fake_exec(const char *path, char *const args[], struct buffer *out, unsigned limit) {
    assert(!strcmp(path, "/proc/self/exe") && !strcmp(args[1], "ai-dns-scan") &&
           !strcmp(args[4], grok_phase ? "79" : "7") && limit == AI_SCAN_SECONDS);
    scans++;
    if (scan_failure==1) return -1;
    if (scan_failure==2) return m_buffer(out,"{}",2);
    if (scan_failure==3) {
        char *child[]={"/proc/self/exe","--probe-log",NULL};
        return m_exec_stdout(child[0],child,out,5);
    }
    if (expect_sample) assert(args[5] && !strcmp(args[5], sample_name) && !strcmp(args[6], "65"));
    const char *flag=args[expect_sample ? 7 : 5];
    if (slow_transport) assert(flag && !strcmp(flag,"--transport"));
    else if (unstable) assert(flag && !strcmp(flag,"--degraded"));
    else if (expect_early_refill) assert(flag && !strcmp(flag,"--refill-only"));
    else if (no_spare || partial_pool) assert(flag && !strcmp(flag,"--refill"));
    else assert(!flag);
    J *row = json_object_new_object();
    m_text(row, "url", grok_phase ? grok_url : full);
    m_text(row, "phase", "ready");
    m_add(row,"probe",m_json_parse("{\"stability\":100,\"recent_checks\":\"00\"}"));
    m_num(row, "next", time(NULL) + AI_HEALTH_SECONDS);
    m_num(row, "next_refill", 0);
    const char *data = json_object_to_json_string_ext(row, JSON_C_TO_STRING_PLAIN);
    int result = m_buffer(out, data, strlen(data));
    json_object_put(row);
    return result;
}

static J *fake_ipc(struct manager *m, const char *method, const char *path, J *body) {
    (void)m; (void)method; (void)body;
    J *reply = json_object_new_object();
    if (!strcmp(path, "/ai-profiles")) {
        m_num(reply, "profiles", 1U << 7);
        m_text(reply, "7", running_url);
        if (grok_phase) m_num(reply, "profiles_grok", UINT64_C(1) << 39);
        if (wake_ms || unstable || no_spare || partial_pool || slow_transport) {
            J *all=json_object_new_object(), *stats=json_object_new_object();
            m_num(stats,"client_exchanges",290);
            m_num(stats,"client_timeouts",3);
            m_flag(stats,"unstable",unstable);
            m_flag(stats,"slow_transport",slow_transport);
            if (partial_pool) m_add(stats,"available",m_json_parse("[\"https://reserve.example.net/dns-query\"]"));
            if (no_spare) m_add(stats,"available",json_object_new_array());
            m_num(stats,"wake_ms",(int64_t)wake_ms);
            m_add(all,"7",stats);
            m_add(reply,"statistics",all);
        }
        if (signal_ms) {
            J *errors = json_object_new_object(), *sample = json_object_new_object();
            m_text(sample, "name", sample_name);
            m_num(sample, "type", 65);
            m_num(sample, "at_ms", (int64_t)signal_ms);
            m_add(errors, "7", sample);
            m_add(reply, "errors", errors);
        }
    } else {
        assert(!strcmp(path, "/ai-routes"));
        reloads++;
        running_url = full;
    }
    return reply;
}

static int fake_list(struct manager *m, const char *url, J *previous, bool force,
                     struct buffer *body, J **metadata, int *code) {
    (void)m;
    assert(!strcmp(url, AI_CATALOG_URL) && !force);
    fetched++;
    *metadata = json_object_new_object();
    m_text(*metadata, "etag", "fixture-etag");
    assert(fetched == 1 || !strcmp(m_str(previous, "etag"), "fixture-etag"));
    if (fetched == 3) {
        *code = 304;
        return 0;
    }
    if (fetched == 4) return -1;
    *code = 200;
    const char *data = fetched == 1 ? catalog_fixture : "{\"schema\":2,\"providers\":[]}";
    return m_buffer(body, data, strlen(data));
}

static void check_gemini_alias(uint8_t *wire) {
    size_t pos = dns_make_question(wire, "gemini.google.com", 28, 1);
    struct dns_question q;
    assert(!dns_question(wire, pos, &q));
    dns_put16(wire + 2, 0x8180);
    dns_put16(wire + 6, 2);
    /* Put the target address before the CNAME to exercise unordered answers. */
    size_t target = pos;
    memcpy(wire + pos, "\x05" "other\x03" "net", 11);
    pos += 11;
    dns_put16(wire + pos, 28); dns_put16(wire + pos + 2, 1);
    dns_put32(wire + pos + 4, 60); dns_put16(wire + pos + 8, 16);
    assert(inet_pton(AF_INET6, "2606:4700:4700::1111", wire + pos + 10) == 1);
    pos += 26;
    dns_put16(wire + pos, 0xc00c); dns_put16(wire + pos + 2, 5);
    dns_put16(wire + pos + 4, 1); dns_put32(wire + pos + 6, 60);
    dns_put16(wire + pos + 10, 2); dns_put16(wire + pos + 12, (uint16_t)(0xc000 | target));
    assert(!dns_validate(wire, pos + 14) && gemini_aaaa(wire, pos + 14, &q) == AAAA_GOOD);
    dns_put16(wire + pos + 12, 0xc00c);
    assert(gemini_aaaa(wire, pos + 14, &q) == AAAA_POOR); /* self-referential alias */
    dns_put16(wire + 6, 1);
    assert(gemini_aaaa(wire, pos, &q) == AAAA_POOR); /* unrelated AAAA alone */
}

static void check_gemini_selection(struct manager *m, struct bootstrap_servers *boot, uint8_t *wire,
                                   J *catalog, struct dns_question *sample) {
    struct ai_probe probe;
    struct buffer region={0};
    char country[64];
    static const char source[]="SWML_DESCRIPTION_FROM_YOUR_INTERNET_ADDRESS";
    region_fixture(&region,"K4WWud","Berlin, Germany",source,false);
    assert(gemini_location_evidence(200,&region,false,country)==AI_CONFIRMED && !strcmp(country,"Germany"));
    assert(gemini_location_evidence(302,&region,false,country)==AI_UNKNOWN);
    assert(gemini_location_evidence(429,&region,false,country)==AI_UNKNOWN);
    assert(gemini_location_evidence(200,&region,true,country)==AI_UNKNOWN);
    assert(!m_buffer(&region,"1\n{}",4)); /* valid first result, malformed trailer */
    assert(gemini_location_evidence(200,&region,false,country)==AI_UNKNOWN);
    free(region.data);
    static const struct { const char *place,*country; enum evidence expected; } aliases[]={
        {"New York, USA","United States",AI_CONFIRMED},
        {"New York, us ","United States",AI_CONFIRMED},
        {"New York, U.S.A.","United States",AI_CONFIRMED},
        {"United States of America","United States",AI_CONFIRMED},
        {"Berlin, DEU","Germany",AI_CONFIRMED},
        {"London, UK","United Kingdom",AI_CONFIRMED},
        {"Seoul, Korea, Republic of","South Korea",AI_CONFIRMED},
        {"Curacao","Curaçao",AI_CONFIRMED},
        {"Hong Kong SAR","Hong Kong",AI_BLOCKED},
        {"Pyongyang, Korea, Democratic People's Republic of","North Korea",AI_BLOCKED},
        {"Moscow, RUS","Russia",AI_BLOCKED},
        {"RU","Russia",AI_BLOCKED},
        {"Syria","Syria",AI_BLOCKED},
        {"Saint Martin","Saint Martin",AI_BLOCKED},
    };
    for (size_t i=0;i<sizeof(aliases)/sizeof(*aliases);i++) {
        region=(struct buffer){0};
        region_fixture(&region,"K4WWud",aliases[i].place,source,false);
        assert(gemini_location_evidence(200,&region,false,country)==aliases[i].expected);
        assert(!strcmp(country,aliases[i].country));
        free(region.data);
    }
    unsigned supported=0;
    for (size_t i=0;i<sizeof(gemini_regions)/sizeof(*gemini_regions);i++) {
        const struct gemini_region *entry=&gemini_regions[i];
        assert(gemini_region_lookup(entry->name)==entry);
        assert(gemini_region_lookup(entry->alpha2)==entry);
        assert(gemini_region_lookup(entry->alpha3)==entry);
        supported+=entry->supported;
    }
    assert(supported==230 && sizeof(gemini_regions)/sizeof(*gemini_regions)==250);
    for (size_t i=0;i<sizeof(gemini_region_aliases)/sizeof(*gemini_region_aliases);i++)
        assert(gemini_region_lookup(gemini_region_aliases[i].name)==
               gemini_region_lookup(gemini_region_aliases[i].canonical));
    static const struct {
        const char *id,*place,*source;
        bool flag;
        enum evidence expected;
    } cases[]={
        {"K4WWud","Starokorsunskaya, Krasnodar Krai, Russia",source,false,AI_BLOCKED},
        {"K4WWud","Hong Kong",source,false,AI_BLOCKED},
        {"K4WWud","France",source,false,AI_CONFIRMED},
        {"K4WWud","Unknown Germany",source,false,AI_UNKNOWN},
        {"K4WWud","New York, ZZ",source,false,AI_UNKNOWN},
        {"K4WWud","Unknown USA",source,false,AI_UNKNOWN},
        {"K4WWud","New York, USA","SWML_DESCRIPTION_FROM_YOUR_LOCATION",false,AI_UNKNOWN},
        {"K4WWud","Germany","SWML_DESCRIPTION_FROM_YOUR_LOCATION",false,AI_UNKNOWN},
        {"K4WWud","Germany",source,true,AI_UNKNOWN},
        {"OtherRPC","Germany",source,false,AI_UNKNOWN},
    };
    for (size_t i=0;i<sizeof(cases)/sizeof(*cases);i++) {
        region=(struct buffer){0};
        region_fixture(&region,cases[i].id,cases[i].place,cases[i].source,cases[i].flag);
        assert(gemini_location_evidence(200,&region,false,country)==cases[i].expected);
        free(region.data);
    }
    region=(struct buffer){0};
    assert(!m_buffer(&region,"{\"country\":\"Germany\"}",21));
    assert(gemini_location_evidence(200,&region,false,country)==AI_UNKNOWN);
    free(region.data);
    assert(http_evidence(AI_GOOGLE_API,400,gemini_api_fixture,false)==AI_CONFIRMED);
    assert(http_evidence(AI_GOOGLE_API,400,"API_KEY_INVALID",false)!=AI_CONFIRMED);
    for (int site = 0; site <= 1; site++) {
        enum aaaa_fixture *fixture = site ? &full_web : &full_api;
        for (*fixture = PUBLIC_V6; *fixture <= TIMEOUT; (*fixture)++) {
            unsigned before = dns_checks;
            assert(candidate_score(m, full, DNS_AI_GEMINI, boot, wire, &probe, NULL, false, NULL));
            assert(dns_checks == before + 4); /* A + AAAA, site and API */
            enum aaaa_quality expected = *fixture == TIMEOUT ? AAAA_UNKNOWN :
                *fixture <= NO_V6_SOA ? AAAA_GOOD : AAAA_POOR;
            assert(gemini_quality(&probe) == expected);
        }
        *fixture = PUBLIC_V6;
    }
    assert(http_evidence(AI_GEMINI_WEB, 200, "Gemini пока не поддерживается в вашей стране", false) == AI_BLOCKED);
    assert(http_evidence(AI_GEMINI_WEB, 200, "BardChatUi", false) == AI_UNKNOWN);
    assert(http_evidence(AI_GEMINI_WEB,200,"BardChatUi \\\"45631641\\\":true,",false)==AI_UNKNOWN);
    assert(http_evidence(AI_GEMINI_WEB, 302, "", false) == AI_UNKNOWN);
    assert(candidate_score(m,full,DNS_AI_GEMINI,boot,wire,&probe,NULL,false,NULL));
    assert(!strcmp(probe.gemini_region,"Germany"));
    /* A slow first IPv6 address cannot consume the second address's time. */
    unsigned started=fake_elapsed;
    gemini_two_v6=gemini_first_v6_timeout=ipv6_only=true;
    gemini_second_v6_calls=0;
    assert(candidate_score(m,full,DNS_AI_GEMINI,boot,wire,&probe,NULL,false,NULL));
    assert(gemini_second_v6_calls==3 && probe.timeouts==2 && probe.unverified_target);
    assert(!strcmp(probe.targets[AI_GOOGLE_API][3],"2001:4860:4860::8888"));
    assert(!strcmp(probe.targets[AI_GEMINI_WEB][3],"2001:4860:4860::8888"));
    assert(!strcmp(probe.gemini_region,"Germany"));
    assert(fake_elapsed-started<=candidate_budget(DNS_AI_GEMINI));
    fake_elapsed=started;
    gemini_second_region="Russia";
    assert(!candidate_score(m,full,DNS_AI_GEMINI,boot,wire,&probe,NULL,false,NULL));
    assert(probe.services[2]==AI_BLOCKED);
    fake_elapsed=started;
    gemini_second_region=NULL;
    challenge_url=gemini_location_url;
    assert(!candidate_score(m,full,DNS_AI_GEMINI,boot,wire,&probe,NULL,false,NULL));
    assert(probe.services[2]==AI_UNKNOWN && !*probe.gemini_region);
    challenge_url=NULL;
    fake_elapsed=started;
    gemini_first_v6_timeout=false;
    gemini_second_region="Unknown";
    assert(!candidate_score(m,full,DNS_AI_GEMINI,boot,wire,&probe,NULL,false,NULL));
    assert(probe.services[2]==AI_UNKNOWN && !*probe.gemini_region);
    gemini_second_region=NULL;
    gemini_first_v6_cert=true;
    assert(!candidate_score(m,full,DNS_AI_GEMINI,boot,wire,&probe,NULL,false,NULL));
    assert(probe.https_hard && probe.services[2]==AI_FAILED);
    gemini_first_v6_cert=gemini_two_v6=ipv6_only=false;
    fake_elapsed=started;
    /* A 3.2 s shell and 3.2 s region RPC both fit their own budgets. */
    full_web=NO_V6_SOA;
    gemini_shell_delay=gemini_region_delay=3200;
    assert(candidate_score(m,full,DNS_AI_GEMINI,boot,wire,&probe,NULL,false,NULL));
    assert(fake_elapsed-started==6400 && !strcmp(probe.gemini_region,"Germany"));
    fake_elapsed=started;
    gemini_region_unknown=true;
    assert(!candidate_score(m,full,DNS_AI_GEMINI,boot,wire,&probe,NULL,false,NULL));
    assert(probe.services[2]==AI_UNKNOWN && !*probe.gemini_region);
    gemini_region_unknown=false;
    gemini_shell_delay=gemini_region_delay=0;
    full_web=PUBLIC_V6;
    fake_elapsed=started;
    gemini_region_override="New York, USA";
    assert(candidate_score(m,full,DNS_AI_GEMINI,boot,wire,&probe,NULL,false,NULL));
    assert(!strcmp(probe.gemini_region,"United States"));
    gemini_region_override=NULL;
    J *proofs=json_object_new_object();
    time_t at=time(NULL);
    save_probe(proofs,full,&probe,DNS_AI_GEMINI,true,at);
    J *proof=m_get(proofs,full);
    assert(proof_until(proof,DNS_AI_GEMINI,at)>at);
    m_text(proof,"gemini_region","United States of America");
    assert(proof_until(proof,DNS_AI_GEMINI,at)>at);
    json_object_object_del(proof,"gemini_region");
    assert(!proof_until(proof,DNS_AI_GEMINI,at));
    json_object_put(proofs);
    gemini_region_block=true;
    assert(!candidate_score(m,full,DNS_AI_GEMINI,boot,wire,&probe,NULL,false,NULL));
    assert(probe.services[2]==AI_BLOCKED && !strcmp(probe.gemini_region,"Russia"));
    gemini_region_block=false;
    gemini_region_unknown=true;
    assert(!candidate_score(m,full,DNS_AI_GEMINI,boot,wire,&probe,NULL,false,NULL));
    assert(probe.services[2]==AI_UNKNOWN && !*probe.gemini_region);
    gemini_region_unknown=false;
    gemini_region_absent=true;
    assert(!candidate_score(m,full,DNS_AI_GEMINI,boot,wire,&probe,NULL,false,NULL));
    assert(probe.services[2]==AI_UNKNOWN);
    gemini_region_absent=false;
    gemini_unrelated_answer=true;
    unsigned before_calls=calls;
    assert(!candidate_score(m,full,DNS_AI_GEMINI,boot,wire,&probe,NULL,false,NULL));
    assert(calls==before_calls+2); /* API only, unrelated web addresses never probed. */
    gemini_unrelated_answer=false;
    gemini_full_block = true;
    assert(!candidate_score(m, full, DNS_AI_GEMINI, boot, wire, &probe, NULL, false, NULL));
    assert(probe.services[2] == AI_BLOCKED);
    J *fallback = scan(m, DNS_AI_GEMINI, NULL, catalog, boot, wire, NULL);
    assert(!strcmp(m_str(fallback, "url"), reserve));
    json_object_put(fallback);
    J *legacy=json_object_new_object(), *old_history=json_object_new_object(), *old_spare=json_object_new_object();
    m_text(legacy,"url",full);
    m_num(old_spare,"until",time(NULL)+1800);
    m_add(old_history,reserve,old_spare);
    m_add(legacy,"history",old_history);
    fallback=scan(m,DNS_AI_GEMINI,legacy,catalog,boot,wire,NULL);
    assert(m_bool(fallback,"gemini_region_check") && !strcmp(m_str(fallback,"url"),reserve));
    json_object_put(fallback);
    json_object_put(legacy);
    gemini_full_block = false;
    full_api = BARE;
    J *first = scan(m, DNS_AI_GEMINI, NULL, catalog, boot, wire, NULL);
    assert(!strcmp(m_str(first, "url"), reserve)); /* faster full also passed HTTPS */
    json_object_put(first);
    reserve_down = true;
    first = scan(m, DNS_AI_GEMINI, NULL, catalog, boot, wire, NULL);
    assert(!strcmp(m_str(first, "url"), full)); /* IPv4 still works */
    json_object_put(first);
    reserve_down = false;
    J *seed = json_object_new_object();
    m_text(seed, "url", full);
    first = scan(m, DNS_AI_GEMINI, seed, catalog, boot, wire, NULL);
    assert(!strcmp(m_str(first, "url"), full));
    m_num(first, "next_alternative", 0);
    J *next = scan(m, DNS_AI_GEMINI, first, catalog, boot, wire, NULL);
    assert(!strcmp(m_str(next, "url"), reserve));
    json_object_put(next);
    full_api = TIMEOUT;
    next = scan(m, DNS_AI_GEMINI, first, catalog, boot, wire, NULL);
    assert(!strcmp(m_str(next, "url"), full) && !strcmp(m_str(next, "phase"), "ready"));
    json_object_put(next);
    full_api = NO_V6_SOA;
    sample_rcode = 16;
    J *retry = scan(m, DNS_AI_GEMINI, seed, catalog, boot, wire, sample);
    assert(!strcmp(m_str(retry, "url"), full) && !strcmp(m_str(retry, "phase"), "retry"));
    next = scan(m, DNS_AI_GEMINI, retry, catalog, boot, wire, sample);
    assert(!strcmp(m_str(next, "url"), reserve));
    json_object_put(next);
    sample_rcode = 0;
    next = scan(m, DNS_AI_GEMINI, retry, catalog, boot, wire, NULL);
    assert(!strcmp(m_str(next, "url"), full) && !strcmp(m_str(next, "phase"), "ready"));
    json_object_put(next);
    json_object_put(retry);
    json_object_put(first);
    json_object_put(seed);
    full_api = PUBLIC_V6;
}

static void check_catalog_progress(struct manager *m, struct bootstrap_servers *boot, uint8_t *wire) {
    J *catalog = json_object_new_object(), *providers = json_object_new_array();
    m_num(catalog, "schema", 2);
    m_add(catalog, "providers", providers);
    const char *ids[] = {"same", "others", "working"};
    const unsigned counts[] = {5, 4, 1};
    for (unsigned p = 0; p < 3; p++) {
        J *provider = json_object_new_object(), *ends = json_object_new_array();
        m_text(provider, "id", ids[p]);
        m_text(provider, "name", ids[p]);
        m_add(provider, "endpoints", ends);
        json_object_array_add(providers, provider);
        for (unsigned i = 0; i < counts[p]; i++) {
            char url[80];
            snprintf(url, sizeof(url), "https://r%u-%u.example.net/dns-query", p, i);
            J *endpoint = json_object_new_object();
            m_text(endpoint, "protocol", "doh");
            m_text(endpoint, "url", p == 2 ? full : (p == 0 && i == 0) ? fast : url);
            json_object_array_add(ends, endpoint);
        }
    }
    assert(catalog_valid(catalog));
    J *row = json_object_new_object();
    m_text(row, "url", fast);
    m_num(row, "failures", 2);
    reserve_down = true;
    /* Four failed probes per cycle. Even after backoff expires the same
     * provider must not displace the last (working) catalog endpoint. */
    const int expected_cursor[] = {5, 9, 0};
    for (unsigned cycle = 0; cycle < 3; cycle++) {
        J *next = scan(m, DNS_AI_GEMINI, row, catalog, boot, wire, NULL);
        json_object_put(row);
        row = next;
        assert(m_int(row, "cursor") == expected_cursor[cycle]);
        assert(!strcmp(m_str(row, "url"), cycle == 2 ? full : fast));
        J *history = m_get(row, "history");
        json_object_object_foreach(history, key, record) {
            (void)key;
            m_num(record, "until", m_int(record, "until") - 65);
        }
    }
    assert(!strcmp(m_str(row, "phase"), "ready"));
    reserve_down = false;
    json_object_put(row);
    /* A sweep spanning three workers and more endpoints than the eight-row
     * telemetry history. Only the active provider returns a regional page. */
    catalog_outage = true;
    for (unsigned i = 0; i < DNS_AI_SERVICE_COUNT; i++) {
        unsigned profile = dns_ai_profile_id(1U << i, 0);
        row = json_object_new_object();
        m_text(row, "url", full);
        for (unsigned cycle = 0; cycle < 3; cycle++) {
            J *next = scan(m, profile, row, catalog, boot, wire, NULL);
            json_object_put(row);
            row = next;
            J *search = m_get(row, "search");
            assert(!strcmp(m_str(row, "url"), full) && m_ai_service_failed(row));
            assert(m_int(search, "total") == 10 && m_int(search, "region") == 1);
            assert(m_int(search, "timeout") == (cycle == 2 ? 9 : 4 * (cycle + 1)));
            assert(m_bool(search, "complete") == (cycle == 2));
        }
        assert(json_object_object_length(m_get(row, "history")) <= 8);
        /* Following the complete sweep a foreign provider can recover even
         * while the assigned one remains down. Advance only its backoff. */
        catalog_outage = false;
        full_down = true;
        J *elapsed = m_copy(row);
        J *until = m_get(m_get(elapsed, "sweep"), "until");
        json_object_array_put_idx(until, 1, json_object_new_int64(0));
        J *cooled = m_get(m_get(elapsed,"history"),"https://r0-1.example.net/dns-query");
        if (cooled) m_num(cooled,"until",0);
        J *restored = scan(m, profile, elapsed, catalog, boot, wire, NULL);
        assert(!strcmp(m_str(restored,"phase"),"ready") &&
               !strcmp(m_str(restored,"url"),"https://r0-1.example.net/dns-query"));
        json_object_put(restored);
        json_object_put(elapsed);
        /* Reordering/replacing catalog entries must not inherit their verdicts. */
        J *replacement = m_json_parse(catalog_fixture);
        J *changed = scan(m, profile, row, replacement, boot, wire, NULL);
        assert(m_int(m_get(changed,"search"),"total") == 1);
        assert(!m_int(m_get(changed,"search"),"region"));
        json_object_put(changed);
        json_object_put(replacement);
        full_down = false;
        J *healthy = scan(m, profile, row, catalog, boot, wire, NULL);
        assert(!strcmp(m_str(healthy,"phase"),"ready") && !m_get(healthy,"search"));
        json_object_put(healthy);
        json_object_put(row);
        catalog_outage = true;
    }
    catalog_outage = false;
    json_object_put(catalog);
}

static void check_partial_recovery(struct manager *m, struct bootstrap_servers *boot, uint8_t *wire) {
    J *catalog = m_json_parse(catalog_fixture);
    const char *hosts[] = {"ws.chatgpt.com", "api.anthropic.com", "aistudio.google.com", "api.x.ai", "models.openrouter.ai"};
    for (unsigned i = 0; i < DNS_AI_SERVICE_COUNT; i++) {
        unsigned profile = dns_ai_profile_id(1U << i, 0);
        struct dns_question sample = {.type=1, .class_id=1};
        strcpy(sample.name, hosts[i]);
        incident_host = hosts[i];
        J *seed = json_object_new_object();
        m_text(seed, "url", full);
        sample_rcode = 16;
        incident_checks = 0;
        J *retry = scan(m, profile, seed, catalog, boot, wire, &sample);
        assert(!strcmp(m_str(retry,"phase"),"retry") && !m_ai_service_failed(retry));
        J *down = scan(m, profile, retry, catalog, boot, wire, NULL);
        assert(m_ai_service_failed(down) && !strcmp(m_str(down,"incident_name"), hosts[i]));
        assert(incident_checks == 2);
        sample_rcode = 0;
        struct dns_question second = sample;
        second.type = 28;
        J *pending = scan(m, profile, down, catalog, boot, wire, &second);
        assert(m_ai_service_failed(pending) && m_int(pending,"incident_type") == 28);
        J *up = scan(m, profile, pending, catalog, boot, wire, NULL);
        assert(!strcmp(m_str(up,"phase"),"ready") && !m_ai_service_failed(up));
        assert(!m_get(up,"incident_name") && incident_checks == 4);
        json_object_put(up); json_object_put(pending); json_object_put(down);
        json_object_put(retry); json_object_put(seed);
    }
    incident_host = sample_name;
    json_object_put(catalog);
}

static void check_claude_browser_route(struct manager *m, struct bootstrap_servers *boot, uint8_t *wire,
                                       J *catalog, const struct dns_question *sample) {
    J *only_full = m_json_parse(catalog_fixture);
    unsigned claude = dns_ai_profile_id(2, 0);
    uncertain_web = "claude.ai";
    J *fallback = scan(m, claude, NULL, only_full, boot, wire, NULL);
    assert(!strcmp(m_str(fallback, "phase"), "ready") && !strcmp(m_str(fallback, "url"), full));
    assert(!strcmp(m_str(fallback, "claude_challenge_url"), full) && !m_ai_service_failed(fallback));
    assert(!recent_success(m_get(fallback, "probe"), time(NULL)));
    json_object_put(fallback);
    /* Visit the challenged route first, then a confirmed competitor. */
    J *cursor = json_object_new_object();
    m_num(cursor, "cursor", 1);
    J *preferred = scan(m, claude, cursor, catalog, boot, wire, NULL);
    assert(!strcmp(m_str(preferred, "phase"), "ready") && strcmp(m_str(preferred, "url"), full));
    assert(!m_get(preferred, "claude_challenge_url"));
    json_object_put(preferred);
    json_object_put(cursor);
    struct ai_probe web_probe;
    claude_trace_challenge = true;
    assert(!candidate_score(m, full, claude, boot, wire, &web_probe, NULL, false, NULL));
    assert(web_probe.services[1] == AI_CF_CHALLENGE);
    claude_trace_challenge = false;
    sample_rcode = 2;
    assert(!candidate_score(m, full, claude, boot, wire, &web_probe, sample, false, NULL));
    sample_rcode = 0;
    gemini_full_block = true;
    assert(!candidate_score(m, full, dns_ai_profile_id(6, 0), boot, wire, &web_probe, NULL, false, NULL));
    assert(web_probe.services[1] == AI_CLAUDE_BROWSER && web_probe.services[2] == AI_BLOCKED);
    gemini_full_block = false;
    json_object_put(only_full);
    uncertain_web = NULL;
}

static void check_challenged_reserve(struct manager *m,const struct bootstrap_servers *boot,
                                    uint8_t *wire,unsigned profile,J *good) {
    unsigned service=0;
    while (!(dns_ai_services(profile)&(1U<<service))) service++;
    char url[384];
    snprintf(url,sizeof(url),"https://%s%s",ai_services[service].web_host,ai_services[service].web_path);
    J *history=m_copy(m_get(good,"history"));
    time_t at=time(NULL);
    J *original=json_object_get(m_get(history,reserve));
    int64_t expiry=proof_until(original,profile,at);
    assert(expiry>at);
    struct ai_probe probe;
    challenge_url=url;
    assert(!candidate_score(m,reserve,profile,boot,wire,&probe,NULL,false,NULL));
    assert(probe.services[service]==AI_UNKNOWN && !probe.unverified_target);
    for (unsigned repeat=1;repeat<=2;repeat++) {
        save_probe(history,reserve,&probe,profile,false,at+repeat);
        J *record=m_get(history,reserve);
        assert(!strcmp(m_str(record,"failure_reason"),"anti_abuse"));
        assert(!strcmp(m_str(m_get(record,"services"),ai_service_id(service)),"unknown"));
        assert(m_int(last_proof(record),"at")==m_int(original,"at"));
        assert(proof_until(record,profile,at+repeat)==expiry);
        assert(!proof_until(record,profile,expiry+1));
    }
    J *unverified=json_object_new_object();
    save_probe(unverified,reserve,&probe,profile,false,at);
    assert(!proof_until(m_get(unverified,reserve),profile,at));
    json_object_put(unverified);
    if (service==2) {
        /* A working DNS and TLS session cannot authorize a different IP,
         * a missing region proof or an explicit regional denial. */
        challenge_new_ip=true;
        assert(!candidate_score(m,reserve,profile,boot,wire,&probe,NULL,false,NULL));
        save_probe(history,reserve,&probe,profile,false,at+3);
        assert(!proof_until(m_get(history,reserve),profile,at+3));
        challenge_new_ip=false;
        m_add(history,reserve,json_object_get(original));
        challenge_private_ip=true;
        assert(!candidate_score(m,reserve,profile,boot,wire,&probe,NULL,false,NULL));
        assert(probe.unverified_target);
        save_probe(history,reserve,&probe,profile,false,at+3);
        assert(!proof_until(m_get(history,reserve),profile,at+3));
        challenge_private_ip=false;
        m_add(history,reserve,json_object_get(original));
        challenge_region_denied=true;
        assert(!candidate_score(m,reserve,profile,boot,wire,&probe,NULL,false,NULL));
        save_probe(history,reserve,&probe,profile,false,at+3);
        assert(!proof_until(m_get(history,reserve),profile,at+3));
        challenge_region_denied=false;
        challenge_url=NULL;
        m_add(history,reserve,json_object_get(original));
        gemini_region_absent=true;
        assert(!candidate_score(m,reserve,profile,boot,wire,&probe,NULL,false,NULL));
        save_probe(history,reserve,&probe,profile,false,at+3);
        assert(!proof_until(m_get(history,reserve),profile,at+3));
        gemini_region_absent=false;
        m_add(history,reserve,json_object_get(original));
        challenge_url=gemini_location_url;
        assert(!candidate_score(m,reserve,profile,boot,wire,&probe,NULL,false,NULL));
        save_probe(history,reserve,&probe,profile,false,at+3);
        assert(proof_until(m_get(history,reserve),profile,at+3)==expiry);
        challenge_region_denied=true;
        assert(!candidate_score(m,reserve,profile,boot,wire,&probe,NULL,false,NULL));
        save_probe(history,reserve,&probe,profile,false,at+4);
        assert(!proof_until(m_get(history,reserve),profile,at+4));
        challenge_region_denied=false;
    }
    challenge_url=NULL;
    standby_https_error=PROBE_CERT;
    assert(!candidate_score(m,reserve,profile,boot,wire,&probe,NULL,false,NULL));
    save_probe(history,reserve,&probe,profile,false,at+4);
    assert(!proof_until(m_get(history,reserve),profile,at+4));
    standby_https_error=0;
    assert(candidate_score(m,reserve,profile,boot,wire,&probe,NULL,false,NULL));
    save_probe(history,reserve,&probe,profile,true,at+5);
    assert(proof_until(m_get(history,reserve),profile,at+5)>expiry);
    json_object_put(original);
    json_object_put(history);
}

/* scripts/test-dns-isolation.sh supplies a private network, pinned test IPs
 * and a local CA. Exercise the real TCP/TLS path for both phases per group. */
static int isolation_test(void) {
    scan_signals();
    assert(!access("/opt/var/run/sdm-test-cert.pem",R_OK));
    assert(!transport_init("/opt/var/run/sdm-test-cert.pem"));
    /* Verify actual socket marks for both DNS transports, including split
     * IPv4/IPv6 allocations and the disabled state. */
#ifdef SO_MARK
    for (int v6=0;v6<=1;v6++) {
        unsigned expected=dns_isolation_mark(v6!=0);
        for (int udp=0;udp<=1;udp++) {
            int fd=socket(v6 ? AF_INET6 : AF_INET,udp ? SOCK_DGRAM : SOCK_STREAM,0);
            assert(fd>=0);
            unsigned applied=0;
            socklen_t len=sizeof(applied);
            assert(!dns_mark_upstream(fd,v6 ? "2606:4700:4700::1001" : "1.0.0.1",&applied));
            assert(applied==expected);
            assert(!getsockopt(fd,SOL_SOCKET,SO_MARK,&applied,&len) && applied==expected);
            close(fd);
        }
    }
#endif
    isolation_fixture=true;
    struct manager m={0};
    struct upstream server;
    assert(!upstream_init(&server,full));
    server.public_only=true;
    uint8_t wire[DNS_MAX_PACKET];
    for (unsigned i=0;i<DNS_AI_SERVICE_COUNT;i++) {
        struct ai_probe p={0};
        unsigned region_budget=ai_services[i].web_check==AI_GEMINI_WEB ? 10000 : 0;
        probe_service(&m,ai_services[i].probe_host,ai_services[i].probe_path,
                      ai_services[i].check,&server,NULL,wire,fake_now()+10000,0,&p,NULL);
        probe_service(&m,ai_services[i].web_host,ai_services[i].web_path,
                      ai_services[i].web_check,&server,NULL,wire,fake_now()+10000+region_budget,region_budget,&p,NULL);
        assert(p.tls_ok==4 && p.dns_ok==4);
    }
    upstream_free(&server);
    struct buffer body={0};
    int status=0;
    assert(!m_https(&m,"https://chatgpt.com/","1.0.0.1",false,&body,&status));
    assert(status==200);
    free(body.data);
    transport_cleanup();
    return 0;
}

int main(int argc,char **argv) {
    if (argc==2 && !strcmp(argv[1],"--isolation")) return isolation_test();
    if (argc==3 && !strcmp(argv[1],"--isolation-failure")) {
        assert(!transport_init(NULL));
        struct manager m={0};
        int status=0;
        assert(m_https_probe(&m,"https://fixture.example/",argv[2],
                             dns_now_ms()+1000,NULL,&status,NULL,0,NULL)==PROBE_TCP);
        transport_cleanup();
        return 0;
    }
    if (argc==2 && !strcmp(argv[1],"--probe-log")) {
        fprintf(stderr,"SmartDNS DNS-AI probe profile=7 host=reserve.example.net port=443: OpenSSL test failure\n");
        printf("{\"phase\":\"ready\",\"url\":\"%s\",\"next\":%lld,"
               "\"probe\":{\"services\":{\"claude\":\"browser_check\"}}}\n",
               full,(long long)time(NULL)+AI_HEALTH_SECONDS);
        return 0;
    }
    struct dns_question sample = {.type=65, .class_id=1};
    strcpy(sample.name, sample_name);
    struct ai_failures *signal = NULL;
    ai_note_reply(&signal, &sample, 3, 1000);
    assert(!signal);
    ai_note_reply(&signal, &sample, -1, 2000);
    ai_note_reply(&signal, &sample, 2, 3000);
    assert(!ai_recent_failures(signal, 3000));
    ai_note_reply(&signal, &sample, 5, 4000);
    assert(ai_recent_failures(signal, 4000) && !ai_recent_failures(signal, 65000));
    ai_note_reply(&signal, &sample, 2, 70000);
    assert(!ai_recent_failures(signal, 70000));
    ai_note_reply(&signal, &sample, 0, 71000);
    assert(!signal);
    ai_note_reply(&signal,&sample,5,72000);
    ai_note_reply(&signal,&sample,5,73000);
    struct dns_question other=sample;
    other.type=1;
    ai_note_reply(&signal,&other,-1,74000);
    assert(!ai_recent_failures(signal,74000));
    strcpy(other.name,"other.example");
    ai_note_reply(&signal,&other,-1,75000);
    ai_note_reply(&signal,&other,-1,76000);
    assert(!ai_recent_failures(signal,76000));
    ai_note_reply(&signal,&other,-1,77000);
    assert(ai_recent_failures(signal,77000));
    free(signal);
    struct manager m = {0};
    struct bootstrap_servers boot = {0};
    uint8_t *wire = malloc(DNS_MAX_PACKET);
    assert(wire);
    /* DNS, TLS and the HTTP prefix share each address family's deadline. */
    assert(phase_budget(DNS_AI_GEMINI, 2) / 2 >= 5000);
    assert(phase_budget(1U << 1, 1) / 2 >= 5000);
    for (unsigned services = 1; services <= DNS_AI_SERVICE_MASK; services++)
        assert(2 * (candidate_budget(dns_ai_profile_id(services, 0)) + AI_PROBE_MS) + 5000 < AI_SCAN_SECONDS * 1000);
    check_catalog_progress(&m, &boot, wire);
    check_partial_recovery(&m, &boot, wire);
    J *catalog = m_json_parse("{\"schema\":1,\"providers\":["
        "{\"id\":\"fast\",\"name\":\"Fast\",\"url\":\"https://fast.example.net/dns-query\"},"
        "{\"id\":\"full\",\"name\":\"Full\",\"url\":\"https://full.example.net/dns-query\"},"
        "{\"id\":\"reserve\",\"name\":\"Reserve\",\"url\":\"https://reserve.example.net/dns-query\"}]}");
    J *custom_catalog=m_copy(catalog);
    J *manual=m_json_parse("[\"tls://manual.example.net\",\"https://fast.example.net/dns-query\",\"tls://127.0.0.1\"]");
    catalog_add_manual(custom_catalog,manual);
    struct ai_candidate merged[AI_MAX_CANDIDATES];
    assert(catalog_candidates(custom_catalog,merged)==4 && !strcmp(merged[3].url,"tls://manual.example.net"));
    json_object_put(custom_catalog); json_object_put(manual);
    assert(catalog_valid(catalog) && !m_ai_url("https://127.0.0.1/dns-query") &&
           m_ai_url("https://example.net:8443/dns-query") && !m_ai_url("https://example.net/dns-query?x=1"));
    assert(domain_profile("*.openrouter.ai")==DNS_AI_OPENROUTER && !domain_profile("notopenrouter.ai"));
    assert(domain_profile("*.openai.com") == 1 && domain_profile("notopenai.com") == 0 &&
           domain_profile("api.anthropic.com") == 2 && domain_profile("generativelanguage.googleapis.com") == 4);
    assert(domain_profile("*.oaistatsig.com") == 1 && domain_profile("cdn.openaimerge.com") == 1 &&
           domain_profile("bridge.claudeusercontent.com") == 2 && domain_profile("gemini.gstatic.com") == 4 &&
           domain_profile("cloudaicompanion.googleapis.com") == 4 && domain_profile("cloudcode-pa.googleapis.com") == 4 &&
           domain_profile("accounts.google.com") == 0);
    assert(domain_profile("www.chat.com") == 1 && domain_profile("ws.chatgpt.com") == 1 &&
           domain_profile("notchat.com") == 0);
    assert(domain_profile("*.livepreview.claude.app") == 2 && domain_profile("*.claudemcpcontent.com") == 2);
    assert(domain_profile("*.antigravity.google.com") == 4 && domain_profile("aicode.googleapis.com") == 4 &&
           domain_profile("daily-cloudcode-pa.googleapis.com") == 4 &&
           domain_profile("businessaicode.eu.rep.googleapis.com") == 4 &&
           domain_profile("aiplatform.us.rep.googleapis.com") == 4 &&
           domain_profile("us-discoveryengine.mtls.googleapis.com") == 4);
    assert(domain_profile("antigravity-cli-auto-updater-974169037036.us-central1.run.app") == 4 &&
           domain_profile("other.us-central1.run.app") == 0 && domain_profile("storage.googleapis.com") == 0 &&
           domain_profile("oauth2.googleapis.com") == 0 && domain_profile("mail.google.com") == 0);
    assert(http_evidence(AI_TRACE, 200, "loc=RU\n", false) == AI_BLOCKED &&
           http_evidence(AI_TRACE, 200, "xloc=DE\n", false) == AI_UNKNOWN &&
           http_evidence(AI_CHATGPT_WEB, 403, "", true) == AI_UNKNOWN &&
           http_evidence(AI_GOOGLE_API, 400, "location is not supported", false) == AI_BLOCKED);

    assert(http_evidence(AI_CLAUDE_WEB, 302, "https://claude.com/app-unavailable-in-region#_", false) == AI_BLOCKED);
    assert(http_evidence(AI_CLAUDE_WEB, 302, "https://claude.com/app-unavailable-in-region-extra", false) == AI_UNKNOWN);
    assert(http_evidence(AI_CLAUDE_WEB, 200, "<title>Claude</title>", false) == AI_UNKNOWN);
    assert(http_evidence(AI_CLAUDE_WEB, 403, "", true) == AI_CF_CHALLENGE);
    assert(http_evidence(AI_CLAUDE_WEB, 302, "https://claude.com/app-unavailable-in-region", true) == AI_BLOCKED);
    assert(http_evidence(AI_CLAUDE_TRACE, 403, "", true) == AI_CF_CHALLENGE);
    assert(http_evidence(AI_CLAUDE_WEB, 403, "", false) == AI_UNKNOWN);
    assert(http_evidence(AI_CHATGPT_WEB, 200, "Unable to load site", false) == AI_UNKNOWN);
    assert(http_evidence(AI_GROK_WEB, 200, "<title>Grok</title><p>This service is not available in your region.</p>", false) == AI_BLOCKED);
    for (unsigned i = 0; i < DNS_AI_SERVICE_COUNT; i++) {
        if (i == 2) continue;
        unsigned profile = dns_ai_profile_id(1U << i, 0);
        J *seed = json_object_new_object();
        m_text(seed, "url", full);
        uncertain_web = ai_services[i].web_host;
        m_num(seed, "next_alternative", time(NULL) + AI_ALTERNATIVE_SECONDS);
        J *retry_web = scan(&m, profile, seed, catalog, &boot, wire, &sample);
        assert(!strcmp(m_str(retry_web, "phase"), i == 1 ? "ready" : "retry") &&
               !strcmp(m_str(retry_web, "url"), full));
        assert(!strcmp(m_str(m_get(m_get(retry_web, "probe"), "services"), ai_services[i].id),
                       i == 1 ? "browser_check" : "unknown"));
        assert(!strcmp(m_str(retry_web,"claude_challenge_url"), i == 1 ? full : ""));
        m_num(retry_web, "next_alternative", 0);
        J *next_web = scan(&m, profile, retry_web, catalog, &boot, wire, &sample);
        assert(!strcmp(m_str(next_web, "phase"), "ready") && strcmp(m_str(next_web, "url"), full));
        json_object_put(next_web);
        json_object_put(retry_web);
        uncertain_web = NULL;
        sample_rcode = 16;
        retry_web = scan(&m, profile, seed, catalog, &boot, wire, &sample);
        assert(!strcmp(m_str(retry_web, "phase"), "retry") && !strcmp(m_str(retry_web, "url"), full));
        sample_rcode = 0;
        next_web = scan(&m, profile, retry_web, catalog, &boot, wire, &sample);
        assert(!strcmp(m_str(next_web, "phase"), "ready") && !strcmp(m_str(next_web, "url"), full));
        json_object_put(next_web);
        json_object_put(retry_web);
        json_object_put(seed);
    }
    uncertain_web = NULL;
    check_claude_browser_route(&m, &boot, wire, catalog, &sample);
    for (unsigned i = 1; i < DNS_AI_SERVICE_COUNT; i += 2) {
        struct ai_probe denial;
        denied_web = ai_services[i].web_host;
        assert(!candidate_score(&m, full, dns_ai_profile_id(1U << i, 0), &boot, wire, &denial, NULL, false, NULL));
        assert(denial.services[i] == AI_BLOCKED);
    }
    denied_web = NULL;
    deny_second_web_ip = true;
    struct ai_probe denied;
    assert(!candidate_score(&m, full, 1, &boot, wire, &denied, NULL, false, NULL) && denied.services[0] == AI_BLOCKED);
    deny_second_web_ip = false;

    check_gemini_alias(wire);
    check_gemini_selection(&m, &boot, wire, catalog, &sample);
    J *row = scan(&m, 7, NULL, catalog, &boot, wire, NULL);
    assert(!strcmp(m_str(row, "url"), full) && !strcmp(m_str(row, "phase"), "ready") && ipv6_checks);
    service_down = true;
    J *check = scan(&m, 7, row, catalog, &boot, wire, NULL);
    assert(!strcmp(m_str(check, "phase"), "retry") &&
           m_int(check,"next") <= time(NULL) + AI_RETRY_SECONDS);
    J *alternative = scan(&m, 7, check, catalog, &boot, wire, NULL);
    assert(!strcmp(m_str(alternative, "url"), reserve));
    json_object_put(alternative);
    service_down = false;
    alternative = scan(&m, 7, check, catalog, &boot, wire, NULL);
    assert(!strcmp(m_str(alternative, "url"), full) && !strcmp(m_str(alternative,"phase"),"ready"));
    json_object_put(alternative);
    json_object_put(check);
    for (sample_rcode = 2; sample_rcode <= 5; sample_rcode += 3) {
        J *replacement = scan(&m, 7, row, catalog, &boot, wire, &sample);
        assert(!strcmp(m_str(replacement, "url"), reserve));
        json_object_put(replacement);
        reserve_down = true;
        replacement = scan(&m, 7, row, catalog, &boot, wire, &sample);
        assert(!strcmp(m_str(replacement, "url"), full) &&
               !strcmp(m_str(replacement, "phase"), "unavailable"));
        json_object_put(replacement);
        reserve_down = false;
    }
    sample_rcode = 3;
    J *recovered = scan(&m, 7, row, catalog, &boot, wire, &sample);
    assert(!strcmp(m_str(recovered, "url"), full) && !strcmp(m_str(recovered,"phase"),"ready"));
    json_object_put(recovered);
    sample_rcode = 0;
    full_down = true;
    J *retry = scan(&m, 7, row, catalog, &boot, wire, NULL);
    assert(!strcmp(m_str(retry, "url"), full) && !strcmp(m_str(retry, "phase"), "retry"));
    json_object_put(row);
    row = scan(&m, 7, retry, catalog, &boot, wire, NULL);
    assert(!strcmp(m_str(row, "url"), reserve));
    json_object_put(row);
    reserve_down = true;
    row = scan(&m, 7, retry, catalog, &boot, wire, NULL);
    assert(!strcmp(m_str(row, "url"), full) && !strcmp(m_str(row, "phase"), "unavailable"));
    assert(!m_get(row,"standby_urls"));
    assert(m_int(row,"next")-time(NULL)<=AI_RETRY_SECONDS);
    json_object_put(row);
    json_object_put(retry);
    full_down = reserve_down = false;
    ipv6_only = true;
    row = scan(&m, 7, NULL, catalog, &boot, wire, NULL);
    assert(!strcmp(m_str(row, "url"), full));
    json_object_put(row);
    ipv6_only = false;
    ipv6_block = true;
    row = scan(&m, 7, NULL, catalog, &boot, wire, NULL);
    assert(!*m_str(row, "url"));
    json_object_put(row);
    ipv6_block = false;
    mixed_region = true;
    row = scan(&m, 1, NULL, catalog, &boot, wire, NULL);
    assert(!*m_str(row, "url"));
    json_object_put(row);
    mixed_region = false;
    json_object_put(catalog);
    catalog = m_json_parse("{\"schema\":2,\"providers\":["
        "{\"id\":\"full\",\"name\":\"Full\",\"endpoints\":["
        "{\"protocol\":\"doh\",\"url\":\"https://full.example.net/dns-query\"},"
        "{\"protocol\":\"dot\",\"url\":\"tls://peer.example.net\"}]},"
        "{\"id\":\"reserve\",\"name\":\"Reserve\",\"endpoints\":["
        "{\"protocol\":\"doh\",\"url\":\"https://reserve.example.net/dns-query\"}]}]}");
    J *seed = json_object_new_object();
    m_text(seed, "url", full);
    /* A timer inherited from an older build cannot postpone the first
     * independent standby until the next half-hour. */
    m_num(seed,"next_alternative",time(NULL)+AI_ALTERNATIVE_SECONDS);
    for (unsigned service=1;service<=DNS_AI_OPENROUTER;service<<=1) {
        unsigned id=dns_ai_profile_id(service,0);
        reserve_down=true;
        J *none=scan(&m,id,seed,catalog,&boot,wire,NULL);
        reserve_down=false;
        assert(!strcmp(m_str(none,"phase"),"ready") && !m_get(none,"standby_urls"));
        assert(m_get(m_get(none,"history"),reserve));
        assert(m_get(m_get(none,"history"),"tls://peer.example.net"));
        assert(m_int(none,"next_alternative")<=time(NULL)+AI_HEALTH_SECONDS);
        assert(m_int(none,"next_alternative")>=time(NULL)+AI_HEALTH_SECONDS-1);
        json_object_put(none);
        J *good=scan(&m,id,seed,catalog,&boot,wire,NULL);
        assert(!strcmp(m_str(good,"standby_url"),reserve));
        const char *peer="tls://peer.example.net";
        assert(json_object_array_length(m_get(good,"standby_urls"))==2);
        assert(m_ai_spare_until(good,peer,id,time(NULL))>time(NULL));
        assert(m_int(m_get(good,"reserve_scan"),"total")==2);
        assert(!strcmp(json_object_get_string(json_object_array_get_idx(m_get(good,"shared_standbys"),0)),peer));
        check_challenged_reserve(&m,&boot,wire,id,good);
        struct ai_scan session={0};
        struct ai_probe recovered;
        failures_left=1;
        calls=0;
        assert(candidate_score(&m,reserve,id,&boot,wire,&recovered,NULL,false,&session));
        unsigned https_requests=service==DNS_AI_GEMINI ? 6 : 4;
        assert(recovered.retries==1 && recovered.http_ok==https_requests && calls==https_requests+1);
        assert(!recovered.https_hard && !recovered.https_retry);
        standby_https_error=PROBE_TLS_RETRY;
        calls=0;
        assert(!candidate_score(&m,reserve,id,&boot,wire,&recovered,NULL,false,&session));
        assert(calls==4 && recovered.retries==2 && session.count==2);
        assert(latest_deadline<=fake_now()+candidate_budget(id));
        struct ai_probe tight={0};
        struct buffer body={0};
        int status=0;
        bool challenge=false;
        uint64_t stop=fake_now()+150;
        assert(check_https(&m,&tight,AI_TRACE,"https://chatgpt.com/","1.1.1.1",
                           stop,&body,&status,&challenge,0)==PROBE_TLS_RETRY);
        assert(latest_deadline==stop && !tight.retries && calls==5);
        tight.scan=&session;
        stop=fake_now()+3000;
        assert(check_https(&m,&tight,AI_CHATGPT_WEB,"https://chatgpt.com/","1.1.1.1",
                           stop,&body,&status,&challenge,0)==PROBE_TLS_RETRY);
        assert(latest_deadline==stop && tight.retries==1 && calls==7);
        assert(!candidate_score(&m,"tls://duplicate.example.net",id,&boot,wire,&recovered,NULL,false,&session));
        assert(calls==7 && recovered.shared_failures==2 && recovered.dns_ok==2);
        standby_https_error=PROBE_CERT;
        calls=0;
        assert(!candidate_score(&m,reserve,id,&boot,wire,&recovered,NULL,false,NULL));
        assert(!recovered.retries && recovered.https_hard && calls==(service==DNS_AI_GEMINI ? 1U : 2U));
        standby_https_error=0;
        /* Force a scheduled renewal and advance only the test deadlines. */
        J *old=m_copy(good);
        /* Isolate loss and recovery of the only remaining standby. */
        json_object_object_del(m_get(old,"history"),peer);
        json_object_array_del_idx(m_get(old,"standby_urls"),1,1);
        time_t checked=time(NULL)-5500;
        m_num(m_get(m_get(old,"history"),reserve),"at",checked);
        standby_https_error=PROBE_TLS_RETRY;
        J *grace=scan_route(&m,id,old,catalog,&boot,wire,NULL,REFILL);
        assert(m_ai_standby_until(grace,id,time(NULL))==checked+AI_RECENT_SUCCESS_SECONDS);
        assert(m_bool(m_get(grace,"reserve_failure"),"retained"));
        assert(!m_int(grace,"next_alternative"));
        assert(!m_ai_standby_until(grace,id,checked+AI_RECENT_SUCCESS_SECONDS+1));
        assert(strstr(m_str(m_get(grace,"reserve_failure"),"detail"),"IPv6"));
        m_num(m_get(m_get(grace,"history"),reserve),"until",0);
        standby_https_error=PROBE_CERT; /* A hard TLS error revokes even the last standby. */
        J *lost=scan_route(&m,id,grace,catalog,&boot,wire,NULL,REFILL);
        assert(!m_get(lost,"standby_urls") && !m_bool(m_get(lost,"reserve_failure"),"retained"));
        assert(m_str(m_get(lost,"reserve_scan"),"marks")[2]=='-');
        standby_https_error=0;
        J *waiting=scan_route(&m,id,lost,catalog,&boot,wire,NULL,REFILL);
        assert(!strcmp(m_str(waiting,"standby_url"),peer));
        m_num(m_get(m_get(waiting,"history"),reserve),"until",0);
        J *back=scan_route(&m,id,waiting,catalog,&boot,wire,NULL,REFILL);
        assert(!strcmp(m_str(back,"standby_url"),reserve));
        assert(m_ai_spare_until(back,peer,id,time(NULL))>time(NULL));
        assert(m_str(m_get(back,"reserve_scan"),"marks")[2]=='s');
        J *quick=scan_route(&m,id,grace,catalog,&boot,wire,NULL,REFILL);
        assert(m_ai_standby_until(quick,id,time(NULL))>checked+AI_RECENT_SUCCESS_SECONDS);
        standby_https_error=PROBE_CERT;
        J *invalid=scan_route(&m,id,old,catalog,&boot,wire,NULL,REFILL);
        assert(!m_get(invalid,"standby_urls"));
        assert(strstr(m_str(m_get(invalid,"reserve_failure"),"detail"),"certificate"));
        standby_https_error=0;
        json_object_put(invalid); json_object_put(quick); json_object_put(back);
        json_object_put(waiting); json_object_put(lost); json_object_put(grace); json_object_put(old);
        J *faster=scan_route(&m,id,good,catalog,&boot,wire,NULL,SLOW_TRANSPORT);
        assert(!strcmp(m_str(faster,"url"),peer));
        assert(!strcmp(m_str(faster,"switch_reason"),"slow_transport"));
        assert(!strcmp(m_str(faster,"standby_url"),reserve));
        json_object_put(faster);
        J *forced=scan_route(&m,dns_ai_profile_id(service,2),good,catalog,&boot,wire,NULL,SLOW_TRANSPORT);
        assert(!strcmp(m_str(forced,"url"),reserve));
        json_object_put(forced);
        cold_peer=AI_EXCHANGE_MS+1;
        J *late=scan_route(&m,id,good,catalog,&boot,wire,NULL,SLOW_TRANSPORT);
        assert(!strcmp(m_str(late,"url"),full) && !strcmp(m_str(late,"standby_url"),reserve));
        json_object_put(late);
        cold_full=AI_EXCHANGE_MS+1;
        J *once=scan(&m,id,good,catalog,&boot,wire,NULL);
        assert(!strcmp(m_str(once,"url"),full));
        cold_full=AI_EXCHANGE_MS+1;
        J *twice=scan(&m,id,once,catalog,&boot,wire,NULL);
        assert(!strcmp(m_str(twice,"url"),peer));
        json_object_put(twice);
        json_object_put(once);
        fake_elapsed=0;
        J *promoted=scan_route(&m,id,good,catalog,&boot,wire,NULL,DEGRADED);
        assert(!strcmp(m_str(promoted,"url"),reserve));
        assert(!strcmp(m_str(promoted,"switch_reason"),"client_failures"));
        assert(!m_get(m_get(promoted,"history"),full));
        json_object_put(promoted);
        J *refilled=scan_route(&m,id,seed,catalog,&boot,wire,NULL,REFILL);
        assert(!strcmp(m_str(refilled,"standby_url"),reserve));
        json_object_put(refilled);
        J *expanded=m_copy(catalog);
        for (unsigned n=2;n<=3;n++) {
            char entry[240];
            snprintf(entry,sizeof(entry),"{\"id\":\"extra%u\",\"name\":\"Extra\",\"endpoints\":["
                "{\"protocol\":\"dot\",\"url\":\"tls://extra%u.example.net\"}]}",n,n);
            json_object_array_add(m_get(expanded,"providers"),m_json_parse(entry));
        }
        /* A separate refill wakes a ready route even before its next
         * regular check, and can prepare a second transport immediately. */
        J *empty=m_copy(good);
        json_object_object_del(m_get(empty,"history"),reserve);
        json_object_object_del(m_get(empty,"history"),peer);
        json_object_object_del(empty,"standby_urls");
        time_t health=time(NULL)+200;
        m_num(empty,"next",health);
        m_num(empty,"next_refill",time(NULL)-1);
        unsigned primary_checks=primary_dns_checks;
        independent_down=true;
        J *early=scan_route(&m,id,empty,expanded,&boot,wire,NULL,EARLY_REFILL);
        independent_down=false;
        assert(!strcmp(m_str(early,"url"),full) && !strcmp(m_str(early,"standby_url"),peer));
        assert(m_int(early,"next")==health && primary_dns_checks==primary_checks);
        assert(m_int(early,"next_refill")>time(NULL) && m_int(early,"next_refill")<=time(NULL)+AI_SEARCH_SECONDS);
        assert(m_int(m_get(early,"reserve_scan"),"checked")==4);
        /* A later primary switch only clears the displaced primary's mark. */
        char marks[AI_MAX_CANDIDATES+1];
        snprintf(marks,sizeof(marks),"%s",m_str(m_get(early,"reserve_scan"),"marks"));
        assert(marks[3]!='-' && marks[4]!='-');
        full_down=true;
        J *replacement=scan_route(&m,id,early,expanded,&boot,wire,NULL,DEGRADED);
        full_down=false;
        assert(!strcmp(m_str(replacement,"url"),peer));
        const char *after=m_str(m_get(replacement,"reserve_scan"),"marks");
        assert(after[3]==marks[3] && after[4]==marks[4]);
        assert(!m_get(replacement,"standby_urls") && m_int(replacement,"next_refill")>time(NULL) &&
               m_int(replacement,"next_refill")<=time(NULL)+AI_REFILL_SECONDS);
        /* When the independent providers return, subsequent refill cycles
         * repopulate the pool without replacing the newly working primary. */
        for (unsigned attempt=0;attempt<3 && (!m_get(replacement,"standby_urls") ||
                json_object_array_length(m_get(replacement,"standby_urls"))<3);attempt++) {
            J *records=m_get(replacement,"history");
            json_object_object_foreach(records,key,value) { (void)key; m_num(value,"until",0); }
            m_num(replacement,"next_refill",time(NULL)-1);
            J *next=scan_route(&m,id,replacement,expanded,&boot,wire,NULL,EARLY_REFILL);
            assert(!strcmp(m_str(next,"url"),peer));
            json_object_put(replacement);
            replacement=next;
        }
        assert(m_get(replacement,"standby_urls") && json_object_array_length(m_get(replacement,"standby_urls"))==3);
        json_object_put(replacement);
        json_object_put(early);
        json_object_put(empty);
        /* One working independent spare and two untested variants. Neither
         * vacancy should wait for the other catalog providers to be scanned. */
        J *mixed=m_copy(expanded), *partial=m_copy(good);
        J *primary_provider=json_object_array_get_idx(m_get(mixed,"providers"),0);
        json_object_array_add(m_get(primary_provider,"endpoints"),m_json_parse(
            "{\"protocol\":\"doh\",\"url\":\"https://full.example.net:8443/dns-query\"}"));
        json_object_object_del(m_get(partial,"history"),peer);
        json_object_array_del_idx(m_get(partial,"standby_urls"),1,1);
        json_object_object_del(partial,"shared_standbys");
        J *covered=scan_route(&m,id,partial,mixed,&boot,wire,NULL,REFILL);
        assert(!strcmp(m_str(covered,"url"),full) && !strcmp(m_str(covered,"standby_url"),reserve));
        assert(json_object_array_length(m_get(covered,"standby_urls"))==3);
        assert(json_object_array_length(m_get(covered,"shared_standbys"))==2);
        assert(m_int(m_get(covered,"reserve_scan"),"checked")==2);
        assert(m_int(covered,"next")>=time(NULL)+AI_HEALTH_SECONDS-1);
        for (size_t left=2;left>0;left--) {
            m_num(covered,"next",time(NULL));
            J *next=scan_route(&m,id,covered,mixed,&boot,wire,NULL,ROUTINE);
            assert(!strcmp(m_str(next,"url"),full));
            assert(json_object_array_length(m_get(next,"standby_urls"))==3);
            assert(json_object_array_length(m_get(next,"shared_standbys"))==left-1);
            json_object_put(covered);
            covered=next;
        }
        json_object_put(covered);
        json_object_put(partial);
        independent_down=true;
        J *fallback=scan_route(&m,id,seed,mixed,&boot,wire,NULL,REFILL);
        independent_down=false;
        assert(!strcmp(m_str(fallback,"url"),full));
        assert(json_object_array_length(m_get(fallback,"shared_standbys"))==2);
        assert(m_int(m_get(fallback,"reserve_scan"),"checked")==4);
        json_object_put(fallback);
        json_object_put(mixed);
        J *two=scan_route(&m,id,good,expanded,&boot,wire,NULL,REFILL);
        assert(!strcmp(m_str(two,"url"),full) && json_object_array_length(m_get(two,"standby_urls"))==3);
        assert(!strcmp(json_object_get_string(json_object_array_get_idx(m_get(two,"standby_urls"),2)),peer));
        m_num(two,"next",time(NULL));
        J *three=scan_route(&m,id,two,expanded,&boot,wire,NULL,ROUTINE);
        for (size_t i=0;i<3;i++)
            assert(strcmp(json_object_get_string(json_object_array_get_idx(m_get(three,"standby_urls"),i)),peer));
        assert(!strcmp(m_str(three,"url"),full) && json_object_array_length(m_get(three,"standby_urls"))==3);
        assert(!json_object_array_length(m_get(three,"shared_standbys")));
        json_object_put(three);
        json_object_put(two);
        J *batch=scan_route(&m,id,seed,expanded,&boot,wire,NULL,REFILL);
        assert(json_object_array_length(m_get(batch,"standby_urls"))==3);
        assert(m_int(m_get(batch,"reserve_scan"),"checked")==3);
        assert(!strcmp(m_str(batch,"url"),full));
        json_object_put(batch);
        for (unsigned n=4;n<=6;n++) {
            char entry[240];
            snprintf(entry,sizeof(entry),"{\"id\":\"extra%u\",\"name\":\"Extra\",\"endpoints\":["
                "{\"protocol\":\"dot\",\"url\":\"tls://extra%u.example.net\"}]}",n,n);
            json_object_array_add(m_get(expanded,"providers"),m_json_parse(entry));
        }
        reserve_down=true;
        batch=scan_route(&m,id,seed,expanded,&boot,wire,NULL,REFILL);
        assert(m_int(m_get(batch,"reserve_scan"),"checked")==4);
        assert(!m_get(batch,"standby_urls") && !strcmp(m_str(batch,"url"),full));
        assert(m_int(batch,"next")>=time(NULL)+AI_HEALTH_SECONDS-1);
        reserve_down=false;
        J *resume=scan_route(&m,id,batch,expanded,&boot,wire,NULL,REFILL);
        assert(m_int(m_get(resume,"reserve_scan"),"checked")==7);
        assert(json_object_array_length(m_get(resume,"standby_urls"))==3);
        json_object_put(resume);
        json_object_put(batch);
        json_object_put(expanded);
        assert(m_int(good,"next_alternative")>=time(NULL)+AI_ALTERNATIVE_SECONDS-1);
        json_object_put(good);
    }
    row = scan(&m, 1, seed, catalog, &boot, wire, NULL);
    assert(m_int(row,"next_alternative")>=time(NULL)+AI_ALTERNATIVE_SECONDS-1);
    m_num(seed,"next_alternative",0);
    assert(m_get(m_get(row, "history"), "tls://peer.example.net"));
    assert(!strcmp(m_str(row, "standby_url"), reserve));
    assert(m_ai_standby_until(row,1,time(NULL))>time(NULL));
    assert(!m_ai_standby_until(row,2,time(NULL)));
    assert(!m_ai_standby_until(row,1,time(NULL)+7201));
    assert(json_object_array_length(m_get(row,"standby_urls"))==2);
    assert(m_int(row,"next")-time(NULL)>=AI_HEALTH_SECONDS-1);
    {
        const struct ai_candidate many[]={
            {"full","Full",full},{"full","Full","tls://full.example.net"},
            {"reserve","Reserve",reserve},{"reserve","Reserve","tls://reserve.example.net"},
            {"two","Two","tls://two.example.net"},{"three","Three","tls://three.example.net"},
            {"four","Four","tls://four.example.net"}
        };
        J *proofs=json_object_new_object();
        J *verified=m_get(m_get(row,"history"),reserve);
        for (size_t j=0;j<7;j++) m_add(proofs,many[j].url,json_object_get(verified));
        const struct ai_candidate *pool[AI_STANDBYS];
        time_t at=time(NULL);
        const struct ai_candidate limited[]={many[0],many[1],many[1],many[2],many[3]};
        assert(standbys(limited,3,many[0],proofs,1,at,pool)==1 && pool[0]==limited+1);
        assert(standbys(limited,5,many[0],proofs,1,at,pool)==3 && pool[0]==limited+3);
        assert(pool[1]==limited+1 && pool[2]==limited+4);
        assert(!standbys(limited,5,many[0],proofs,1,at+7201,pool));
        struct reserve_round round={.marks="--f----",.wins="0002001"};
        assert(reserve_pick(&round,many,7,0,many[0],proofs,at,NULL,0,false)==6);
        round.lost=many[3].url;
        assert(reserve_pick(&round,many,7,0,many[0],proofs,at,NULL,0,false)==3);
        round.lost=NULL;
        round.marks[2]='-';
        assert(reserve_pick(&round,many,7,0,many[0],proofs,at,NULL,0,false)==3);
        J *ranking=json_object_new_object();
        struct ai_probe healthy={.dns_ok=1,.tls_ok=1,.services={AI_CONFIRMED}};
        for (size_t k=0;k<7;k++) {
            strcpy(healthy.targets[AI_CHATGPT_WEB][0],k==4 ? "1.0.0.1" : "1.1.1.1");
            save_probe(ranking,many[k].url,&healthy,1,true,at);
        }
        assert(standbys(many,7,many[0],ranking,1,at,pool)==3 && pool[0]==many+4);
        save_probe(ranking,many[2].url,&healthy,1,false,at);
        save_probe(ranking,many[2].url,&healthy,1,true,at);
        assert(standbys(many,7,many[0],ranking,1,at,pool)==3 && pool[1]!=many+2);
        for (unsigned k=0;k<12;k++) save_probe(ranking,many[2].url,&healthy,1,true,at);
        assert(!strcmp(m_str(m_get(ranking,reserve),"recent_checks"),"000000000000"));
        assert(m_int(m_get(ranking,reserve),"stability")==100);
        json_object_put(ranking);
        J *claude_proofs=json_object_new_object();
        struct ai_probe trial={.dns_ok=1,.tls_ok=1,.first_exchange_ms=200};
        trial.services[1]=AI_CLAUDE_BROWSER;
        save_probe(claude_proofs,reserve,&trial,2,true,at);
        assert(standbys(many,7,many[0],claude_proofs,2,at,pool)==1);
        assert(!standbys(many,7,many[0],claude_proofs,6,at,pool));
        trial.services[1]=AI_CONFIRMED;
        save_probe(claude_proofs,many[4].url,&trial,2,true,at-20);
        assert(standbys(many,7,many[0],claude_proofs,2,at,pool)==2);
        assert(pool[0]==many+4 && pool[1]==many+2);
        trial.services[1]=AI_CF_CHALLENGE;
        save_probe(claude_proofs,reserve,&trial,2,false,at);
        assert(standbys(many,7,many[0],claude_proofs,2,at,pool)==1);
        json_object_put(claude_proofs);
        assert(standbys(many,7,many[0],proofs,1,at,pool)==3);
        assert(pool[0]==many+2 && pool[1]==many+4 && pool[2]==many+5);
        assert(!standbys(many,7,many[0],proofs,2,at,pool));
        assert(!standbys(many,7,many[0],proofs,1,at+7201,pool));
        /* A lone transport timeout must not erase the last independent proof.
         * Rank it after healthy endpoints and never extend its expiry. */
        struct ai_probe timeout={.errors=2,.transport_errors=2,.timeouts=2};
        int64_t expiry=proof_until(verified,1,at);
        save_probe(proofs,reserve,&timeout,1,false,at+1);
        assert(proof_until(m_get(proofs,reserve),1,at+2)==expiry);
        assert(!proof_until(m_get(proofs,reserve),2,at+2));
        assert(!proof_until(m_get(proofs,reserve),1,at+7201));
        assert(standbys(many,7,many[0],proofs,1,at+2,pool)==3 && pool[0]!=many+2);
        save_probe(proofs,reserve,&timeout,1,false,at+2);
        assert(!proof_until(m_get(proofs,reserve),1,at+3));
        m_add(proofs,reserve,json_object_get(verified));
        struct ai_probe transient={.https_retry=true};
        for (unsigned repeat=0;repeat<3;repeat++) {
            save_probe(proofs,reserve,&transient,1,false,at+repeat+1);
            assert(proof_until(m_get(proofs,reserve),1,at+repeat+2)==expiry);
            assert(!proof_until(m_get(proofs,reserve),1,expiry+1));
        }
        timeout.services[0]=AI_BLOCKED;
        save_probe(proofs,reserve,&timeout,1,false,at+3);
        assert(!proof_until(m_get(proofs,reserve),1,at+4));
        m_add(proofs,reserve,json_object_get(verified));
        /* Even a long run of failed probes must not evict the reserves. */
        for (int j=0;j<20;j++) {
            char bad[64];
            snprintf(bad,sizeof(bad),"tls://bad%d.example.net",j);
            save_probe(proofs,bad,&(struct ai_probe){0},1,false,at+j);
        }
        assert(json_object_object_length(proofs)==8);
        assert(standbys(many,7,many[0],proofs,1,at+20,pool)==3);
        json_object_put(proofs);
    }
    m_num(row, "next_alternative", 0);
    check = scan(&m, 1, row, catalog, &boot, wire, NULL);
    assert(!strcmp(m_str(check, "url"), full) && m_get(m_get(check, "history"), reserve));
    assert(m_int(m_get(m_get(row, "history"), reserve), "successes") == 1);
    assert(m_int(m_get(m_get(row, "history"), full), "successes") == 1);
    J *history = m_get(check, "history");
    json_object_object_del(history, "tls://peer.example.net");
    /* No verified standby. A regional denial should still try a different
     * provider first, even though the next catalog entry belongs to Full. */
    gemini_full_block = true;
    alternative = scan(&m, DNS_AI_GEMINI, seed, catalog, &boot, wire, NULL);
    assert(!strcmp(m_str(alternative,"url"), reserve));
    assert(!m_get(m_get(alternative,"history"), "tls://peer.example.net"));
    json_object_put(alternative);
    gemini_full_block = false;
    sample_rcode = 2;
    alternative = scan(&m, 1, check, catalog, &boot, wire, &sample);
    assert(!strcmp(m_str(alternative, "url"), reserve));
    assert(!m_get(m_get(alternative, "history"), "tls://peer.example.net"));
    json_object_put(alternative);
    /* A recent success still needs to pass the current probe. */
    reserve_down = true;
    alternative = scan(&m, 1, check, catalog, &boot, wire, &sample);
    assert(!strcmp(m_str(alternative, "url"), full) && !strcmp(m_str(alternative, "phase"), "unavailable"));
    json_object_put(alternative);
    reserve_down = false;
    /* A transport failure gets one different protocol at the same provider
     * before consuming the independently verified service standby. */
    sample_rcode = 0;
    full_down = true;
    alternative = scan(&m, 1, check, catalog, &boot, wire, &sample);
    assert(!strcmp(m_str(alternative, "url"), "tls://peer.example.net"));
    json_object_put(alternative);
    full_down = false;
    json_object_put(check);
    json_object_put(row);
    json_object_put(seed);
    json_object_put(catalog);
    assert(dns_ai_profile("0") == 0 && dns_ai_profile("39") == 39);
    assert(dns_ai_profile("40") == 40 && dns_ai_profile("64") == 64 && dns_ai_profile("79") == 79 &&
           dns_ai_profile("80") == 80 && dns_ai_profile("159") == 159 && dns_ai_profile("160") == DNS_AI_PROFILE_COUNT && dns_ai_profile("32") == DNS_AI_PROFILE_COUNT &&
           dns_ai_profile("07") == DNS_AI_PROFILE_COUNT);
    for(unsigned mask=1;mask<=DNS_AI_SERVICE_MASK;mask++) {
        for(unsigned transport=0;transport<=4;transport++) {
            unsigned id=dns_ai_profile_id(mask,transport);
            struct dns_ai_profiles selected={0};
            dns_ai_profiles_add(&selected,id);
            assert(dns_ai_profiles_have(selected,id) && dns_ai_services(id)==mask && dns_ai_transport(id)==transport);
        }
    }
    assert(dns_ai_profile_id(7, 4) == 39 && dns_ai_profile_id(8, 3) == 64 && dns_ai_services(79) == 15);
    assert(m_ai_route("quic://resolver.example.net", 64) &&
           !m_ai_route("https://resolver.example.net/dns-query", 64));
    assert(domain_profile("*grok.com") == DNS_AI_GROK && domain_profile("*chatgpt.com") == 1 &&
           !domain_profile("*notgrok.com") && !domain_profile("*grok*"));
    assert(domain_profile("*.grok.com") == DNS_AI_GROK && domain_profile("assets.grokusercontent.com") == DNS_AI_GROK &&
           domain_profile("accounts.spacexsi.com") == DNS_AI_GROK && domain_profile("us.api.x.ai") == DNS_AI_GROK &&
           !domain_profile("notgrok.com") && !domain_profile("x.com"));
    J *groups = m_json_parse("{\"groups\":[{\"id\":\"mixed\",\"ai_dns\":true,\"ai_transport\":\"doq\"},"
        "{\"id\":\"previous\",\"ai_dns\":true,\"ai_transport\":\"dot\"}],\"rule_groups\":{"
        "\"*.grok.com\":\"mixed\",\"*.chatgpt.com\":\"mixed\",\"claude.ai\":\"previous\"}}");
    J *group_profiles = m_ai_group_profiles(groups);
    assert(m_int(group_profiles, "mixed") == 65 && m_int(group_profiles, "previous") == 34);
    json_object_put(group_profiles);
    json_object_put(groups);
    struct ai_probe grok;
    const enum evidence grok_results[] = {AI_FAILED, AI_UNKNOWN, AI_CONFIRMED, AI_BLOCKED};
    for (size_t i = 0; i < sizeof(grok_results) / sizeof(*grok_results); i++) {
        enum evidence proof = grok_results[i];
        grok_evidence = proof;
        assert(candidate_score(&m, full, 40, &boot, wire, &grok, NULL, false, NULL) == (proof == AI_CONFIRMED));
        assert(grok.services[3] == (enum evidence)proof);
        assert(candidate_score(&m, full, 41, &boot, wire, &grok, NULL, false, NULL) == (proof == AI_CONFIRMED));
        assert(grok.services[0] == AI_CONFIRMED);
    }
    grok_evidence = AI_CONFIRMED;
    assert(m_ai_route("h3://resolver.example.net:9443/dns-query", 9));
    assert(!m_ai_route("https://resolver.example.net/dns-query", 9));
    assert(!m_ai_url("h3://resolver.example.net") && !m_ai_url("h3://resolver.example.net:0/dns-query") &&
           !m_ai_url("h3://resolver.example.net/") && !m_ai_url("h3://[::1]/dns-query") &&
           !m_ai_url("h3://user@resolver.example.net/dns-query") && !m_ai_url("h3://resolver.example.net/dns-query#fragment"));
    const char *h3_url = "h3://full.example.net/dns-query";
    catalog = m_json_parse(
        "{\"schema\":2,\"providers\":["
        "{\"id\":\"full\",\"name\":\"Full\",\"endpoints\":["
        "{\"protocol\":\"doh3\",\"url\":\"h3://full.example.net/dns-query\"},"
        "{\"protocol\":\"doh\",\"url\":\"https://full.example.net/dns-query\"}]}]}");
    assert(catalog_valid(catalog));
    assert(!m_ai_transport("auto") && m_ai_transport("dot") == 4 && m_ai_transport("udp") < 0);
    ipv6_block = false;
    row = scan(&m, 9, NULL, catalog, &boot, wire, NULL);
    assert(!strcmp(m_str(row, "url"), h3_url));
    reserve_down = true;
    retry = scan(&m, 1, row, catalog, &boot, wire, NULL);
    assert(!strcmp(m_str(retry, "phase"), "retry"));
    J *fallback = scan(&m, 1, retry, catalog, &boot, wire, NULL);
    assert(!strcmp(m_str(fallback, "url"), full) &&
           !strcmp(m_str(fallback, "switch_reason"), "another_transport"));
    json_object_put(fallback);
    json_object_put(retry);
    json_object_put(row);
    json_object_put(catalog);
    free(wire);

    J *counts = json_object_new_object();
    char list[] = "# DNS\r\n h3://DNS.example.net/dns-query \r\nh3://dns.example.net:443/dns-query\n"
                  "tls://dns.example.net\nhttps://127.0.0.1/dns-query\n";
    J *urls = parse_subscription(list, counts);
    assert(json_object_array_length(urls) == 2 && m_int(counts, "duplicates") == 1 &&
           m_int(counts, "received") == 4);
    json_object_put(urls);
    char malformed[] = "{\"schema\":3,\"providers\":[]}";
    assert(!parse_subscription(malformed, counts));
    json_object_put(counts);

    char directory[] = "/tmp/sdm-ai-test.XXXXXX";
    assert(mkdtemp(directory));
    snprintf(m.dir, sizeof(m.dir), "%s", directory);
    assert(!pthread_mutex_init(&m.lock, NULL));
    for (unsigned attempt = 0; attempt < 4; attempt++) {
        J *result = m_ai_catalog_status(&m, true);
        assert(!m_bool(result, "builtin") && *m_str(result, "updated"));
        assert((!*m_str(result, "error")) == (attempt == 0 || attempt == 2));
        J *expected = m_json_parse(catalog_fixture);
        assert(json_object_equal(m_get(result, "catalog"), expected));
        json_object_put(expected);
        json_object_put(result);
    }
    assert(fetched == 4);
    int held = catalog_lock(&m, AI_CATALOG);
    assert(held >= 0);
    assert(!m_ai_catalog_status(&m, true));
    J *cached = m_ai_catalog_status(&m, false);
    assert(cached && !m_bool(cached, "builtin") && fetched == 4);
    json_object_put(cached);
    close(held);
    /* A directory in place of the cache forces the atomic rename to fail, even as root. */
    char target[4096], backup[4096];
    m_path(&m, target, AI_CATALOG);
    m_path(&m, backup, AI_CATALOG ".bak");
    assert(!rename(target, backup) && !mkdir(target, 0700));
    fetched = 0;
    assert(!m_ai_catalog_status(&m, true) && fetched == 1);
    assert(!rmdir(target) && !rename(backup, target));
    m.config = m_json_parse("{\"hosts_enabled\":true,\"groups\":["
        "{\"id\":\"ai\",\"enabled\":true,\"ai_dns\":true}],"
        "\"rule_groups\":{\"chatgpt.com\":\"ai\",\"*.claude.ai\":\"ai\",\"gemini.google.com\":\"ai\"}}");
    struct dns_ai_profiles profiles = {.legacy = UINT64_C(1) << 7};
    assert(m_ai_apply_ready(&m, profiles));
    m_ai_tick(&m);
    assert(!m_ai_apply_ready(&m, profiles) && scans == 1 && reloads == 1);
    m_ai_tick(&m);
    assert(scans == 1 && reloads == 1);
    m.ai_checked_ms[7] = 0;
    signal_ms = fake_now();
    expect_sample = true;
    unstable=true;
    m_ai_tick(&m);
    assert(scans == 2 && reloads == 1);
    J *live_status=m_ai_status(&m);
    assert(!strcmp(m_str(m_get(live_status,"ai"),"phase"),"degraded"));
    assert(m_int(m_get(live_status,"ai"),"stability")==98);
    assert(m_int(m_get(m_get(live_status,"ai"),"probe"),"stability")==100);
    json_object_put(live_status);
    unstable=false;
    expect_sample = false;
    J *scheduled = read_small(&m, AI_STATE);
    m_num(m_get(scheduled, "7"), "next", 0);
    char state_path[4096];
    m_path(&m, state_path, AI_STATE);
    assert(!m_json_save(state_path, scheduled));
    json_object_put(scheduled);
    m_ai_tick(&m);
    assert(scans == 3 && reloads == 1);
    m_ai_tick(&m);
    assert(scans == 3 && reloads == 1);
    signal_ms=0;
    wake_ms=fake_now();
    no_spare=true;
    m.ai_checked_ms[7]=wake_ms-14999;
    m_ai_tick(&m);
    assert(scans==3);
    m.ai_checked_ms[7]=wake_ms-15000;
    m_ai_tick(&m);
    m_ai_tick(&m);
    assert(scans==4 && reloads==1);
    no_spare=false;
    J *status = m_ai_status(&m);
    assert(m_int(m_get(m_get(status,"ai"),"statistics"),"wake_ms")==60000);
    wake_ms=0;
    assert(!strcmp(m_str(m_get(status, "ai"), "phase"), "ready"));
    json_object_put(status);
    for (unsigned round=0;round<2;round++) {
        partial_pool=true;
        unstable=slow_transport=round==1;
        scheduled=read_small(&m,AI_STATE);
        m_num(m_get(scheduled,"7"),"next",0);
        assert(!m_json_save(state_path,scheduled));
        json_object_put(scheduled);
        unsigned before=scans;
        m_ai_tick(&m);
        assert(scans==before+1);
        unstable=slow_transport=partial_pool=false;
    }
    for (int attempt=1;attempt<=3;attempt++) {
        scheduled=read_small(&m,AI_STATE);
        J *last=m_get(scheduled,"7");
        m_num(last,"next",0);
        m_text(last,"checked","2026-01-10T00:00:00Z");
        m_text(last,"claude_challenge_url",full);
        assert(!m_json_save(state_path,scheduled));
        json_object_put(scheduled);
        scan_failure=attempt;
        m_ai_tick(&m);
        status=m_ai_status(&m);
        J *current=m_get(status,"ai");
        assert(!strcmp(m_str(current,"phase"),"ready") && !strcmp(m_str(current,"url"),full));
        if (attempt<3) {
            assert(!strcmp(m_str(current,"scan_error"),attempt==1?"worker_failed":"invalid_result"));
            assert(!strcmp(m_str(current,"checked"),"2026-01-10T00:00:00Z"));
            assert(*m_str(current,"scan_error_at") && !m_ai_service_failed(current));
        } else {
            assert(!m_get(current,"scan_error") && !m_get(current,"scan_error_at"));
            assert(!strcmp(m_str(m_get(m_get(current,"probe"),"services"),"claude"),"browser_check"));
        }
        json_object_put(status);
    }
    scan_failure=0;
    assert(scans==9 && reloads==1);
    scheduled=read_small(&m,AI_STATE);
    m_num(m_get(scheduled,"7"),"next",time(NULL)+200);
    m_num(m_get(scheduled,"7"),"next_refill",time(NULL)+AI_REFILL_SECONDS);
    assert(!m_json_save(state_path,scheduled));
    no_spare=true;
    m_ai_tick(&m);
    assert(scans==9);
    m_num(m_get(scheduled,"7"),"next_refill",time(NULL)-1);
    assert(!m_json_save(state_path,scheduled));
    json_object_put(scheduled);
    expect_early_refill=true;
    scan_failure=1;
    m_ai_tick(&m);
    assert(scans==10 && reloads==1);
    scheduled=read_small(&m,AI_STATE);
    assert(m_int(m_get(scheduled,"7"),"next")>time(NULL)+AI_RETRY_SECONDS);
    assert(m_int(m_get(scheduled,"7"),"next_refill")>time(NULL));
    m_ai_tick(&m);
    assert(scans==10);
    m_num(m_get(scheduled,"7"),"next_refill",time(NULL)-1);
    assert(!m_json_save(state_path,scheduled));
    json_object_put(scheduled);
    scan_failure=0;
    m_ai_tick(&m);
    assert(scans==11 && reloads==1);
    scheduled=read_small(&m,AI_STATE);
    json_object_object_del(m_get(scheduled,"7"),"next_refill");
    assert(!m_json_save(state_path,scheduled));
    json_object_put(scheduled);
    expect_early_refill=false;
    m_ai_tick(&m);
    assert(scans==12 && reloads==1);
    scheduled=read_small(&m,AI_STATE);
    m_num(m_get(scheduled,"7"),"next_refill",time(NULL)-1);
    assert(!m_json_save(state_path,scheduled));
    json_object_put(scheduled);
    no_spare=false;
    expect_early_refill=true;
    m_ai_tick(&m); /* The core may not have supplied statistics yet. */
    assert(scans==13 && reloads==1);
    no_spare=expect_early_refill=false;
    json_object_put(m.config);
    m.config = m_json_parse("{\"hosts_enabled\":false,\"groups\":["
        "{\"id\":\"mixed\",\"enabled\":true,\"ai_dns\":true,\"ai_transport\":\"dot\"}],"
        "\"rule_groups\":{\"chatgpt.com\":\"mixed\",\"claude.ai\":\"mixed\","
        "\"gemini.google.com\":\"mixed\",\"grok.com\":\"mixed\"}}");
    signal_ms = 0;
    grok_phase = true;
    dns_ai_profiles_add(&profiles, 79);
    assert(m_ai_apply_ready(&m, profiles));
    m_ai_tick(&m);
    assert(scans == 14 && reloads == 2 && !m_ai_apply_ready(&m, profiles));
    J *stored = read_small(&m, AI_STATE);
    assert(!strcmp(m_str(m_get(stored, "7"), "url"), full) &&
           !strcmp(m_str(m_get(stored, "79"), "url"), grok_url));
    json_object_put(stored);
    json_object_put(m.config);
    pthread_mutex_destroy(&m.lock);
    char path[4096];
    m_path(&m, path, AI_STATE);
    assert(!unlink(path));
    m_path(&m, path, AI_CATALOG);
    assert(!unlink(path));
    m_path(&m, path, AI_CATALOG ".lock");
    assert(!unlink(path) && !rmdir(directory));
    return 0;
}
