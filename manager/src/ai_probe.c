/* SPDX-License-Identifier: MIT */
#include <fcntl.h>
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include "ai_internal.h"

static const struct {
  const char *id, *web_host, *probe_host, *probe_path, *web_path;
  enum check_kind check, web_check;
  unsigned probe_ms;
} ai_services[DNS_AI_SERVICE_COUNT] = {
    {"chatgpt", "chatgpt.com", "chatgpt.com", "/cdn-cgi/trace", "/", AI_TRACE, AI_CHATGPT_WEB, AI_PROBE_MS},
    {"claude", "claude.ai", "claude.ai", "/cdn-cgi/trace", "/login", AI_CLAUDE_TRACE, AI_CLAUDE_WEB, AI_CLAUDE_GEMINI_PROBE_MS},
    {"gemini", "gemini.google.com", "generativelanguage.googleapis.com", "/v1beta/models?key=smartdns-probe",
     "/app?hl=en", AI_GOOGLE_API, AI_GEMINI_WEB, AI_CLAUDE_GEMINI_PROBE_MS},
    {"grok", "grok.com", "grok.com", "/rest/app-chat/conversations", "/", AI_GROK_APP, AI_GROK_WEB, AI_GROK_PROBE_MS},
    {"openrouter", "openrouter.ai", "openrouter.ai", "/api/v1/models/count", "/", AI_OPENROUTER_API, AI_OPENROUTER_WEB, AI_GROK_PROBE_MS},
};

const char *ai_service_id(unsigned index) { return ai_services[index].id; }

static bool region_error(enum check_kind kind, const char *body) {
  body += strspn(body, " \t\r\n");
  if (*body != '{') return false;
  J *reply = m_json_parse(body);
  J *error = m_get(reply, "error");
  bool blocked = kind == AI_CHATGPT_WEB ?
      !strcmp(m_str(error, "code"), "unsupported_country_region_territory") :
      !strcmp(m_str(m_get(error, "details"), "error_code"), "region_unavailable");
  if (reply) json_object_put(reply);
  return blocked;
}

static enum evidence app_page(enum check_kind kind, int status, const char *body, bool challenge) {
  if (challenge) return AI_UNKNOWN;
  if (status >= 300 && status < 400) {
    /* The probe returns the Location value without following redirects. */
    static const char denied[] = "https://claude.com/app-unavailable-in-region";
    size_t path_len = strcspn(body, "?#");
    return kind == AI_CLAUDE_WEB && path_len == sizeof(denied) - 1 &&
           !strncmp(body, denied, path_len) ? AI_BLOCKED : AI_UNKNOWN;
  }
  if (status >= 500) return AI_FAILED;
  if (kind == AI_CHATGPT_WEB) {
    if (region_error(kind, body) ||
        strstr(body, ">OpenAI's services are not available in your country"))
      return AI_BLOCKED;
    if (status == 200 && strstr(body, "<title>ChatGPT</title>") &&
        strstr(body, "\"sessionRefreshOrigin\":\"https://chatgpt.com\"") &&
        strstr(body, "\"provider\":\"openai\"")) return AI_CONFIRMED;
  } else if (kind == AI_CLAUDE_WEB) {
    if (region_error(kind, body) ||
        strstr(body, ">Claude isn't available in your region"))
      return AI_BLOCKED;
    if (status == 200 && strstr(body, "<form") && strstr(body, "type=\"email\"") &&
        (strstr(body, "<title>Claude") || strstr(body, "| Claude</title>")))
      return AI_CONFIRMED;
  } else {
    if (strstr(body, ">This service is not available in your region.<")) return AI_BLOCKED;
    if (status == 200 && strstr(body, "<title>Grok</title>") &&
        strstr(body, "rel=\"canonical\" href=\"https://grok.com\"")) return AI_CONFIRMED;
  }
  return AI_UNKNOWN;
}

static const char gemini_location_url[] =
    "https://gemini.google.com/_/BardChatUi/data/batchexecute?rpcids=K4WWud&source-path=%2Fapp&hl=en&rt=c";
static const char gemini_location_form[] =
    "f.req=%5B%5B%5B%22K4WWud%22%2C%22%5B%5B0%5D%2C%5B%5C%22en%5C%22%5D%5D%22%2Cnull%2C%22generic%22%5D%5D%5D";

bool gemini_region_supported(const char *country) {
  /* Intersection of the Google Gemini web and API availability lists,
   * checked 2026-12-20. Unknown or differently formatted locations fail closed.
   * https://support.google.com/gemini/answer/13575153?hl=en
   * https://ai.google.dev/gemini-api/docs/available-regions */
  static const char *const allowed[] = {
    "Albania", "Algeria", "American Samoa", "Andorra", "Angola", "Anguilla",
    "Antarctica", "Antigua and Barbuda", "Argentina", "Armenia", "Aruba",
    "Australia", "Austria", "Azerbaijan", "Bahamas", "The Bahamas", "Bahrain",
    "Bangladesh", "Barbados", "Belgium", "Belize", "Benin", "Bermuda", "Bhutan",
    "Bolivia", "Bosnia and Herzegovina", "Botswana", "Brazil", "British Indian Ocean Territory",
    "British Virgin Islands", "Brunei", "Bulgaria", "Burkina Faso", "Burundi",
    "Cabo Verde", "Cape Verde", "Cambodia", "Cameroon", "Canada", "Caribbean Netherlands",
    "Cayman Islands", "Central African Republic", "Chad", "Chile", "Christmas Island",
    "Cocos (Keeling) Islands", "Colombia", "Comoros", "Cook Islands", "Costa Rica",
    "Côte d'Ivoire", "Ivory Coast", "Croatia", "Curaçao", "Czech Republic", "Czechia",
    "Democratic Republic of the Congo", "Denmark", "Djibouti", "Dominica", "Dominican Republic",
    "Ecuador", "Egypt", "El Salvador", "Equatorial Guinea", "Eritrea", "Estonia", "Eswatini",
    "Ethiopia", "Falkland Islands", "Falkland Islands (Islas Malvinas)", "Faroe Islands",
    "Fiji", "Finland", "France", "French Guiana", "Gabon", "Gambia", "The Gambia",
    "Georgia", "Germany", "Ghana", "Gibraltar", "Greece", "Greenland", "Grenada",
    "Guam", "Guatemala", "Guernsey", "Guinea", "Guinea-Bissau", "Guyana", "Haiti",
    "Heard Island and McDonald Islands", "Honduras", "Hungary", "Iceland", "India",
    "Indonesia", "Iraq", "Ireland", "Isle of Man", "Israel", "Italy", "Jamaica", "Japan",
    "Jersey", "Jordan", "Kazakhstan", "Kenya", "Kiribati", "Kosovo", "Kuwait", "Kyrgyzstan",
    "Laos", "Latvia", "Lebanon", "Lesotho", "Liberia", "Libya", "Liechtenstein", "Lithuania",
    "Luxembourg", "Madagascar", "Malawi", "Malaysia", "Maldives", "Mali", "Malta",
    "Marshall Islands", "Mauritania", "Mauritius", "Mexico", "Micronesia", "Moldova",
    "Monaco", "Mongolia", "Montenegro", "Montserrat", "Morocco", "Mozambique", "Namibia",
    "Nauru", "Nepal", "Netherlands", "New Caledonia", "New Zealand", "Nicaragua", "Niger",
    "Nigeria", "Niue", "Norfolk Island", "North Macedonia", "Northern Mariana Islands",
    "Norway", "Oman", "Pakistan", "Palau", "Palestine", "Panama", "Papua New Guinea",
    "Paraguay", "Peru", "Philippines", "Pitcairn Islands", "Poland", "Portugal", "Puerto Rico",
    "Qatar", "Republic of Cyprus", "Cyprus", "Republic of the Congo", "Romania", "Rwanda",
    "Réunion", "Saint Barthélemy", "Saint Helena, Ascension and Tristan da Cunha",
    "Saint Kitts and Nevis", "Saint Lucia", "Saint Pierre and Miquelon",
    "Saint Vincent and the Grenadines", "Samoa", "San Marino", "São Tomé and Príncipe",
    "Saudi Arabia", "Senegal", "Serbia", "Seychelles", "Sierra Leone", "Singapore",
    "Slovakia", "Slovenia", "Solomon Islands", "Somalia", "South Africa",
    "South Georgia and the South Sandwich Islands", "South Korea", "South Sudan",
    "Spain", "Sri Lanka", "Sudan", "Suriname", "Sweden", "Switzerland", "Taiwan",
    "Tajikistan", "Tanzania", "Thailand", "Timor-Leste", "Togo", "Tokelau", "Tonga",
    "Trinidad and Tobago", "Tunisia", "Turkmenistan", "Turks and Caicos Islands",
    "Tuvalu", "Türkiye", "Turkey", "Uganda", "Ukraine", "United Arab Emirates",
    "United Kingdom", "United States", "United States of America", "United States Minor Outlying Islands",
    "Uruguay", "U.S. Virgin Islands", "Uzbekistan", "Vanuatu", "Vatican City",
    "Venezuela", "Vietnam", "Wallis and Futuna", "Western Sahara", "Yemen", "Zambia",
    "Zimbabwe", "Åland Islands"
  };
  for (size_t i=0;i<sizeof(allowed)/sizeof(*allowed);i++)
    if (!strcmp(country,allowed[i])) return true;
  return false;
}

static bool gemini_region_denied(const char *country) {
  static const char *const denied[] = {"Russia","Russian Federation","Belarus","China",
    "Mainland China","Hong Kong","Macau","Macao","Iran","North Korea","Cuba","Syria","Myanmar"};
  for (size_t i=0;i<sizeof(denied)/sizeof(*denied);i++)
    if (!strcmp(country,denied[i])) return true;
  return false;
}

static const char *array_text(J *array,size_t index) {
  J *value=json_object_is_type(array,json_type_array) ? json_object_array_get_idx(array,index) : NULL;
  if (!json_object_is_type(value,json_type_string)) return NULL;
  const char *text=json_object_get_string(value);
  return strlen(text)==(size_t)json_object_get_string_len(value) ? text : NULL;
}

static enum evidence gemini_location_payload(const char *encoded,char country[64]) {
  enum evidence result=AI_UNKNOWN;
  J *payload=m_json_parse(encoded);
  J *location=json_object_is_type(payload,json_type_array) && json_object_array_length(payload)==1 ?
      json_object_array_get_idx(payload,0) : NULL;
  const char *place=array_text(location,0), *source=array_text(location,1);
  J *flag=json_object_is_type(location,json_type_array) ? json_object_array_get_idx(location,2) : NULL;
  if (place && source && !strcmp(source,"SWML_DESCRIPTION_FROM_YOUR_INTERNET_ADDRESS") &&
      json_object_is_type(flag,json_type_boolean) && !json_object_get_boolean(flag)) {
    const char *name=place;
    if (!gemini_region_supported(name) && !gemini_region_denied(name)) {
      const char *comma=strrchr(place,',');
      if (comma) { name=comma+1; while (*name==' ') name++; }
    }
    if (gemini_region_supported(name)) result=AI_CONFIRMED;
    else if (gemini_region_denied(name)) result=AI_BLOCKED;
    if (result!=AI_UNKNOWN) snprintf(country,64,"%s",name);
  }
  if (payload) json_object_put(payload);
  return result;
}

/* The anonymous RPC returns XSSI-prefixed, length-framed JSON. Validate
 * the whole response and exactly one result for the requested method. */
static enum evidence gemini_location_evidence(int status,const struct buffer *body,
                                              bool challenge,char country[64]) {
  *country=0;
  if (challenge || status!=200 || !body->data || body->size<6 ||
      memcmp(body->data,")]}'\n",5) || memchr(body->data,0,body->size)) return AI_UNKNOWN;
  const char *p=body->data+5, *end=body->data+body->size;
  bool seen=false;
  char verified[64]="";
  enum evidence result=AI_UNKNOWN;
  while (p<end) {
    while (p<end && *p=='\n') p++;
    if (p==end) break;
    if (!isdigit((unsigned char)*p)) return AI_UNKNOWN;
    char *frame;
    errno=0;
    unsigned long length=strtoul(p,&frame,10);
    if (errno || frame>=end || *frame!='\n' || length<2 ||
        length>(unsigned long)(end-frame) || frame[length-1]!='\n') return AI_UNKNOWN;
    char *text=strndup(frame+1,(size_t)length-2);
    J *rows=text ? m_json_parse(text) : NULL;
    free(text);
    if (!json_object_is_type(rows,json_type_array)) {
      if (rows) json_object_put(rows);
      return AI_UNKNOWN;
    }
    bool valid=true;
    for (size_t i=0;i<json_object_array_length(rows);i++) {
      J *row=json_object_array_get_idx(rows,i);
      const char *tag=array_text(row,0);
      if (!tag) { valid=false; break; }
      if (!strcmp(tag,"wrb.fr")) {
        const char *id=array_text(row,1), *payload=array_text(row,2);
        if (seen || !id || strcmp(id,"K4WWud") || !payload) { valid=false; break; }
        seen=true;
        result=gemini_location_payload(payload,verified);
      } else if (strcmp(tag,"di") && strcmp(tag,"af.httprm") && strcmp(tag,"e")) {
        valid=false;
        break;
      }
    }
    json_object_put(rows);
    if (!valid) return AI_UNKNOWN;
    p=frame+length;
  }
  if (seen) snprintf(country,64,"%s",verified);
  return seen ? result : AI_UNKNOWN;
}

static bool gemini_web_shell(int status,const char *body,bool challenge) {
  return status==200 && !challenge && strstr(body,"<base href=\"https://gemini.google.com/\">") &&
      strstr(body,"<meta name=\"application-name\" content=\"Gemini\">") &&
      strstr(body,"BardChatUi/manifest.json") && strstr(body,"WIZ_global_data");
}

static bool gemini_challenge(int status,const char *body,bool challenge) {
  static const char sorry[]="https://www.google.com/sorry/";
  return challenge || status==429 || (status>=300 && status<400 && body &&
      !strncmp(body,sorry,sizeof(sorry)-1));
}

static enum evidence google_api_evidence(int status,const char *body,bool challenge) {
  if (strstr(body,"location is not supported")) return AI_BLOCKED;
  if (challenge) return AI_UNKNOWN;
  if (status!=400) return AI_FAILED;
  J *reply=m_json_parse(body), *error=m_get(reply,"error"), *details=m_get(error,"details");
  bool valid=false;
  if (json_object_is_type(m_get(error,"code"),json_type_int) && m_int(error,"code")==400 &&
      !strcmp(m_str(error,"status"),"INVALID_ARGUMENT") && json_object_is_type(details,json_type_array)) {
    for (size_t i=0;i<json_object_array_length(details);i++) {
      J *item=json_object_array_get_idx(details,i);
      if (!strcmp(m_str(item,"@type"),"type.googleapis.com/google.rpc.ErrorInfo") &&
          !strcmp(m_str(item,"reason"),"API_KEY_INVALID") && !strcmp(m_str(item,"domain"),"googleapis.com") &&
          !strcmp(m_str(m_get(item,"metadata"),"service"),"generativelanguage.googleapis.com")) valid=true;
    }
  }
  if (reply) json_object_put(reply);
  return valid ? AI_CONFIRMED : AI_FAILED;
}

static enum evidence http_evidence(enum check_kind kind, int status,
                                   const char *body, bool challenge) {
  if (challenge && kind == AI_CLAUDE_WEB &&
      app_page(kind, status, body, false) == AI_BLOCKED) return AI_BLOCKED;
  if (challenge && (kind == AI_CLAUDE_TRACE || kind == AI_CLAUDE_WEB))
    return status == 403 ? AI_CF_CHALLENGE : AI_UNKNOWN;
  if (kind == AI_GEMINI_WEB) {
    if (challenge) return AI_UNKNOWN;
    if (strstr(body, "\\\"45631641\\\":false,") ||
        strstr(body, "Gemini isn't supported in your country") ||
        strstr(body, "Gemini пока не поддерживается в вашей стране") || status==451)
      return AI_BLOCKED;
    return AI_UNKNOWN; /* The shell itself does not prove the region. */
  }
  if (kind == AI_CHATGPT_WEB || kind == AI_CLAUDE_WEB || kind == AI_GROK_WEB)
    return app_page(kind, status, body, challenge);
  if (kind == AI_GOOGLE_API) return google_api_evidence(status,body,challenge);
  if (kind == AI_OPENROUTER_API || kind == AI_OPENROUTER_WEB) {
    if (status == 451) return AI_BLOCKED;
    if (challenge || status != 200) return AI_UNKNOWN;
    if (kind == AI_OPENROUTER_WEB)
      return strstr(body,"<title>") && strstr(body,"OpenRouter") ? AI_CONFIRMED : AI_UNKNOWN;
    J *reply=m_json_parse(body), *data=m_get(reply,"data");
    bool valid=json_object_is_type(m_get(data,"count"),json_type_int) && m_int(data,"count")>0;
    if (reply) json_object_put(reply);
    return valid ? AI_CONFIRMED : AI_UNKNOWN;
  }
  if (kind == AI_GROK_APP) {
    if (((status == 403 || status == 451) && strstr(body, "not available in your region")) ||
        (status == 200 && strstr(body, ">This service is not available in your region.<")))
      return AI_BLOCKED;
    if (challenge) return AI_UNKNOWN;
    if (status != 401) return AI_FAILED;
    J *reply = m_json_parse(body);
    bool expected = m_int(reply, "code") == 16 &&
                    strstr(m_str(reply, "message"), "unauthenticated:no-credentials");
    if (reply) json_object_put(reply);
    return expected ? AI_CONFIRMED : AI_FAILED;
  }
  if (status != 200)
    return status == 403 && challenge ? AI_UNKNOWN : AI_FAILED;
  for (const char *line = body; *line;) {
    size_t n = strcspn(line, "\r\n");
    if (n == 6 && !strncmp(line, "loc=", 4) &&
        line[4] >= 'A' && line[4] <= 'Z' &&
        (line[5] == '1' || (line[5] >= 'A' && line[5] <= 'Z'))) {
      static const char restricted[][3] = {
        "RU", "BY", "CN", "HK", "MO", "IR", "KP", "CU", "SY", "T1", "XX"
      };
      for (size_t i = 0; i < sizeof(restricted) / sizeof(*restricted); i++)
        if (!strncmp(line + 4, restricted[i], 2))
          return AI_BLOCKED;
      return AI_CONFIRMED;
    }
    line += n;
    line += strspn(line, "\r\n");
  }
  return AI_UNKNOWN;
}


/* upstream_exchange already matched the question and validated record lengths
 * (including SOA RDATA). Follow CNAMEs even when answers are out of order. */
static enum aaaa_quality gemini_aaaa(const uint8_t *wire, size_t length,
                                     const struct dns_question *q) {
  if (dns_u16(wire + 2) & 0x020f) return AAAA_POOR;
  unsigned answers = dns_u16(wire + 6), authority = dns_u16(wire + 8);
  unsigned total = answers + authority + dns_u16(wire + 10);
  char target[DNS_MAX_NAME];
  strcpy(target, q->name);
  for (unsigned hop = 0; hop <= answers && hop <= 16; hop++) {
    char alias[DNS_MAX_NAME] = "";
    bool address = false, soa = false;
    size_t pos = q->end;
    for (unsigned i = 0; i < total; i++) {
      char owner[DNS_MAX_NAME];
      if (dns_name(wire, length, &pos, owner) || pos + 10 > length) return AAAA_POOR;
      unsigned type = dns_u16(wire + pos), cls = dns_u16(wire + pos + 2);
      unsigned size = dns_u16(wire + pos + 8);
      if (type == 41 && wire[pos + 4]) return AAAA_POOR; /* extended RCODE */
      pos += 10;
      if (pos + size > length) return AAAA_POOR;
      if (i < answers && cls == 1 && !strcmp(owner, target)) {
        if (type == 28) {
          char ip[INET6_ADDRSTRLEN];
          if (size != 16 || (wire[pos] & 0xe0) != 0x20 ||
              !inet_ntop(AF_INET6, wire + pos, ip, sizeof(ip)) || !m_public(ip)) return AAAA_POOR;
          address = true;
        } else if (type == 5) {
          size_t end = pos;
          if (*alias || dns_name(wire, length, &end, alias) || end != pos + size || !*alias)
            return AAAA_POOR;
        }
      } else if (i >= answers && i < answers + authority && type == 6 && cls == 1) {
        size_t n = strlen(target), zone = strlen(owner);
        if (!zone || (zone <= n && (zone == n || target[n-zone-1] == '.') &&
                      !strcmp(target+n-zone, owner))) soa = true;
      }
      pos += size;
    }
    if (!*alias) return address || soa ? AAAA_GOOD : AAAA_POOR;
    if (address) return AAAA_POOR;
    strcpy(target, alias);
  }
  return AAAA_POOR;
}

enum aaaa_quality gemini_quality(const struct ai_probe *probe) {
  if (!probe->gemini_web || !probe->gemini_api) return AAAA_UNKNOWN;
  return probe->gemini_web == AAAA_GOOD && probe->gemini_api == AAAA_GOOD ? AAAA_GOOD : AAAA_POOR;
}

/* A scan must have time to check both the current route and a replacement,
 * including their optional sample queries, before the worker deadline. */
static unsigned phase_budget(unsigned services, unsigned i) {
  unsigned count = 0;
  for (unsigned bit = 0; bit < DNS_AI_SERVICE_COUNT; bit++)
    if (services & (1U << bit)) count++;
  unsigned fair_share = (AI_SCAN_SECONDS * 1000U - 2U * AI_PROBE_MS - 10000U) / (4U * count);
  return ai_services[i].probe_ms < fair_share ? ai_services[i].probe_ms : fair_share;
}

unsigned candidate_budget(unsigned profile) {
  unsigned budget = 0;
  unsigned services = dns_ai_services(profile);
  for (unsigned i = 0; i < DNS_AI_SERVICE_COUNT; i++)
    if (services & (1U << i)) budget += 2U * phase_budget(services, i);
  return budget;
}

static int check_https(struct manager *m, struct ai_probe *p, enum check_kind kind,
                       const char *url, const char *ip, uint64_t deadline,
                       struct buffer *body, int *status, bool *challenge, size_t limit) {
  struct ai_scan *scan=p->scan;
  m->error[0]=0;
  for (unsigned i=0;scan && i<scan->count;i++) {
    const struct failed_target *f=&scan->failed[i];
    if (f->kind==kind && !strcmp(ip,f->ip)) {
      p->shared_failures++;
      m_error(m,"Repeated connection failure in this scan");
      return f->error;
    }
  }
  uint64_t now=dns_now_ms();
  if (now>=deadline) return PROBE_TCP;
  /* Budget the retry inside the family deadline. Keep short windows intact. */
  uint64_t first=deadline-now>=1500 ? deadline-(deadline-now)/3 : deadline;
  for (unsigned attempt=0;;attempt++) {
    uint64_t end=attempt ? deadline : first;
    int error=m_https_probe(m,url,ip,end,body,status,challenge,limit,
                            kind==AI_GEMINI_LOCATION ? gemini_location_form : NULL);
    if (error!=PROBE_TCP && error!=-1) p->tcp_ok++;
    if (!error || error==PROBE_HTTP) p->https_tls_ok++;
    if (!error) p->http_ok++;
    bool transient=error==PROBE_TCP || error==PROBE_TLS_RETRY ||
                   (error==PROBE_HTTP && !*status && dns_now_ms()>=end);
    if (!transient) return error;
    if (attempt) {
      if (scan && error!=PROBE_HTTP && scan->count<sizeof(scan->failed)/sizeof(scan->failed[0])) {
        struct failed_target *f=&scan->failed[scan->count++];
        f->kind=kind;
        f->error=error;
        snprintf(f->ip,sizeof(f->ip),"%s",ip);
      }
      return error;
    }
    if (dns_now_ms()+200>=deadline) return error;
    p->retries++;
    free(body->data);
    *body=(struct buffer){0};
    *status=0;
    *challenge=false;
    m->error[0]=0;
  }
}

static enum evidence probe_service(struct manager *m, const char *domain, const char *path,
                      enum check_kind kind, struct upstream *server,
                      const struct bootstrap_servers *boot, uint8_t *wire,
                      uint64_t end, struct ai_probe *probe, enum aaaa_quality *aaaa) {
  char url[384];
  snprintf(url, sizeof(url), "https://%s%s", domain, path);
  size_t prefix_limit = 0;
  if (kind == AI_CHATGPT_WEB || kind == AI_GROK_WEB) prefix_limit = 32U << 10;
  if (kind == AI_CLAUDE_WEB || kind == AI_GEMINI_WEB || kind == AI_OPENROUTER_WEB) prefix_limit = 96U << 10;
  enum evidence outcomes[2] = {AI_FAILED, AI_FAILED};
  bool temporary=false, gemini_inconclusive=false;
  for (unsigned family = 0; family < 2; family++) {
    uint16_t type = family ? 28 : 1;
    uint8_t question[512];
    size_t length = 0, size = dns_make_question(question, domain, type, 0);
    uint64_t current = dns_now_ms();
    if (current >= end)
      break;
    uint64_t deadline = family ? end : current + (end - current) / 2;
    struct dns_question q;
    int exchange = upstream_exchange(server, boot, NULL, question, size, wire, &length, deadline);
    if (exchange<0 && server->health.tls_error.stage)
      tls_failure_text(&server->health.tls_error,probe->tls_error,sizeof(probe->tls_error));
    if (aaaa && family && exchange == UPSTREAM_DNS_ERROR) *aaaa = AAAA_POOR;
    if (!probe->dns_ok && !probe->errors) probe->first_exchange_ms = dns_now_ms() - current;
    if (exchange || dns_question(wire, length, &q)) {
      probe->errors++;
      if (exchange < 0) probe->transport_errors++;
      if (server->health.timed_out || dns_now_ms() >= deadline) probe->timeouts++;
      continue;
    }
    probe->dns_ok++;
    probe->reused += server->health.reused;
    probe->connect_ms += server->health.connect_ms;
    probe->latency += server->health.latency_ms;
    if (aaaa && family) *aaaa = gemini_aaaa(wire, length, &q);
    unsigned rcode = dns_u16(wire + 2) & 15;
    if (rcode) {
      if (rcode == 2 || rcode == 5) probe->errors++;
      continue;
    }
    char addresses[16][INET6_ADDRSTRLEN];
    size_t count=0;
    uint32_t ttl=UINT32_MAX;
    if (!dns_answer_addresses(wire,length,addresses,&count,&ttl,true)) continue;
    for (size_t i=0;i<count && i<2 && dns_now_ms()<deadline;i++) {
        const char *ip=addresses[i];
        struct buffer body = {0};
        int status = 0;
        bool challenge = false;
        enum evidence result = AI_FAILED;
        int error=check_https(m,probe,kind,url,ip,deadline,&body,&status,&challenge,prefix_limit);
        if (!error)
          result = http_evidence(kind, status, body.data ? body.data : "", challenge);
        /* Verify the region through the same address that served the app. */
        if (!error && kind==AI_GEMINI_WEB && result!=AI_BLOCKED &&
            gemini_web_shell(status,body.data ? body.data : "",challenge)) {
          free(body.data);
          body=(struct buffer){0};
          status=0;
          challenge=false;
          error=check_https(m,probe,AI_GEMINI_LOCATION,gemini_location_url,ip,deadline,&body,&status,&challenge,0);
          result=AI_FAILED;
          if (!error) {
            char country[64];
            result=gemini_location_evidence(status,&body,challenge,country);
            if (result==AI_CONFIRMED || result==AI_BLOCKED)
              snprintf(probe->gemini_region,sizeof(probe->gemini_region),"%s",country);
            if (result==AI_BLOCKED) m_error(m,"Gemini: unsupported region %s",country);
            else if (result!=AI_CONFIRMED) m_error(m,gemini_challenge(status,body.data,challenge) ?
                "Gemini: anti-abuse challenge" : "Gemini: region proof unavailable");
          }
        } else if (!error && kind==AI_GEMINI_WEB && result==AI_UNKNOWN) {
          if (gemini_challenge(status,body.data,challenge))
            m_error(m,"Gemini: anti-abuse challenge");
          else if (status==200) m_error(m,"Gemini: application shell not verified");
        }
        if (!error) {
          probe->tls_ok++;
          if (result==AI_CONFIRMED || result==AI_CF_CHALLENGE) {
            char *target=probe->targets[kind][family*2+i];
            snprintf(target,INET6_ADDRSTRLEN,"%s",ip);
          }
        }
        if (error || result!=AI_CONFIRMED) {
          bool retry=error==PROBE_TCP || error==PROBE_TLS_RETRY ||
                     (error==PROBE_HTTP && dns_now_ms()>=deadline) ||
                     (!error && (status==502 || status==503 || status==504) && result!=AI_BLOCKED);
          const char *stage=error==PROBE_TCP ? "TCP" : error==PROBE_CERT ? "certificate" :
                            !error || error==PROBE_HTTP ? "HTTP" : "TLS";
          if (!probe->https_hard || error==PROBE_CERT || result==AI_BLOCKED)
            snprintf(probe->https_detail,sizeof(probe->https_detail),
                     "%s IPv%u %s %s status=%d %.300s",domain,family ? 6U : 4U,ip,stage,status,m->error);
          if (error && !strncmp(m->error,"OpenSSL ",8))
            snprintf(probe->tls_error,sizeof(probe->tls_error),"HTTPS %.80s: %.410s",domain,m->error);
          if (retry) temporary=true;
          else if (error || result==AI_BLOCKED) probe->https_hard=true;
          if (retry && !error && !probe->primary) result=AI_FAILED;
        }
        free(body.data);
        if (kind==AI_GEMINI_WEB && result==AI_UNKNOWN) gemini_inconclusive=true;
        if (result == AI_FAILED) {
          probe->errors++;
          if (dns_now_ms() >= deadline) probe->timeouts++;
        }
        if (result == AI_BLOCKED) return AI_BLOCKED;
        if ((kind==AI_GEMINI_WEB || kind==AI_GOOGLE_API) && error==PROBE_CERT) return AI_FAILED;
        if (result > outcomes[family]) outcomes[family] = result;
        /* A second address can land in a different region. */
    }
  }
  if (gemini_inconclusive) {
    *probe->gemini_region=0;
    return AI_UNKNOWN;
  }
  if (temporary && outcomes[0]==AI_FAILED && outcomes[1]==AI_FAILED) probe->https_retry=true;
  return outcomes[0] > outcomes[1] ? outcomes[0] : outcomes[1];
}

bool candidate_score(struct manager *m, const char *url, unsigned profile,
                            const struct bootstrap_servers *boot, uint8_t *wire,
                            struct ai_probe *probe, const struct dns_question *sample,
                            bool current, struct ai_scan *scan) {
  struct upstream server;
  memset(probe, 0, sizeof(*probe));
  probe->primary=current;
  probe->scan=scan;
  if (!m_ai_route(url, profile) || upstream_init(&server, url))
    return false;
  server.public_only = true;
  server.short_idle = true;
  bool valid = true;
  unsigned services = dns_ai_services(profile);
  uint64_t end = dns_now_ms() + candidate_budget(profile);
  for (unsigned i = 0; i < DNS_AI_SERVICE_COUNT && dns_now_ms() < end; i++) {
    if (!(services & (1U << i))) continue;
    uint64_t deadline = dns_now_ms() + phase_budget(services, i);
    if (deadline > end) deadline = end;
    bool gemini = ai_services[i].check == AI_GOOGLE_API;
    enum evidence proof = probe_service(m, ai_services[i].probe_host, ai_services[i].probe_path,
                                       ai_services[i].check, &server, boot, wire, deadline, probe,
                                       gemini ? &probe->gemini_api : NULL);
    if (proof == AI_CONFIRMED) {
      deadline = dns_now_ms() + phase_budget(services, i);
      if (deadline > end) deadline = end;
      proof = probe_service(m, ai_services[i].web_host, ai_services[i].web_path,
                            ai_services[i].web_check, &server, boot, wire, deadline, probe,
                            gemini ? &probe->gemini_web : NULL);
      if (ai_services[i].check == AI_CLAUDE_TRACE && proof == AI_CF_CHALLENGE)
        proof = AI_CLAUDE_BROWSER;
    }
    if (proof == AI_UNKNOWN || proof == AI_CF_CHALLENGE) probe->inconclusive = true;
    probe->services[i] = proof;
  }
  for (unsigned i = 0; i < DNS_AI_SERVICE_COUNT; i++)
    if ((services & (1U << i)) && probe->services[i] != AI_CONFIRMED &&
        probe->services[i] != AI_CLAUDE_BROWSER) valid = false;
  /* Warm follow-up queries must not hide an unusable cold start. Keep a
   * working primary until the scanner verifies a replacement. */
  if (valid && !current && probe->first_exchange_ms>AI_EXCHANGE_MS) {
    valid=false;
    probe->errors++;
    probe->timeouts++;
  }
  if (valid && sample) {
    /* Candidates must pass a cold start. On the active route the engine
     * reuses the established session, including after a health probe. */
    if (!current) upstream_disconnect(&server);
    uint8_t q[512];
    size_t n = dns_make_question(q, sample->name, sample->type, 0), length = 0;
    uint64_t deadline = dns_now_ms() + AI_EXCHANGE_MS;
    int exchange = n ? upstream_exchange(&server, boot, NULL, q, n, wire, &length, deadline) : -1;
    if (exchange<0 && server.health.tls_error.stage)
      tls_failure_text(&server.health.tls_error,probe->tls_error,sizeof(probe->tls_error));
    if (exchange < 0 && (server.health.timed_out || dns_now_ms() >= deadline)) probe->timeouts++;
    valid = !exchange && length >= 12;
    if (valid) {
      unsigned rcode = dns_u16(wire + 2) & 15;
      valid = rcode == 0 || (current && rcode == 3);
    }
    if (!valid) probe->errors++;
  }
  upstream_free(&server);
  return valid;
}
