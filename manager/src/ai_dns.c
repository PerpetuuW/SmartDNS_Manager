/* SPDX-License-Identifier: MIT */
#include "manager.h"
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

#define AI_CATALOG_URL "https://raw.githubusercontent.com/shurshick/SmartDNS_Manager/main/manager/dns-ai/providers.json"
#define AI_STATE "active.hosts.dns-ai.json"
#define AI_CATALOG "dns-ai-catalog.json"
#define AI_MAX_PROVIDERS 32
#define AI_MAX_ENDPOINTS 8
#define AI_MAX_CANDIDATES 128
#define AI_CATALOG_LIMIT (48U << 10)
#define AI_PROBE_MS 3500U
#define AI_GROK_PROBE_MS 6000U
#define AI_CLAUDE_GEMINI_PROBE_MS 10000U
#define AI_SCAN_SECONDS 120U
#define AI_HEALTH_SECONDS 300
#define AI_RETRY_SECONDS 15
#define AI_SEARCH_SECONDS 45
#define AI_ALTERNATIVE_SECONDS 1800
#define AI_RECENT_SUCCESS_SECONDS 7200
extern const unsigned char smartdns_ai_catalog[];
extern const size_t smartdns_ai_catalog_size;

static unsigned domain_profile(const char *domain) {
  if (*domain == '*' && domain[1] != '.') domain++;
  static const struct { const char *suffix; unsigned service; } domains[] = {
    {"chatgpt.com", 1}, {"openai.com", 1}, {"oaistatic.com", 1}, {"oaiusercontent.com", 1},
    {"oaistatsig.com", 1}, {"cdn.openaimerge.com", 1}, {"chat.com", 1},
    {"claude.ai", 2}, {"claude.com", 2}, {"anthropic.com", 2}, {"claudeusercontent.com", 2},
    {"claude.app", 2}, {"claudemcpcontent.com", 2},
    {"gemini.google.com", 4}, {"gemini.google", 4}, {"bard.google.com", 4},
    {"aistudio.google.com", 4}, {"ai.studio", 4}, {"ai.google.dev", 4},
    {"makersuite.google.com", 4}, {"generativeai.google", 4}, {"generativelanguage.googleapis.com", 4},
    {"geminiweb-pa.clients.google.com", 4}, {"geminiweb-pa.clients6.google.com", 4},
    {"alkalicore-pa.clients6.google.com", 4}, {"webchannel-alkalimakersuite-pa.clients6.google.com", 4},
    {"jnn-pa.googleapis.com", 4}, {"geller-pa.googleapis.com", 4},
    {"robinfrontend-pa.googleapis.com", 4}, {"proactivebackend-pa.googleapis.com", 4},
    {"alkalimakersuite-pa.clients6.google.com", 4}, {"gemini.gstatic.com", 4},
    {"cloudaicompanion.googleapis.com", 4}, {"cloudcode-pa.googleapis.com", 4},
    {"antigravity.google", 4}, {"antigravity.google.com", 4}, {"antigravity-unleash.goog", 4},
    {"antigravity-pa.googleapis.com", 4}, {"antigravity.googleapis.com", 4},
    {"aicode.googleapis.com", 4}, {"aida.googleapis.com", 4}, {"daily-cloudcode-pa.googleapis.com", 4},
    {"antigravity-cli-auto-updater-974169037036.us-central1.run.app", 4},
    {"antigravity-hub-auto-updater-974169037036.us-central1.run.app", 4},
    {"businessaicode.googleapis.com", 4}, {"businessaicode.mtls.googleapis.com", 4},
    {"businessaicode.us.rep.googleapis.com", 4}, {"businessaicode.eu.rep.googleapis.com", 4},
    {"aiplatform.googleapis.com", 4}, {"aiplatform.mtls.googleapis.com", 4},
    {"aiplatform.us.rep.googleapis.com", 4}, {"aiplatform.eu.rep.googleapis.com", 4},
    {"discoveryengine.googleapis.com", 4}, {"discoveryengine.mtls.googleapis.com", 4},
    {"us-discoveryengine.googleapis.com", 4}, {"us-discoveryengine.mtls.googleapis.com", 4},
    {"eu-discoveryengine.googleapis.com", 4}, {"eu-discoveryengine.mtls.googleapis.com", 4},
    {"grok.com", DNS_AI_GROK}, {"grokusercontent.com", DNS_AI_GROK},
    {"accounts.x.ai", DNS_AI_GROK}, {"accounts.spacexsi.com", DNS_AI_GROK},
    {"api.x.ai", DNS_AI_GROK}, {"app-media.x.ai", DNS_AI_GROK}, {"media.x.ai", DNS_AI_GROK},
  };
  size_t n = strlen(domain);
  for (size_t i = 0; i < sizeof(domains) / sizeof(*domains); i++) {
    size_t suffix = strlen(domains[i].suffix);
    if (n >= suffix && (n == suffix || domain[n - suffix - 1] == '.') &&
        !strcmp(domain + n - suffix, domains[i].suffix))
      return domains[i].service;
  }
  return 0;
}

J *m_ai_group_profiles(J *config) {
  J *result = NULL, *groups = m_get(config, "groups");
  for (size_t i = 0; i < json_object_array_length(groups); i++) {
    J *group = json_object_array_get_idx(groups, i);
    if (!m_bool(group, "ai_dns"))
      continue;
    if (!result)
      result = json_object_new_object();
    m_num(result, m_str(group, "id"), 0);
  }
  if (!result)
    return NULL;
  J *assignments = m_get(config, "rule_groups");
  json_object_object_foreach(assignments, domain, group) {
    J *profile = m_get(result, json_object_get_string(group));
    if (profile) {
      unsigned old = (unsigned)json_object_get_int(profile);
      if (old != DNS_AI_SERVICE_MASK)
        json_object_set_int(profile, (int)(old | domain_profile(domain)));
    }
  }
  for (size_t i = 0; i < json_object_array_length(groups); i++) {
    J *group = json_object_array_get_idx(groups, i);
    J *profile = m_get(result, m_str(group, "id"));
    int code = m_ai_transport(m_str(group, "ai_transport"));
    unsigned services = profile ? (unsigned)json_object_get_int(profile) : 0U;
    if (services)
      json_object_set_int(profile, (int)dns_ai_profile_id(services, code > 0 ? (unsigned)code : 0U));
  }
  return result;
}

static const char *const ai_transports[] = {"auto", "doh3", "doh", "doq", "dot"};
int m_ai_transport(const char *name) {
  if (!*name) return 0;
  for (unsigned i = 0; i < sizeof(ai_transports) / sizeof(*ai_transports); i++)
    if (!strcmp(name, ai_transports[i])) return (int)i;
  return -1;
}

static unsigned endpoint_transport(const char *url) {
  if (!strncmp(url, "h3://", 5)) return 1;
  if (!strncmp(url, "https://", 8)) return 2;
  if (!strncmp(url, "quic://", 7)) return 3;
  if (!strncmp(url, "tls://", 6)) return 4;
  return 0;
}

bool m_ai_url(const char *url) {
  if (!endpoint_transport(url) || strlen(url) > 250 || strpbrk(url, "@#?\\"))
    return false;
  struct upstream server;
  if (upstream_init(&server, url))
    return false;
  uint8_t address[16];
  bool valid = strchr(server.host, '.') && server.host[strlen(server.host) - 1] != '.' &&
               strspn(server.host, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-.") ==
                   strlen(server.host) &&
               inet_pton(AF_INET, server.host, address) != 1 && m_domain(server.host);
  upstream_free(&server);
  return valid;
}

/* Only a completed selection with no replacement confirms a service failure. */
bool m_ai_service_failed(J *row) {
  if (m_bool(row, "confirmed_failure")) return true;
  return !strcmp(m_str(row, "phase"), "unavailable") &&
         !strcmp(m_str(row, "reason"), "no_confirmed_endpoint") &&
         m_int(row, "failures") > 0;
}

bool m_ai_route(const char *url, unsigned profile) {
  return profile < DNS_AI_PROFILE_COUNT && dns_ai_services(profile) && m_ai_url(url) &&
         (!dns_ai_transport(profile) || endpoint_transport(url) == dns_ai_transport(profile));
}

static bool endpoint_key(const char *url, char key[352]) {
  struct upstream server;
  if (!m_ai_url(url) || upstream_init(&server, url)) return false;
  for (char *p = server.host; *p; p++)
    if (*p >= 'A' && *p <= 'Z') *p = (char)(*p + 'a' - 'A');
  int n = snprintf(key, 352, "%u:%s:%ld", (unsigned)server.protocol, server.host,
                   strtol(server.port, NULL, 10));
  bool fits = n >= 0 && (size_t)n + strlen(server.path) < 352;
  if (fits) strcpy(key + n, server.path);
  upstream_free(&server);
  return fits;
}

static int catalog_lock(struct manager *m, const char *name) {
  char file[128], path[4096];
  snprintf(file, sizeof(file), "%.100s.lock", name);
  m_path(m, path, file);
  int fd = open(path, O_CREAT | O_WRONLY | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (fd >= 0 && flock(fd, LOCK_EX | LOCK_NB)) {
    close(fd);
    return -1;
  }
  return fd;
}

static J *read_small(struct manager *m, const char *name) {
  char path[4096];
  m_path(m, path, name);
  size_t size;
  char *data = m_read(path, DNS_AI_STATE_LIMIT, &size);
  J *result = data && !memchr(data, 0, size) ? m_json_parse(data) : NULL;
  free(data);
  return result;
}

static bool validate_catalog(J *catalog, bool unique) {
  J *providers = m_get(catalog, "providers");
  int64_t schema = m_int(catalog, "schema");
  if (!json_object_is_type(m_get(catalog, "schema"), json_type_int) ||
      (schema != 1 && schema != 2) || !json_object_is_type(providers, json_type_array))
    return false;
  size_t count = json_object_array_length(providers), total = 0;
  if (!count || count > AI_MAX_PROVIDERS)
    return false;
  J *seen = json_object_new_object();
  bool valid = seen != NULL;
  for (size_t i = 0; valid && i < count; i++) {
    J *provider = json_object_array_get_idx(providers, i);
    const char *id = m_str(provider, "id"), *name = m_str(provider, "name");
    valid = m_id(id) && *name && strlen(name) <= 80 && !m_get(seen, id);
    if (!valid) break;
    m_flag(seen, id, true);
    J *endpoints = m_get(provider, "endpoints"), *enabled = m_get(provider, "enabled");
    if (schema == 2 && (!json_object_is_type(endpoints, json_type_array) ||
        (enabled && !json_object_is_type(enabled, json_type_boolean)))) {
      valid = false;
      break;
    }
    size_t n = schema == 2 ? json_object_array_length(endpoints) : 1;
    if (!n || n > AI_MAX_ENDPOINTS) valid = false;
    for (size_t j = 0; valid && j < n; j++) {
      J *entry = schema == 2 ? json_object_array_get_idx(endpoints, j) : provider;
      const char *url = m_str(entry, "url"), *status = m_str(entry, "status");
      if ((size_t)json_object_get_string_len(m_get(entry, "url")) != strlen(url)) {
        valid = false;
        break;
      }
      unsigned protocol = endpoint_transport(url);
      if (schema == 2)
        valid = protocol && !strcmp(ai_transports[protocol], m_str(entry, "protocol")) &&
                (!*status || !strcmp(status, "confirmed") || !strcmp(status, "experimental") ||
                 !strcmp(status, "unavailable") || !strcmp(status, "retired"));
      else {
        struct upstream server;
        valid = !m_source_url(url, &server);
        if (valid) {
          valid = !strcmp(server.path, "/dns-query");
          upstream_free(&server);
        }
      }
      char key[352];
      valid = valid && ++total <= AI_MAX_CANDIDATES && endpoint_key(url, key) &&
              (!unique || !m_get(seen, key));
      if (valid && unique) m_flag(seen, key, true);
    }
  }
  if (seen) json_object_put(seen);
  return valid;
}

static bool catalog_valid(J *catalog) { return validate_catalog(catalog, true); }

static J *builtin_catalog(void) {
  if (smartdns_ai_catalog_size > AI_CATALOG_LIMIT)
    return NULL;
  char *data = malloc(smartdns_ai_catalog_size + 1);
  if (!data) return NULL;
  memcpy(data, smartdns_ai_catalog, smartdns_ai_catalog_size);
  data[smartdns_ai_catalog_size] = 0;
  J *catalog = m_json_parse(data);
  free(data);
  if (catalog_valid(catalog)) return catalog;
  if (catalog) json_object_put(catalog);
  return NULL;
}

static J *catalog_load(struct manager *m, bool refresh, bool force) {
  int lock = refresh ? catalog_lock(m, AI_CATALOG) : -1;
  J *cache = read_small(m, AI_CATALOG);
  J *catalog = m_get(cache, "catalog");
  if (!catalog_valid(catalog)) catalog = NULL;
  int64_t now = time(NULL), checked = m_int(cache, "checked");
  if (lock >= 0 && (force || checked <= 0 || checked > now || now - checked >= 6 * 3600)) {
    struct buffer body = {0};
    int status = 0;
    J *meta = NULL, *remote = NULL;
    J *previous = catalog ? m_get(cache, "http") : NULL;
    int failed = m_fetch_dns_list(m, AI_CATALOG_URL, previous, false, &body, &meta, &status);
    if (!failed && status == 200 && body.data && body.size <= AI_CATALOG_LIMIT &&
        !memchr(body.data, 0, body.size))
      remote = m_json_parse(body.data);
    free(body.data);
    if (!json_object_is_type(cache, json_type_object)) {
      if (cache) json_object_put(cache);
      cache = json_object_new_object();
    }
    const char *message = "";
    if (catalog_valid(remote)) {
      m_add(cache, "catalog", remote);
      catalog = remote;
      remote = NULL;
      if (meta) {
        m_add(cache, "http", meta);
        meta = NULL;
      }
    } else if (failed)
      message = "Ошибка загрузки каталога";
    else if (status != 304 || !catalog)
      message = "GitHub вернул некорректный каталог";
    if (remote) json_object_put(remote);
    if (meta) json_object_put(meta);
    if (!*message) json_timestamp(cache, "updated", now);
    m_text(cache, "error", message);
    m_num(cache, "checked", now);
    char path[4096];
    m_path(m, path, AI_CATALOG);
    m_json_save(path, cache);
  }
  if (lock >= 0) close(lock);
  if (catalog) json_object_get(catalog);
  if (cache) json_object_put(cache);
  return catalog ? catalog : builtin_catalog();
}

J *m_ai_catalog_status(struct manager *m, bool refresh) {
  J *catalog = catalog_load(m, refresh, refresh);
  J *cache = read_small(m, AI_CATALOG), *result = json_object_new_object();
  m_add(result, "catalog", catalog);
  m_flag(result, "builtin", !catalog_valid(m_get(cache, "catalog")));
  m_text(result, "updated", m_str(cache, "updated"));
  m_text(result, "error", m_str(cache, "error"));
  if (cache) json_object_put(cache);
  return result;
}


enum evidence { AI_FAILED, AI_UNKNOWN, AI_CF_CHALLENGE, AI_CONFIRMED, AI_BLOCKED, AI_CLAUDE_BROWSER };
enum check_kind { AI_TRACE, AI_CLAUDE_TRACE, AI_GOOGLE_API, AI_GROK_APP, AI_CHATGPT_WEB, AI_CLAUDE_WEB, AI_GEMINI_WEB, AI_GROK_WEB };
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
};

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

static enum evidence http_evidence(enum check_kind kind, int status,
                                   const char *body, bool challenge) {
  if (challenge && kind == AI_CLAUDE_WEB &&
      app_page(kind, status, body, false) == AI_BLOCKED) return AI_BLOCKED;
  if (challenge && (kind == AI_CLAUDE_TRACE || kind == AI_CLAUDE_WEB))
    return status == 403 ? AI_CF_CHALLENGE : AI_UNKNOWN;
  if (kind == AI_GEMINI_WEB) {
    /* Public web bootstrap flag. Unknown layouts cannot confirm access. */
    if (challenge || status != 200) return AI_UNKNOWN;
    if (strstr(body, "\\\"45631641\\\":false,") ||
        strstr(body, "Gemini isn't supported in your country") ||
        strstr(body, "Gemini пока не поддерживается в вашей стране"))
      return AI_BLOCKED;
    return strstr(body, "BardChatUi") && strstr(body, "\\\"45631641\\\":true,")
        ? AI_CONFIRMED : AI_UNKNOWN;
  }
  if (kind == AI_CHATGPT_WEB || kind == AI_CLAUDE_WEB || kind == AI_GROK_WEB)
    return app_page(kind, status, body, challenge);
  if (kind == AI_GOOGLE_API) {
    if (strstr(body, "location is not supported")) return AI_BLOCKED;
    if (status == 400 && strstr(body, "API_KEY_INVALID")) return AI_CONFIRMED;
    return status == 403 && challenge ? AI_UNKNOWN : AI_FAILED;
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

struct ai_candidate { const char *id, *name, *url; };
enum aaaa_quality { AAAA_UNKNOWN, AAAA_POOR, AAAA_GOOD };
struct ai_probe {
  char tls_error[512];
  uint64_t latency, first_exchange_ms, connect_ms;
  unsigned reused;
  bool inconclusive;
  unsigned dns_ok, errors, timeouts, tls_ok, transport_errors;
  enum evidence services[DNS_AI_SERVICE_COUNT];
  enum aaaa_quality gemini_api, gemini_web;
};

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

static enum aaaa_quality gemini_quality(const struct ai_probe *probe) {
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

static unsigned candidate_budget(unsigned profile) {
  unsigned budget = 0;
  unsigned services = dns_ai_services(profile);
  for (unsigned i = 0; i < DNS_AI_SERVICE_COUNT; i++)
    if (services & (1U << i)) budget += 2U * phase_budget(services, i);
  return budget;
}

static enum evidence probe_service(struct manager *m, const char *domain, const char *path,
                      enum check_kind kind, struct upstream *server,
                      const struct bootstrap_servers *boot, uint8_t *wire,
                      uint64_t end, struct ai_probe *probe, enum aaaa_quality *aaaa) {
  char url[384];
  snprintf(url, sizeof(url), "https://%s%s", domain, path);
  size_t prefix_limit = 0;
  if (kind == AI_CHATGPT_WEB || kind == AI_GROK_WEB) prefix_limit = 32U << 10;
  if (kind == AI_CLAUDE_WEB || kind == AI_GEMINI_WEB) prefix_limit = 96U << 10;
  enum evidence outcomes[2] = {AI_FAILED, AI_FAILED};
  for (unsigned family = 0; family < 2; family++) {
    uint16_t type = family ? 28 : 1;
    size_t width = family ? 16 : 4;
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
    size_t pos = q.end;
    unsigned attempts = 0;
    for (unsigned i = 0; i < dns_u16(wire + 6) && attempts < 2; i++) {
      char owner[DNS_MAX_NAME], ip[INET6_ADDRSTRLEN];
      if (dns_name(wire, length, &pos, owner) || pos + 10 > length)
        break;
      unsigned rr = dns_u16(wire + pos), class_id = dns_u16(wire + pos + 2);
      unsigned bytes = dns_u16(wire + pos + 8);
      pos += 10;
      if (pos + bytes > length)
        break;
      if (rr == type && class_id == 1 && bytes == width &&
          inet_ntop(family ? AF_INET6 : AF_INET, wire + pos, ip, sizeof(ip)) &&
          m_public(ip) && dns_now_ms() < deadline) {
        attempts++;
        struct buffer body = {0};
        int status = 0;
        bool challenge = false;
        enum evidence result = AI_FAILED;
        m->error[0]=0;
        if (!m_https_probe(m, url, ip, deadline, &body, &status, &challenge, prefix_limit)) {
          probe->tls_ok++;
          result = http_evidence(kind, status, body.data ? body.data : "", challenge);
        } else if (!strncmp(m->error,"OpenSSL ",8)) {
          snprintf(probe->tls_error,sizeof(probe->tls_error),"HTTPS %.80s: %.410s",domain,m->error);
        }
        free(body.data);
        if (result == AI_FAILED) {
          probe->errors++;
          if (dns_now_ms() >= deadline) probe->timeouts++;
        }
        if (result == AI_BLOCKED) return AI_BLOCKED;
        if (result > outcomes[family]) outcomes[family] = result;
        /* A second address can land in a different region. */
      }
      pos += bytes;
    }
  }
  return outcomes[0] > outcomes[1] ? outcomes[0] : outcomes[1];
}

static bool candidate_score(struct manager *m, const char *url, unsigned profile,
                            const struct bootstrap_servers *boot, uint8_t *wire,
                            struct ai_probe *probe, const struct dns_question *sample,
                            bool current) {
  struct upstream server;
  memset(probe, 0, sizeof(*probe));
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
  if (valid && sample) {
    /* Candidates must pass a cold start. On the active route the engine
     * reuses the established session, including after a health probe. */
    if (!current) upstream_disconnect(&server);
    uint8_t q[512];
    size_t n = dns_make_question(q, sample->name, sample->type, 0), length = 0;
    uint64_t deadline = dns_now_ms() + AI_RECOVERY_CLIENT_MS;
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

static size_t catalog_candidates(J *catalog, struct ai_candidate list[AI_MAX_CANDIDATES]) {
  J *providers = m_get(catalog, "providers");
  bool legacy = m_int(catalog, "schema") == 1;
  size_t count = 0;
  for (size_t i = 0; providers && i < json_object_array_length(providers); i++) {
    J *provider = json_object_array_get_idx(providers, i);
    if (m_get(provider, "enabled") && !m_bool(provider, "enabled")) continue;
    J *endpoints = m_get(provider, "endpoints");
    size_t n = legacy ? 1 : json_object_array_length(endpoints);
    for (size_t j = 0; j < n && count < AI_MAX_CANDIDATES; j++) {
      J *endpoint = legacy ? provider : json_object_array_get_idx(endpoints, j);
      if (!strcmp(m_str(endpoint, "status"), "retired")) continue;
      list[count++] = (struct ai_candidate){m_str(provider, "id"), m_str(provider, "name"),
                                            m_str(endpoint, "url")};
    }
  }
  return count;
}

static void subscription_filename(const char *id, char name[80]) {
  snprintf(name, 80, "dns-subscription-%.48s.json", id);
}

static J *subscription_cache(struct manager *m, J *source) {
  char name[80];
  subscription_filename(m_str(source, "id"), name);
  J *cache = read_small(m, name);
  if (cache && strcmp(m_str(cache, "url"), m_str(source, "url"))) {
    json_object_put(cache);
    return NULL;
  }
  return cache;
}

static J *find_subscription(struct manager *m, const char *id) {
  J *sources = m_get(m->config, "dns_subscriptions");
  if (!m_id(id) || !json_object_is_type(sources, json_type_array)) return NULL;
  for (size_t i = 0; i < json_object_array_length(sources); i++) {
    J *source = json_object_array_get_idx(sources, i);
    if (!strcmp(m_str(source, "id"), id)) return source;
  }
  return NULL;
}

static bool append_subscription_url(J *urls, J *seen, const char *url, J *counts) {
  m_num(counts, "received", m_int(counts, "received") + 1);
  char key[352];
  if (!endpoint_key(url, key)) return true;
  if (m_get(seen, key)) {
    m_num(counts, "duplicates", m_int(counts, "duplicates") + 1);
    return true;
  }
  if (json_object_array_length(urls) >= AI_MAX_CANDIDATES) return false;
  m_flag(seen, key, true);
  json_object_array_add(urls, json_object_new_string(url));
  return true;
}

static J *parse_subscription(char *data, J *counts) {
  if (!strncmp(data, "\xef\xbb\xbf", 3)) data += 3;
  data += strspn(data, " \t\r\n");
  J *urls = json_object_new_array(), *seen = json_object_new_object();
  bool valid = true;
  if (*data == '{') {
    J *catalog = m_json_parse(data);
    valid = validate_catalog(catalog, false);
    if (valid) {
      struct ai_candidate candidates[AI_MAX_CANDIDATES];
      size_t count = catalog_candidates(catalog, candidates);
      for (size_t i = 0; i < count && valid; i++)
        valid = append_subscription_url(urls, seen, candidates[i].url, counts);
    }
    if (catalog) json_object_put(catalog);
  } else {
    char *saved = NULL;
    for (char *line = strtok_r(data, "\n", &saved); line && valid; line = strtok_r(NULL, "\n", &saved)) {
      line += strspn(line, " \t\r");
      size_t n = strlen(line);
      while (n && strchr(" \t\r", line[n - 1])) line[--n] = 0;
      if (*line && *line != '#') valid = append_subscription_url(urls, seen, line, counts);
    }
  }
  json_object_put(seen);
  if (valid && json_object_array_length(urls)) return urls;
  json_object_put(urls);
  return NULL;
}

static J *refresh_subscription(struct manager *m, J *source) {
  const char *url = m_str(source, "url");
  char name[80], path[4096];
  subscription_filename(m_str(source, "id"), name);
  int lock = catalog_lock(m, name);
  if (lock < 0) {
    m_error(m, "Подписка уже обновляется");
    return NULL;
  }
  J *cache = subscription_cache(m, source);
  if (!cache) cache = json_object_new_object();
  struct buffer body = {0};
  int code = 0;
  J *meta = NULL, *entries = NULL, *counts = json_object_new_object();
  int failed = m_fetch_dns_list(m, url, m_get(cache, "http"), false, &body, &meta, &code);
  if (!failed && code == 200 && body.data && body.size <= AI_CATALOG_LIMIT && !memchr(body.data, 0, body.size))
    entries = parse_subscription(body.data, counts);
  free(body.data);
  const char *message = "";
  if (entries) {
    m_num(cache, "received", m_int(counts, "received"));
    m_num(cache, "duplicates", m_int(counts, "duplicates"));
    m_num(cache, "valid", (int64_t)json_object_array_length(entries));
    m_add(cache, "endpoints", entries);
    m_add(cache, "http", meta);
    meta = NULL;
  } else if (failed)
    message = m->error;
  else if (code != 304 || !m_get(cache, "endpoints"))
    message = "В подписке нет корректных DNS-адресов или превышен лимит";
  json_object_put(counts);
  if (meta) json_object_put(meta);
  if (!*message) json_timestamp(cache, "updated", time(NULL));
  json_timestamp(cache, "checked", time(NULL));
  m_text(cache, "error", message);
  m_text(cache, "url", url);
  m_path(m, path, name);
  if (m_json_save(path, cache)) m_text(cache, "error", "Не удалось записать кэш подписки");
  close(lock);
  return cache;
}

J *m_dns_subscription_status(struct manager *m, const char *id, bool refresh) {
  if (*id || refresh) {
    J *source = find_subscription(m, id);
    if (!source) {
      m_error(m, "DNS-подписка не найдена");
      return NULL;
    }
    J *result = refresh ? refresh_subscription(m, source) : subscription_cache(m, source);
    if (!result && !refresh) result = json_object_new_object();
    return result;
  }
  J *sources = m_get(m->config, "dns_subscriptions"), *result = json_object_new_object();
  for (size_t i = 0; sources && i < json_object_array_length(sources); i++) {
    J *source = json_object_array_get_idx(sources, i), *cache = subscription_cache(m, source);
    if (!cache) continue;
    json_object_object_del(cache, "endpoints");
    json_object_object_del(cache, "http");
    m_add(result, m_str(source, "id"), cache);
  }
  return result;
}

void m_dns_catalog_tick(struct manager *m) {
  char id[49] = "";
  pthread_mutex_lock(&m->lock);
  J *sources = m_get(m->config, "dns_subscriptions");
  time_t now = time(NULL), oldest = now;
  char config_path[4096];
  struct stat config_stat = {0};
  m_path(m, config_path, "config.json");
  (void)stat(config_path, &config_stat);
  for (size_t i = 0; sources && i < json_object_array_length(sources); i++) {
    J *source = json_object_array_get_idx(sources, i);
    if (!m_bool(source, "enabled")) continue;
    char name[80], path[4096];
    struct stat st;
    subscription_filename(m_str(source, "id"), name);
    m_path(m, path, name);
    time_t updated = !stat(path, &st) && st.st_mtime <= now ? st.st_mtime : 0;
    if (updated && updated <= config_stat.st_mtime) {
      J *cache = subscription_cache(m, source);
      if (!cache) updated = 0;
      if (cache) json_object_put(cache);
    }
    if (updated < oldest && now - updated >= m_int(source, "interval_minutes") * 60) {
      oldest = updated;
      snprintf(id, sizeof(id), "%s", m_str(source, "id"));
    }
  }
  if (!*id) {
    char path[4096];
    struct stat st;
    m_path(m, path, AI_CATALOG);
    if (stat(path, &st) || st.st_mtime > now || now - st.st_mtime >= 6 * 3600)
      strcpy(id, "@catalog");
  }
  pthread_mutex_unlock(&m->lock);
  if (*id && !m->stop) {
    char *args[] = {"/proc/self/exe", "dns-catalog-refresh", m->dir, id, NULL};
    struct buffer output = {0};
    (void)m_exec(args[0], args, &output, 12);
    free(output.data);
  }
}

int m_dns_catalog_probe_main(int argc, char **argv) {
  struct upstream server;
  if (argc != 3 || !m_ai_url(argv[2]) || upstream_init(&server, argv[2])) return 2;
  server.public_only = true;
  const char *resolvers[] = {"1.1.1.1", "8.8.8.8", "[2606:4700:4700::1111]:53"};
  struct bootstrap_servers bootstrap = {resolvers, 3};
  uint8_t question[512], *answer = malloc(DNS_MAX_PACKET);
  size_t query_length = dns_make_question(question, "example.com", 1, 0), answer_length = 0;
  int result = !answer || transport_init(NULL) ||
      upstream_exchange(&server, &bootstrap, NULL, question, query_length, answer, &answer_length,
                        dns_now_ms() + 4500);
  if (!result && !m_recovery_answer(answer, answer_length)) result = 1;
  upstream_free(&server);
  transport_cleanup();
  free(answer);
  return result ? 1 : 0;
}

int m_dns_catalog_main(int argc, char **argv) {
  if (argc != 4) return 2;
  struct manager *m = calloc(1, sizeof(*m));
  if (!m) return 1;
  snprintf(m->dir, sizeof(m->dir), "%s", argv[2]);
  J *result = NULL;
  if (!strcmp(argv[3], "@catalog"))
    result = catalog_load(m, true, false);
  else {
    char path[4096];
    m_path(m, path, "config.json");
    m->config = m_json_file(path);
    J *source = find_subscription(m, argv[3]);
    if (source && m_bool(source, "enabled")) result = refresh_subscription(m, source);
    if (m->config) json_object_put(m->config);
  }
  int status = result ? 0 : 1;
  if (result) json_object_put(result);
  free(m);
  transport_cleanup();
  return status;
}


static char probe_failure(const struct ai_probe *probe) {
  for (unsigned i = 0; i < DNS_AI_SERVICE_COUNT; i++)
    if (probe->services[i] == AI_BLOCKED) return 'r';
  if (probe->inconclusive) return 'u';
  return probe->timeouts ? 't' : 'f';
}

static int64_t proof_until(J *, unsigned, time_t);

static uint64_t save_probe(J *history, const char *url, const struct ai_probe *probe,
                           unsigned profile, bool ok, time_t now) {
  static const char *const evidence[] = {"failed", "unknown", "cloudflare_challenge", "confirmed", "blocked", "browser_check"};
  J *previous = m_get(history, url), *row = json_object_new_object();
  unsigned consecutive = ok ? 0 : (unsigned)m_int(previous, "consecutive") + 1U;
  if (consecutive > 6) consecutive = 6;
  int64_t successes = m_int(previous, "successes"), failures = m_int(previous, "failures");
  if (successes + failures >= 32) { successes /= 2; failures /= 2; }
  successes += ok;
  failures += !ok;
  uint64_t latency = probe->dns_ok ? probe->latency / probe->dns_ok : 0;
  m_num(row, "successes", successes);
  m_num(row, "failures", failures);
  m_num(row, "consecutive", consecutive);
  unsigned backoff = consecutive >= 4 ? 1800U : consecutive >= 2 ? 300U : 60U;
  if (!ok && probe_failure(probe) == 'r') backoff = 1920U;
  m_num(row, "until", ok ? 0 : now + backoff);
  m_num(row, "at", now);
  m_num(row, "latency_ms", (int64_t)latency);
  m_num(row, "first_exchange_ms", (int64_t)probe->first_exchange_ms);
  m_num(row, "connect_ms", (int64_t)probe->connect_ms);
  m_num(row, "reused", probe->reused);
  m_num(row, "dns_replies", probe->dns_ok);
  m_num(row, "errors", probe->errors);
  m_num(row, "timeouts", probe->timeouts);
  if (!ok && *probe->tls_error) {
    m_text(row,"tls_error",probe->tls_error);
    if (strcmp(m_str(previous,"tls_error"),probe->tls_error)) {
      struct upstream server;
      if (!upstream_init(&server,url)) {
        fprintf(stderr,"SmartDNS DNS-AI probe profile=%u host=%s port=%s: %s\n",
                profile,server.host,server.port,probe->tls_error);
        upstream_free(&server);
      }
    }
  }
  if (dns_ai_services(profile) & DNS_AI_GEMINI) {
    static const char *const quality[] = {"unknown", "poor", "good"};
    m_text(row, "gemini_aaaa", quality[gemini_quality(probe)]);
  }
  m_flag(row, "encrypted_dns_ok", probe->dns_ok != 0);
  m_flag(row, "service_tls_ok", probe->tls_ok != 0);
  J *proof = json_object_new_object();
  for (unsigned i = 0; i < DNS_AI_SERVICE_COUNT; i++)
    if (dns_ai_services(profile) & (1U << i)) m_text(proof, ai_services[i].id, evidence[probe->services[i]]);
  m_add(row, "services", proof);
  /* Keep the last independent proof through a single transport-only
   * timeout. Never extend its timestamp or keep chains of old snapshots. */
  if (!ok && consecutive==1 && probe->timeouts && !probe->dns_ok &&
      probe->errors==probe->timeouts && probe->transport_errors==probe->errors &&
      !probe->inconclusive && probe_failure(probe)=='t' &&
      proof_until(previous,profile,now)>now)
    m_add(row,"prior_proof",json_object_get(previous));
  if (!previous && json_object_object_length(history) >= 8) {
    const char *oldest = NULL;
    int64_t timestamp = INT64_MAX;
    /* Failed catalog probes must not push recent standbys out of the
     * bounded history. Within each class remove the oldest record first. */
    bool keep=false;
    json_object_object_foreach(history, key, value) {
      bool confirmed=proof_until(value,profile,now)>now;
      int64_t at=m_int(value,"at");
      if (!oldest || (keep && !confirmed) || (keep==confirmed && at<timestamp)) {
        timestamp=at;
        oldest=key;
        keep=confirmed;
      }
    }
    if (oldest) json_object_object_del(history, oldest);
  }
  m_add(history, url, row);
  return latency + probe->connect_ms / 4U + probe->errors * 100U +
         (probe->dns_ok - probe->reused) * 2U +
         (uint64_t)(500 * failures / (successes + failures));
}

static bool recent_success(J *probe, time_t now) {
  int64_t at = m_int(probe, "at");
  return m_int(probe, "successes") > 0 && !m_int(probe, "consecutive") &&
         strcmp(m_str(m_get(probe, "services"), "claude"), "browser_check") &&
         at > 0 && at <= now && now - at <= AI_RECENT_SUCCESS_SECONDS;
}

/* Full telemetry is capped at eight endpoints. Keep just a verdict and a
 * retry time per eligible catalog entry so eviction cannot erase a sweep. */
struct ai_sweep {
  char key[65], verdict[AI_MAX_CANDIDATES + 1];
  int64_t until[AI_MAX_CANDIDATES];
  size_t count;
};

static void sweep_load(struct ai_sweep *s, J *previous, J *catalog, size_t count) {
  const char *providers = json_object_to_json_string_ext(m_get(catalog, "providers"), JSON_C_TO_STRING_PLAIN);
  m_hash(providers ? providers : "", providers ? strlen(providers) : 0, s->key);
  s->count = count;
  memset(s->verdict, '-', count);
  J *old = m_get(previous, "sweep");
  const char *marks = m_str(old, "verdict");
  J *until = m_get(old, "until");
  if (strcmp(s->key, m_str(old, "key")) || strlen(marks) != count ||
      strspn(marks, "-rtuf") != count || !json_object_is_type(until, json_type_array) ||
      json_object_array_length(until) != count) return;
  memcpy(s->verdict, marks, count);
  for (size_t i = 0; i < count; i++)
    s->until[i] = json_object_get_int64(json_object_array_get_idx(until, i));
}

static void sweep_record(struct ai_sweep *s, size_t index, const struct ai_probe *probe, J *row) {
  if (index >= s->count) return;
  s->verdict[index] = probe_failure(probe);
  s->until[index] = m_int(row, "until");
}

static void sweep_save(const struct ai_sweep *s, J *result) {
  J *saved = json_object_new_object(), *until = json_object_new_array();
  for (size_t i = 0; i < s->count; i++)
    json_object_array_add(until, json_object_new_int64(s->until[i]));
  m_text(saved, "key", s->key);
  m_text(saved, "verdict", s->verdict);
  m_add(saved, "until", until);
  m_add(result, "sweep", saved);
  J *summary = json_object_new_object();
  const char *keys[] = {"region", "timeout", "unknown", "failed"};
  const char marks[] = "rtuf";
  for (size_t i = 0; i < sizeof(marks) - 1; i++) {
    unsigned n = 0;
    for (size_t j = 0; j < s->count; j++) n += s->verdict[j] == marks[i];
    m_num(summary, keys[i], n);
  }
  m_num(summary, "total", s->count);
  m_flag(summary, "complete", !strchr(s->verdict, '-'));
  m_add(result, "search", summary);
}

static J *last_proof(J *probe) {
  J *prior=m_get(probe,"prior_proof");
  return prior && m_int(probe,"consecutive")==1 ? prior : probe;
}

static int64_t proof_until(J *proof, unsigned profile, time_t now) {
  proof=last_proof(proof);
  if (!recent_success(proof, now) || !m_bool(proof, "encrypted_dns_ok") ||
      !m_bool(proof, "service_tls_ok") || m_int(proof, "until") > now) return 0;
  for (unsigned i=0; i<DNS_AI_SERVICE_COUNT; i++)
    if ((dns_ai_services(profile) & (1U<<i)) &&
        strcmp(m_str(m_get(proof,"services"),ai_services[i].id),"confirmed")) return 0;
  return m_int(proof,"at") + AI_RECENT_SUCCESS_SECONDS;
}

int64_t m_ai_spare_until(J *row, const char *url, unsigned profile, time_t now) {
  if (!*url || !strcmp(url, m_str(row,"url")) || !m_ai_route(url, profile)) return 0;
  return proof_until(m_get(m_get(row,"history"),url),profile,now);
}

int64_t m_ai_standby_until(J *row, unsigned profile, time_t now) {
  return m_ai_spare_until(row,m_str(row,"standby_url"),profile,now);
}

/* One recent, fully verified endpoint per independent catalog provider.
 * Transport variants of the primary do not fill the standby slots. */
static size_t standbys(const struct ai_candidate *list, size_t count,
                       struct ai_candidate selected, J *history, unsigned profile,
                       time_t now, const struct ai_candidate *out[AI_STANDBYS]) {
  size_t used=0;
  while (used<AI_STANDBYS) {
    int64_t best=now;
    bool pick_retry=false;
    const struct ai_candidate *pick=NULL;
    for (size_t i=0;i<count;i++) {
      if (!strcmp(list[i].url,selected.url) || !strcmp(list[i].id,selected.id)) continue;
      size_t j=0;
      while (j<used && strcmp(out[j]->id,list[i].id)) j++;
      if (j<used) continue;
      J *record=m_get(history,list[i].url);
      bool retry=m_get(record,"prior_proof")!=NULL;
      int64_t until=proof_until(record,profile,now);
      if (until>now && (!pick || (pick_retry && !retry) || (retry==pick_retry && until>best))) {
        best=until;pick=&list[i];pick_retry=retry;
      }
    }
    if (!pick) break;
    out[used++]=pick;
  }
  return used;
}

static bool read_question(J *row, const char *name_key, const char *type_key, struct dns_question *q) {
  const char *name = m_str(row, name_key);
  int64_t type = m_int(row, type_key);
  if (!*name || strlen(name) >= sizeof(q->name) || type <= 0 || type > UINT16_MAX) return false;
  memcpy(q->name, name, strlen(name) + 1);
  q->type = (uint16_t)type;
  return true;
}

static J *scan(struct manager *m, unsigned profile, J *previous, J *catalog,
               const struct bootstrap_servers *boot, uint8_t *wire,
               const struct dns_question *sample) {
  struct ai_candidate current = { m_str(previous, "provider"), m_str(previous, "name"),
                                 m_str(previous, "url") };
  struct ai_candidate list[AI_MAX_CANDIDATES];
  size_t raw_count = catalog_candidates(catalog, list), count = 0;
  for (size_t i = 0; i < raw_count; i++)
    if (m_ai_route(list[i].url, profile)) list[count++] = list[i];
  size_t cursor = count ? (size_t)m_int(previous, "cursor") % count : 0, next_cursor = cursor;
  size_t current_index = count;
  for (size_t i = 0; i < count; i++)
    if (!strcmp(current.url, list[i].url)) { current = list[i]; current_index = i; break; }
  if (!m_ai_route(current.url, profile)) current = (struct ai_candidate){"", "", ""};
  struct ai_candidate selected = current;
  J *prior_history = m_get(previous, "history");
  J *history = json_object_new_object();
  /* save_probe replaces entire rows; unchanged probe details can be shared. */
  if (json_object_is_type(prior_history, json_type_object)) {
    json_object_object_foreach(prior_history, url, record) {
      m_add(history, url, json_object_get(record));
    }
  }
  struct ai_probe probe;
  struct ai_sweep sweep = {0};
  sweep_load(&sweep, previous, catalog, count);
  struct dns_question incident = {0}, queued = {0};
  const struct dns_question *pending = NULL;
  if (read_question(previous, "incident_name", "incident_type", &incident)) {
    if (read_question(previous, "pending_name", "pending_type", &queued)) pending = &queued;
    if (sample && (sample->type != incident.type || strcmp(sample->name, incident.name))) pending = sample;
    sample = &incident;
  }
  const char *claude_challenge_url = NULL;
  time_t now = time(NULL);
  const char *phase = "unavailable", *reason = "no_confirmed_endpoint";
  int64_t failures = m_int(previous, "failures");
  bool current_ok = false, seek_better_aaaa = false;
  bool current_browser = false, selected_browser = false;
  bool region = false, transport_failed = false;
  bool gemini = (dns_ai_services(profile) & DNS_AI_GEMINI) != 0;
  /* Leave time for the last candidate and for returning the new cursor to the parent. */
  uint64_t last_start = dns_now_ms() + AI_SCAN_SECONDS * 1000U -
                        candidate_budget(profile) - AI_PROBE_MS - 5000U;
  if (*current.url) {
    current_ok = candidate_score(m, current.url, profile, boot, wire, &probe, sample, true);
    selected_browser = current_browser = current_ok && probe.services[1] == AI_CLAUDE_BROWSER;
    /* A healthy IPv4 route stays usable. Only use the scheduled alternative
     * probe to improve it after two observed incompatible AAAA checks. */
    seek_better_aaaa = current_ok && gemini_quality(&probe) == AAAA_POOR && !probe.timeouts &&
        !strcmp(m_str(m_get(prior_history, current.url), "gemini_aaaa"), "poor");
    if (probe.services[1] == AI_CF_CHALLENGE) claude_challenge_url = current.url;
    save_probe(history, current.url, &probe, profile, current_ok, now);
    /* A displaced primary must pass a fresh check before becoming a spare. */
    if (!current_ok) json_object_object_del(m_get(history,current.url),"prior_proof");
    if (!current_ok) {
      region = probe_failure(&probe) == 'r';
      transport_failed = !probe.dns_ok && probe.transport_errors && probe.transport_errors == probe.errors;
      sweep_record(&sweep, current_index, &probe, m_get(history, current.url));
    }
    if (current_ok) { phase = "ready"; reason = "reconfirmed"; }
    else if (!failures && !region && (!sample || probe.timeouts || probe.inconclusive)) {
      phase = "retry"; reason = "checking_failure";
    }
  }
  int64_t next_alternative = m_int(previous, "next_alternative");
  if (next_alternative > now + AI_ALTERNATIVE_SECONDS) next_alternative = 0;
  /* Do not wait out the 30-minute timer if the last independent proof
   * expired. Use one candidate on the existing healthy-route check. */
  const struct ai_candidate *prior_pool[AI_STANDBYS];
  size_t prior_available=standbys(list,count,current,prior_history,profile,now,prior_pool);
  if (current_ok && !prior_available && !sample && m_int(previous,"next")<=now) next_alternative=0;
  if (strcmp(phase, "retry") && count && (!current_ok || next_alternative <= now)) {
    unsigned budget = current_ok ? 1 : *current.url ? 4 : 8;
    /* Only untested addresses compete until all eligible entries have a verdict. */
    bool incomplete = strchr(sweep.verdict, '-') != NULL;
    bool prioritize = !current_ok && *current.url && incomplete;
    const struct ai_candidate **pool=prior_pool;
    size_t available=prior_available;
    const char *standby=available ? pool[0]->url : "";
    unsigned passes = current_ok ? 3 : prioritize ? 10 : 1;
    bool tried_transport = false;
    if (current_ok) next_alternative = now + AI_ALTERNATIVE_SECONDS;
    for (unsigned pass = 0; pass < passes && budget; pass++) {
      uint64_t best = UINT64_MAX;
      bool best_aaaa = false;
      for (size_t i = 0; i < count && budget && dns_now_ms() < last_start; i++) {
        size_t index = (cursor + i) % count;
        struct ai_candidate candidate = list[index];
        bool same_provider = *current.id && !strcmp(current.id, candidate.id);
        bool peer_transport = transport_failed && same_provider &&
            endpoint_transport(candidate.url) != endpoint_transport(current.url);
        int64_t until = m_int(m_get(history, candidate.url), "until");
        if (current_ok) {
          /* Spend the existing single alternative probe on a missing provider,
           * then rotate the oldest proof before it expires. */
          size_t slot=0;
          while (slot<available && strcmp(pool[slot]->id,candidate.id)) slot++;
          bool refresh=available && (available==AI_STANDBYS ||
              now-m_int(last_proof(m_get(prior_history,pool[available-1]->url)),"at")>=AI_RECENT_SUCCESS_SECONDS-AI_ALTERNATIVE_SECONDS);
          unsigned priority=same_provider && !current_browser ? 2 :
              (refresh ? strcmp(candidate.url,pool[available-1]->url)!=0 : slot<available);
          if (pass != priority) continue;
        } else if (prioritize) {
          J *prior = m_get(prior_history, candidate.url);
          bool known = recent_success(prior, now);
          unsigned priority = !strcmp(candidate.url, standby) ? 0 :
              1U + (known ? 0U : 2U) + (same_provider ? 0U : 1U);
          if (priority && gemini && (!known || strcmp(m_str(prior, "gemini_aaaa"), "good"))) priority += 2U;
          if (region && same_provider) priority = 8;
          if (transport_failed) priority = peer_transport && !tried_transport ? 0 : priority + 1;
          if (pass != priority) continue;
        }
        if (sweep.until[index] > until) until = sweep.until[index];
        if (!strcmp(candidate.url, current.url) || (until > now && until <= now + 1920) ||
            (!current_ok && incomplete && sweep.verdict[index] != '-'))
          continue;
        budget--;
        if (peer_transport) tried_transport = true;
        next_cursor = (index + 1) % count;
        bool ok = candidate_score(m, candidate.url, profile, boot, wire, &probe, sample, false);
        if (!claude_challenge_url && probe.services[1] == AI_CF_CHALLENGE)
          claude_challenge_url = candidate.url;
        uint64_t score = save_probe(history, candidate.url, &probe, profile, ok, now);
        if (!ok) sweep_record(&sweep, index, &probe, m_get(history, candidate.url));
        bool compatible = gemini_quality(&probe) == AAAA_GOOD;
        bool browser = probe.services[1] == AI_CLAUDE_BROWSER;
        if (ok && browser) {
          /* Keep one provisional route while the remaining probe budget looks
           * for a confirmed login. Never displace a healthy current route. */
          if (!current_ok && strcmp(phase, "ready")) {
            phase = "ready";
            reason = same_provider ? "another_transport" : *current.url ? "another_provider" : "first_choice";
            selected = candidate;
            selected_browser = true;
          }
          continue;
        }
        if (ok && (!current_ok || current_browser || (seek_better_aaaa && compatible)) &&
            (best == UINT64_MAX || (compatible && !best_aaaa) ||
             (compatible == best_aaaa && score < best))) {
          phase = "ready";
          reason = same_provider ? "another_transport" : *current.url ? "another_provider" : "first_choice";
          best = score;
          best_aaaa = compatible;
          selected = candidate;
          selected_browser = false;
          if (*current.url) break;
        }
      }
      if (best != UINT64_MAX) break;
    }
  }
  bool ready = !strcmp(phase, "ready"), switched = strcmp(current.url, selected.url) != 0;
  J *result = json_object_new_object();
  if (!ready) sweep_save(&sweep, result);
  if (ready && pending) {
    /* A newer error arrived for a different question while recovering.
     * Keep the normal retry cadence and verify it before clearing the cap. */
    ready = false;
    phase = "retry";
    sample = pending;
    pending = NULL;
  }
  if (!ready) {
    if (m_ai_service_failed(previous)) m_flag(result, "confirmed_failure", true);
    if (sample) {
      m_text(result, "incident_name", sample->name);
      m_num(result, "incident_type", sample->type);
    }
    if (pending) {
      m_text(result, "pending_name", pending->name);
      m_num(result, "pending_type", pending->type);
    }
  }
  const struct ai_candidate *pool[AI_STANDBYS];
  size_t available=standbys(list,count,selected,history,profile,now,pool);
  if (*selected.url && available) {
    J *urls=json_object_new_array();
    for (size_t i=0;i<available;i++) json_object_array_add(urls,json_object_new_string(pool[i]->url));
    m_add(result,"standby_urls",urls);
    const char *standby=pool[0]->url;
    m_text(result, "standby_url", standby);
    json_timestamp(result, "standby_checked", m_int(last_proof(m_get(history, standby)), "at"));
  }
  if (ready && selected_browser) m_text(result, "claude_challenge_url", selected.url);
  else if (!ready && claude_challenge_url) m_text(result, "claude_challenge_url", claude_challenge_url);
  m_text(result, "phase", phase);
  m_text(result, "reason", reason);
  if (*selected.url) {
    m_text(result, "url", selected.url);
    m_text(result, "name", selected.name);
    m_text(result, "provider", selected.id);
    m_text(result, "transport", ai_transports[endpoint_transport(selected.url)]);
    J *record = m_get(history, selected.url);
    if (record) {
      m_num(result, "latency_ms", m_int(record, "latency_ms"));
      m_add(result, "probe", json_object_get(record));
    }
  }
  if (switched) json_timestamp(result, "switched", now);
  else if (*m_str(previous, "switched")) m_text(result, "switched", m_str(previous, "switched"));
  if (!switched && *m_str(previous, "switch_reason"))
    m_text(result, "switch_reason", m_str(previous, "switch_reason"));
  else if (switched) m_text(result, "switch_reason", reason);
  m_add(result, "history", history);
  m_num(result, "cursor", (int64_t)next_cursor);
  /* Transfer the unused recovery probe to the next normal health round.
   * Do not delay publishing a working replacement to search for its backup. */
  if (ready && !available) {
    if (switched && *current.url) next_alternative=0;
    else if (next_alternative>now+AI_HEALTH_SECONDS) next_alternative=now+AI_HEALTH_SECONDS;
  }
  else if (ready && available && !prior_available) next_alternative=now+AI_ALTERNATIVE_SECONDS;
  m_num(result, "next_alternative", next_alternative);
  m_num(result, "failures", ready ? 0 : failures < 2 ? failures + 1 : 2);
  json_timestamp(result, "checked", now);
  m_num(result, "next", time(NULL) + (ready ? AI_HEALTH_SECONDS :
        (!strcmp(phase, "retry") || !available) ? AI_RETRY_SECONDS : AI_SEARCH_SECONDS));
  return result;
}


int m_ai_scan_main(int argc, char **argv) {
  unsigned profile = (argc == 5 || argc == 7) ? dns_ai_profile(argv[4]) : 0;
  if (!profile || profile >= DNS_AI_PROFILE_COUNT)
    return 2;
  struct dns_question sample = {0};
  if (argc == 7) {
    char *end;
    long type = strtol(argv[6], &end, 10);
    uint8_t q[512];
    if (*end || type <= 0 || type > UINT16_MAX ||
        !dns_make_question(q, argv[5], (uint16_t)type, 0)) return 2;
    snprintf(sample.name, sizeof(sample.name), "%s", argv[5]);
    sample.type = (uint16_t)type;
  }
  struct manager *m = calloc(1, sizeof(*m));
  uint8_t *wire = malloc(DNS_MAX_PACKET);
  if (!m || !wire) {
    free(m); free(wire);
    return 1;
  }
  snprintf(m->dir, sizeof(m->dir), "%s", argv[2]);
  size_t size;
  char *config = m_read(argv[3], 1 << 20, &size);
  char boot_text[16][320], cafile[4096] = "";
  const char *boot_values[16] = {"1.1.1.1", "8.8.8.8", "[2606:4700:4700::1111]:53", "[2001:4860:4860::8888]:53"};
  struct bootstrap_servers boot = {boot_values, 0};
  if (config) {
    char *saved, *line = strtok_r(config, "\n", &saved);
    for (; line; line = strtok_r(NULL, "\n", &saved)) {
      if (boot.count < 16 && sscanf(line, "bootstrap %319s", boot_text[boot.count]) == 1) {
        boot_values[boot.count] = boot_text[boot.count];
        boot.count++;
      } else if (!strncmp(line, "ca_file ", 8))
        (void)sscanf(line + 8, "%4095s", cafile);
    }
    free(config);
  }
  if (!boot.count) boot.count = 4;
  int result = 1;
  if (!transport_init(*cafile ? cafile : NULL)) {
    J *state = read_small(m, AI_STATE), *catalog = catalog_load(m, false, false);
    J *row = scan(m, profile, m_get(state, argv[4]), catalog, &boot, wire,
                  argc == 7 ? &sample : NULL);
    puts(json_object_to_json_string_ext(row, JSON_C_TO_STRING_PLAIN));
    json_object_put(row);
    if (catalog) json_object_put(catalog);
    if (state) json_object_put(state);
    result = 0;
  }
  transport_cleanup();
  free(wire);
  free(m);
  return result;
}


int m_ai_apply_ready(struct manager *m, struct dns_ai_profiles profiles) {
  if (dns_ai_profiles_have(profiles, 0))
    return m_error(m, "Добавьте в группу DNS-AI домены ChatGPT, Claude, Gemini или Grok");
  J *state = read_small(m, AI_STATE);
  bool ready = true;
  for (unsigned i = 1; i < DNS_AI_PROFILE_COUNT; i++) {
    char key[12];
    snprintf(key, sizeof(key), "%u", i);
    if (dns_ai_profiles_have(profiles, i) && !m_ai_route(m_str(m_get(state, key), "url"), i))
      ready = false;
  }
  if (state) json_object_put(state);
  return ready ? 0 : m_error(m, "Подбор DNS-AI ещё не нашёл подходящий сервер. Текущий маршрут сохранён");
}

J *m_ai_status(struct manager *m) {
  J *result = json_object_new_object(), *groups = m_get(m->config, "groups");
  J *group_profiles = m_ai_group_profiles(m->config);
  J *state = NULL, *active = NULL;
  bool loaded = false;
  for (size_t i = 0; i < json_object_array_length(groups); i++) {
    J *group = json_object_array_get_idx(groups, i);
    if (!m_bool(group, "ai_dns")) continue;
    if (!loaded) {
      state = read_small(m, AI_STATE);
      active = m_ipc(m, "GET", "/ai-profiles", NULL);
      loaded = true;
    }
    const char *id = m_str(group, "id");
    unsigned profile = (unsigned)m_int(group_profiles, id);
    char key[12];
    snprintf(key, sizeof(key), "%u", profile);
    J *saved = m_get(state, key), *row = json_object_new_object();
    static const char *fields[] = {"url","name","phase","checked","switched","switch_reason","transport","probe",
                                  "claude_challenge_url","incident_name","standby_url","standby_checked","search",
                                  "scan_error","scan_error_at"};
    for (size_t j = 0; j < sizeof(fields) / sizeof(*fields); j++) {
      J *value = m_get(saved, fields[j]);
      if (value) m_add(row, fields[j], json_object_get(value));
    }
    J *statistics=m_get(m_get(active,"statistics"),key);
    if (statistics) m_add(row,"statistics",json_object_get(statistics));
    const char *active_url = m_str(active, key);
    if (*active_url) {
      m_text(row, "active_url", active_url);
      m_text(row, "active_transport", ai_transports[endpoint_transport(active_url)]);
    }
    J *history = m_get(saved, "history"), *alternatives = json_object_new_array();
    if (json_object_is_type(history, json_type_object)) {
      time_t now = time(NULL);
      json_object_object_foreach(history, url, probe) {
        if (!strcmp(url, m_str(saved, "url")) || !recent_success(probe, now))
          continue;
        J *alt = json_object_new_object();
        m_text(alt, "url", url);
        m_text(alt, "transport", ai_transports[endpoint_transport(url)]);
        json_object_array_add(alternatives, alt);
      }
    }
    m_add(row, "alternatives", alternatives);
    if (!m_bool(group, "enabled"))
      m_text(row, "phase", "paused");
    else if (!profile)
      m_text(row, "phase", "unsupported");
    else if ((!*m_str(row, "phase")) || (m->ai_checking == profile &&
             !strcmp(m_str(row, "phase"), "ready")))
      m_text(row, "phase", m->ai_checking == profile ? "checking" : "pending");
    m_add(result, id, row);
  }
  if (state) json_object_put(state);
  if (active) json_object_put(active);
  if (group_profiles) json_object_put(group_profiles);
  return result;
}

void m_ai_tick(struct manager *m) {
  pthread_mutex_lock(&m->lock);
  struct dns_ai_profiles desired = {0};
  J *groups = m_get(m->config, "groups");
  J *group_profiles = m_ai_group_profiles(m->config);
  for (size_t i = 0; i < json_object_array_length(groups); i++) {
    J *g = json_object_array_get_idx(groups, i);
    if (m_bool(g, "ai_dns") && m_bool(g, "enabled"))
      dns_ai_profiles_add(&desired, (unsigned)m_int(group_profiles, m_str(g, "id")));
  }
  if (group_profiles) json_object_put(group_profiles);
  char snapshot[4096];
  struct stat st;
  m_path(m, snapshot, "active.hosts");
  ino_t inode = !stat(snapshot, &st) ? st.st_ino : 0;
  if (!(desired.legacy || desired.grok) && m->ai_polled && !(m->ai_applied.legacy || m->ai_applied.grok) &&
      inode == m->ai_snapshot_inode) {
    pthread_mutex_unlock(&m->lock);
    return;
  }
  J *active = m_ipc(m, "GET", "/ai-profiles", NULL);
  struct dns_ai_profiles applied = {(uint64_t)m_int(active, "profiles"), (uint64_t)m_int(active, "profiles_grok")};
  if (active) {
    m->ai_polled = true;
    m->ai_applied = applied;
    m->ai_snapshot_inode = inode;
  }
  struct dns_ai_profiles profiles = applied;
  profiles.legacy |= desired.legacy;
  profiles.grok |= desired.grok;
  J *state = ((profiles.legacy & ~UINT64_C(1)) || profiles.grok) ? read_small(m, AI_STATE) : NULL;
  if (!json_object_is_type(state, json_type_object)) {
    if (state) json_object_put(state);
    state = NULL;
  }
  unsigned due = 0;
  char sample_name[DNS_MAX_NAME] = "", sample_type[8] = "";
  uint64_t clock_ms = dns_now_ms();
  int64_t earliest = INT64_MAX, now = time(NULL);
  bool reload = false, refresh_health = false;
  for (unsigned i = 1; i < DNS_AI_PROFILE_COUNT; i++) {
    if (!dns_ai_profiles_have(profiles, i)) continue;
    char key[12];
    snprintf(key, sizeof(key), "%u", i);
    J *row = m_get(state, key);
    bool route_matches = !strcmp(m_str(active, key), m_str(row, "url"));
    if (dns_ai_profiles_have(applied, i) && !route_matches && m_ai_route(m_str(row, "url"), i))
      reload = true;
    if (route_matches && *m_str(row, "url") && dns_ai_profiles_have(applied, i) &&
        m_bool(m_get(active, "service_failed"), key) != m_ai_service_failed(row))
      refresh_health = true;
    int64_t next = m_int(row, "next");
    if (next > now + AI_HEALTH_SECONDS) next = 0;
    J *sample = m_get(m_get(active, "errors"), key);
    if (!route_matches) sample = NULL;
    uint64_t observed = (uint64_t)m_int(sample, "at_ms");
    if (observed <= m->ai_checked_ms[i]) sample = NULL;
    J *stats=m_get(m_get(active,"statistics"),key);
    uint64_t wake=(uint64_t)m_int(stats,"wake_ms");
    bool exhausted=route_matches && wake>m->ai_checked_ms[i];
    if (next > now && (sample || exhausted) &&
        clock_ms - m->ai_checked_ms[i] >= AI_RETRY_SECONDS * 1000U)
      next = now;
    /* Prioritize an exhausted profile among already due tasks only.
     * Bounded priority keeps older work ahead during a long outage. */
    J *available=m_get(stats,"available");
    bool no_spare=route_matches && json_object_is_type(available,json_type_array) &&
             !json_object_array_length(available);
    int64_t priority=next>0 ? next : 0;
    if (no_spare) priority-=exhausted || sample ? AI_RETRY_SECONDS : 5;
    if (next <= now && priority < earliest) {
      due = i;
      earliest = priority;
      snprintf(sample_name, sizeof(sample_name), "%s", m_str(sample, "name"));
      snprintf(sample_type, sizeof(sample_type), "%u", (unsigned)(uint16_t)m_int(sample, "type"));
    }
  }
  if (active) json_object_put(active);
  if (reload || refresh_health) {
    J *reply = m_ipc(m, "POST", reload ? "/ai-routes" : "/ai-health", NULL);
    if (reply) json_object_put(reply);
  }
  m->ai_checking = due;
  if (due) m->ai_checked_ms[due] = clock_ms;
  pthread_mutex_unlock(&m->lock);
  if (!due) {
    if (state) json_object_put(state);
    return;
  }
  char key[12];
  snprintf(key, sizeof(key), "%u", due);
  char *args[] = {"/proc/self/exe", "ai-dns-scan", m->dir, m->conf, key,
                  *sample_name ? sample_name : NULL, sample_type, NULL};
  struct buffer output = {0};
  int failed = m_exec_stdout(args[0], args, &output, AI_SCAN_SECONDS);
  J *row = !failed && output.data && !memchr(output.data,0,output.size) ? m_json_parse(output.data) : NULL;
  free(output.data);
  if (row) {
    const char *phase=m_str(row,"phase");
    bool ready=!strcmp(phase,"ready");
    if ((!ready && strcmp(phase,"retry") && strcmp(phase,"unavailable")) ||
        (ready && !m_ai_route(m_str(row,"url"),due)) || !m_int(row,"next")) {
      json_object_put(row);
      row=NULL;
    }
  }
  pthread_mutex_lock(&m->lock);
  m->ai_checking = 0;
  if (!m->stop) {
    if (!state) state = json_object_new_object();
    if (!row) {
      row = m_copy(m_get(state, key));
      if (!row) row = json_object_new_object();
      if (*sample_name && !*m_str(row, "incident_name")) {
        m_text(row, "incident_name", sample_name);
        m_num(row, "incident_type", atoi(sample_type));
      }
      /* No fresh verdict. Retain the last proof, route, incident and health
       * cap. In particular, do not date an old browser challenge as new. */
      if (!*m_str(row,"phase") ||
          (!strcmp(m_str(row,"phase"),"unavailable") && !m_ai_service_failed(row)))
        m_text(row,"phase","retry");
      m_text(row,"scan_error",failed ? "worker_failed" : "invalid_result");
      json_timestamp(row,"scan_error_at",time(NULL));
      m_num(row, "next", time(NULL) + AI_RETRY_SECONDS);
    }
    J *old=m_get(state,key);
    bool changed = strcmp(m_str(old, "url"), m_str(row, "url")) != 0;
    bool health_changed = m_get(row,"standby_urls") || m_get(old,"standby_urls") ||
        m_ai_service_failed(old) != m_ai_service_failed(row) ||
        strcmp(m_str(old,"standby_url"),m_str(row,"standby_url")) ||
        strcmp(m_str(old,"standby_checked"),m_str(row,"standby_checked")) ||
        m_int(m_get(old,"probe"),"at")!=m_int(m_get(row,"probe"),"at");
    m_add(state, key, row);
    row = NULL;
    char path[4096];
    m_path(m, path, AI_STATE);
    size_t size = 0;
    const char *packed = json_object_to_json_string_length(state, JSON_C_TO_STRING_PLAIN, &size);
    if (packed && size <= DNS_AI_STATE_LIMIT && !m_write(path, packed, size) &&
        (changed || health_changed) && dns_ai_profiles_have(applied, due)) {
      J *reply = m_ipc(m, "POST", changed ? "/ai-routes" : "/ai-health", NULL);
      if (reply) json_object_put(reply);
    }
  }
  pthread_mutex_unlock(&m->lock);
  if (row) json_object_put(row);
  if (state) json_object_put(state);
}
