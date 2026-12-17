/* SPDX-License-Identifier: MIT */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include "ai_internal.h"

extern const unsigned char smartdns_ai_catalog[];
extern const size_t smartdns_ai_catalog_size;

const char *const ai_transports[] = {"auto", "doh3", "doh", "doq", "dot"};
int m_ai_transport(const char *name) {
  if (!*name) return 0;
  for (unsigned i = 0; i < sizeof(ai_transports) / sizeof(*ai_transports); i++)
    if (!strcmp(name, ai_transports[i])) return (int)i;
  return -1;
}

unsigned endpoint_transport(const char *url) {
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

J *read_small(struct manager *m, const char *name) {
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
      valid = valid && ++total <= AI_PUBLIC_CANDIDATES && endpoint_key(url, key) &&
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

J *catalog_load(struct manager *m, bool refresh, bool force) {
  int lock = refresh ? catalog_lock(m, AI_CATALOG) : -1;
  if (refresh && force && lock < 0) {
    m_error(m, "Не удалось получить блокировку для обновления каталога DNS");
    return NULL;
  }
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
    if (m_json_save(path, cache)) {
      m_error(m, "Не удалось сохранить каталог DNS");
      json_object_put(cache);
      close(lock);
      return NULL;
    }
  }
  if (lock >= 0) close(lock);
  if (catalog) json_object_get(catalog);
  if (cache) json_object_put(cache);
  return catalog ? catalog : builtin_catalog();
}

J *m_ai_catalog_status(struct manager *m, bool refresh) {
  J *catalog = catalog_load(m, refresh, refresh);
  if (!catalog) return NULL;
  J *cache = read_small(m, AI_CATALOG), *result = json_object_new_object();
  m_add(result, "catalog", catalog);
  m_flag(result, "builtin", !catalog_valid(m_get(cache, "catalog")));
  m_text(result, "updated", m_str(cache, "updated"));
  m_text(result, "error", m_str(cache, "error"));
  if (cache) json_object_put(cache);
  return result;
}


size_t catalog_candidates(J *catalog, struct ai_candidate list[AI_MAX_CANDIDATES]) {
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

/* Keep the downloaded catalog intact. Merge local endpoints only in the scanner. */
void catalog_add_manual(J *catalog, J *urls) {
  J *providers=m_get(catalog,"providers");
  if (!json_object_is_type(providers,json_type_array) || !json_object_is_type(urls,json_type_array)) return;
  J *seen=json_object_new_object();
  struct ai_candidate existing[AI_MAX_CANDIDATES];
  size_t count=catalog_candidates(catalog,existing);
  char key[352];
  for(size_t i=0;i<count;i++)
    if(endpoint_key(existing[i].url,key)) m_flag(seen,key,true);
  for(size_t i=0;i<json_object_array_length(urls);i++) {
    const char *url=json_object_get_string(json_object_array_get_idx(urls,i));
    if(!url || !endpoint_key(url,key) || m_get(seen,key)) continue;
    struct upstream s;
    if(upstream_init(&s,url)) continue;
    J *p=json_object_new_object(), *ep=json_object_new_object(), *list=json_object_new_array();
    char id[300];
    snprintf(id,sizeof(id),"manual:%s",s.host);
    m_text(p,"id",id); m_text(p,"name",s.host); m_text(p,"url",url);
    m_text(ep,"url",url); json_object_array_add(list,ep); m_add(p,"endpoints",list);
    json_object_array_add(providers,p);
    m_flag(seen,key,true);
    upstream_free(&s);
  }
  json_object_put(seen);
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
