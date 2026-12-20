/* SPDX-License-Identifier: MIT */
#include "manager.h"
#include <dirent.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
extern int core_validate_file(const char *);
static J *encoded(const char *data, size_t n) {
  if (n > 24 << 20)
    return NULL;
  char *out = malloc(4 * ((n + 2) / 3) + 1);
  if (!out)
    return NULL;
  int length = EVP_EncodeBlock((unsigned char *)out,
                               (const unsigned char *)data, (int)n);
  J *v = json_object_new_string_len(out, length);
  free(out);
  return v;
}
static char *decoded(J *v, size_t *n) {
  if (!v || !json_object_is_type(v, json_type_string))
    return NULL;
  const char *s = json_object_get_string(v);
  size_t len = strlen(s);
  if (len % 4 || len > 32 << 20)
    return NULL;
  char *out = malloc(len / 4 * 3 + 1);
  if (!out)
    return NULL;
  int size =
      EVP_DecodeBlock((unsigned char *)out, (const unsigned char *)s, (int)len);
  if (size < 0) {
    free(out);
    return NULL;
  }
  if (len && s[len - 1] == '=')
    size--;
  if (len > 1 && s[len - 2] == '=')
    size--;
  out[size] = 0;
  *n = (size_t)size;
  return out;
}
static int save_named(struct manager *m, const char *name, J *v) {
  char p[4096];
  m_path(m, p, name);
  return m_json_save(p, v) ? m_error(m, "Не удалось сохранить %s", name) : 0;
}
void m_event(struct manager *m, const char *source, const char *result,
             const char *error, J *diff) {
  J *event = json_object_new_object();
  json_timestamp(event, "time", time(NULL));
  m_text(event, "source", source);
  m_text(event, "result", result);
  if (error && *error) {
    m_text(event, "error", error);
    m_text(m->state, "last_error", error);
  }
  if (diff) {
    J *summary = json_object_new_object();
    json_object_object_foreach(diff, field, value) {
      if (strcmp(field, "added") && strcmp(field, "changed") && strcmp(field, "removed")) {
        m_add(summary, field, json_object_get(value));
        continue;
      }
      size_t count = json_object_array_length(value);
      if (count > 200) count = 200;
      J *sample = json_object_new_array_ext((int)count);
      for (size_t i = 0; i < count; i++)
        json_object_array_add(sample, json_object_get(json_object_array_get_idx(value, i)));
      m_add(summary, field, sample);
    }
    m_add(event, "diff", summary);
  } else {
    J *empty = json_object_new_object();
    m_add(event, "diff", m_compare(empty, empty));
    json_object_put(empty);
  }
  J *old = m_get(m->state, "history"), *next = json_object_new_array();
  json_object_array_add(next, event);
  for (size_t i = 0; i < json_object_array_length(old) && i < 99; i++)
    json_object_array_add(next,
                          json_object_get(json_object_array_get_idx(old, i)));
  m_add(m->state, "history", next);
}
int m_seed(struct manager *m, const char *data, size_t n) {
  J *parsed = m_parse_hosts(m, data, n, false, NULL, NULL);
  if (!parsed || !json_object_object_length(parsed)) {
    if (parsed)
      json_object_put(parsed);
    return m_error(m, "Пустой начальный HOSTS");
  }
  char hash[65], rel[96], path[4096];
  m_hash(data, n, hash);
  snprintf(rel, sizeof(rel), "cache/%s.hosts", hash);
  m_path(m, path, rel);
  if (m_write(path, data, n)) {
    json_object_put(parsed);
    return -1;
  }
  J *source = json_object_array_get_idx(m_get(m->config, "sources"), 0),
    *state = json_object_new_object();
  m_text(state, "url", m_str(source, "url"));
  m_text(state, "sha256", hash);
  json_timestamp(state, "success", time(NULL));
  json_timestamp(state, "next", time(NULL));
  m_text(state, "status", "Начальный снимок");
  m_num(state, "domains", json_object_object_length(parsed));
  J *ips = json_object_new_object();
  {
    json_object_object_foreach(parsed, k, v) {
      (void)k;
      for (size_t i = 0; i < json_object_array_length(v); i++)
        m_flag(ips, json_object_get_string(json_object_array_get_idx(v, i)),
               true);
    }
  }
  m_num(state, "ips", json_object_object_length(ips));
  json_object_put(ips);
  json_object_put(parsed);
  m_add(m_get(m->state, "sources"), m_str(source, "id"), state);
  struct preview p;
  if (m_preview(m, &p))
    return -1;
  m_path(m, path, "active.hosts");
  int r = m_write(path, p.hosts.data, p.hosts.size);
  m_preview_free(&p);
  return r || save_named(m, "config.json", m->config) ||
                 save_named(m, "active-config.json", m->config) ||
                 save_named(m, "active-sources.json",
                            m_get(m->state, "sources")) ||
                 m_save(m)
             ? -1
             : 0;
}
J *m_snapshot(struct manager *m) {
  char path[4096];
  m_path(m, path, "active-config.json");
  J *config = m_json_file(path);
  if (!config)
    config = m_copy(m->config);
  if (!config) return NULL;
  m_journal_preferences(config,m->config);
  m_path(m, path, "active-sources.json");
  J *sources = m_json_file(path);
  if (!sources)
    sources = m_copy(m_get(m->state, "sources"));
  J *s = json_object_new_object();
  struct timespec now;
  clock_gettime(CLOCK_REALTIME, &now);
  char id[40];
  snprintf(id, sizeof(id), "%lld%09ld", (long long)now.tv_sec, now.tv_nsec);
  m_text(s, "id", id);
  json_timestamp(s, "created", now.tv_sec);
  m_add(s, "config", config);
  m_add(s, "sources", sources);
  J *cache = json_object_new_object(), *imports = json_object_new_object();
  m_add(s, "cache", cache);
  m_add(s, "imports", imports);
  for (unsigned i = 0; i < 2; i++) {
    if (!i)
      m_path(m, path, "active.hosts");
    else
      snprintf(path, sizeof(path), "%s", m->conf);
    size_t n;
    char *data = m_read(path, 24 << 20, &n);
    if (!data) {
      json_object_put(s);
      m_error(m, "Не удалось прочитать рабочий снимок");
      return NULL;
    }
    J *file = encoded(data, n);
    free(data);
    if (!file) goto encoding_failed;
    m_add(s, i ? "engine" : "hosts", file);
  }
  {
    json_object_object_foreach(sources, k, v) {
      (void)k;
      const char *hash = m_str(v, "sha256");
      if (strlen(hash) != 64 || strspn(hash, "0123456789abcdef") != 64 ||
          m_get(cache, hash))
        continue;
      char rel[96];
      snprintf(rel, sizeof(rel), "cache/%s.hosts", hash);
      m_path(m, path, rel);
      size_t n;
      char *data = m_read(path, 8 << 20, &n);
      if (data) {
        J *file = encoded(data, n);
        free(data);
        if (!file) goto encoding_failed;
        m_add(cache, hash, file);
      }
    }
  }
  J *list = m_get(config, "sources");
  for (size_t i = 0; i < json_object_array_length(list); i++) {
    const char *url = m_str(json_object_array_get_idx(list, i), "url");
    if (strncmp(url, "local:", 6) || !m_id(url + 6))
      continue;
    char rel[96];
    snprintf(rel, sizeof(rel), "imports/%s.hosts", url + 6);
    m_path(m, path, rel);
    size_t n;
    char *data = m_read(path, 8 << 20, &n);
    if (data) {
      J *file = encoded(data, n);
      free(data);
      if (!file) goto encoding_failed;
      m_add(imports, url + 6, file);
    }
  }
  return s;
encoding_failed:
  json_object_put(s);
  m_error(m, "Не хватает памяти для резервной копии");
  return NULL;
}
static bool backup_name(const char *name) {
  size_t n = strlen(name);
  return n > 5 && !strcmp(name + n - 5, ".json") &&
         strspn(name, "0123456789") == n - 5;
}
static int backup_compare(const void *a, const void *b) {
  return -strcmp(m_str(*(J *const *)a, "id"), m_str(*(J *const *)b, "id"));
}
J *m_backups(struct manager *m) {
  J *out = json_object_new_array();
  char path[4096];
  m_path(m, path, "backups");
  DIR *dir = opendir(path);
  if (!dir)
    return out;
  struct dirent *entry;
  while ((entry = readdir(dir))) {
    if (!backup_name(entry->d_name))
      continue;
    char full[4352];
    snprintf(full, sizeof(full), "%s/%s", path, entry->d_name);
    struct stat st;
    if (stat(full, &st))
      continue;
    char id[256];
    snprintf(id, sizeof(id), "%s", entry->d_name);
    id[strlen(id) - 5] = 0;
    J *b = json_object_new_object();
    m_text(b, "id", id);
    m_num(b, "size", st.st_size);
    json_timestamp(b, "time", st.st_mtime);
    json_object_array_add(out, b);
  }
  closedir(dir);
  json_object_array_sort(out, backup_compare);
  return out;
}
int m_backup(struct manager *m, J *s) {
  char rel[128];
  const char *id = m_str(s, "id");
  if (!*id || strspn(id, "0123456789") != strlen(id) || strlen(id) > 40)
    return m_error(m, "Неверная копия");
  snprintf(rel, sizeof(rel), "backups/%s.json", id);
  if (save_named(m, rel, s))
    return -1;
  J *backups = m_backups(m);
  for (size_t i = (size_t)m_int(m->config, "keep_backups");
       i < json_object_array_length(backups); i++) {
    char path[4096];
    snprintf(rel, sizeof(rel), "backups/%s.json",
             m_str(json_object_array_get_idx(backups, i), "id"));
    m_path(m, path, rel);
    unlink(path);
  }
  json_object_put(backups);
  return 0;
}
static int restore_files(struct manager *m, J *snapshot, bool settings) {
  J *cfg = m_get(snapshot, "config");
  if (!cfg ||
      !json_object_is_type(m_get(snapshot, "sources"), json_type_object) ||
      m_validate(m, cfg))
    return -1;
  size_t hn = 0, en = 0;
  char *hosts = decoded(m_get(snapshot, "hosts"), &hn),
       *engine = decoded(m_get(snapshot, "engine"), &en);
  if (!hosts || !engine) {
    free(hosts);
    free(engine);
    return m_error(m, "Повреждена резервная копия");
  }
  J *parsed = m_parse_hosts(m, hosts, hn, true, NULL, NULL);
  bool marker = false;
  if (parsed) {
    {
      json_object_object_foreach(parsed, k, v) {
        (void)v;
        if (dns_service_marker(k))
          marker = true;
      }
    }
    json_object_put(parsed);
  }
  if (!marker) {
    free(hosts);
    free(engine);
    return m_error(m, "Нет маркера HOSTS в копии");
  }
  if (en > 1 << 20 || memchr(engine, 0, en))
    goto invalid;
  char *configuration = malloc(en + 1);
  if (!configuration)
    goto invalid;
  memcpy(configuration, engine, en + 1);
  char expected_hosts[4096];
  m_path(m, expected_hosts, "active.hosts");
  bool found_hosts = false, valid_config = true;
  char *configuration_state,
      *configuration_line = strtok_r(configuration, "\n", &configuration_state);
  for (; configuration_line;
       configuration_line = strtok_r(NULL, "\n", &configuration_state)) {
    char key[64], value[4096];
    if (sscanf(configuration_line, "%63s %4095s", key, value) != 2)
      continue;
    if (!strcmp(key, "hosts")) {
      found_hosts = true;
      if (strcmp(value, expected_hosts))
        valid_config = false;
    }
    if (!strcmp(key, "listen") && strcmp(value, m->address))
      valid_config = false;
  }
  free(configuration);
  if (!found_hosts || !valid_config)
    goto invalid;
  char candidate[4096];
  m_path(m, candidate, "restore-check.conf");
  if (m_write(candidate, engine, en))
    goto invalid;
  int config_error = core_validate_file(candidate);
  unlink(candidate);
  if (config_error)
    goto invalid;
  /* Validate every imported file and digest before changing any active file. */
  const char *types[] = {"cache", "imports"};
  for (unsigned t = 0; t < 2; t++) {
    J *files = m_get(snapshot, types[t]);
    if (files) {
      if (!json_object_is_type(files, json_type_object))
        goto invalid;
      {
        json_object_object_foreach(files, key, v) {
          size_t n = 0;
          char *data = decoded(v, &n);
          if (!data || n > 8 << 20) {
            free(data);
            goto invalid;
          }
          char hash[65];
          m_hash(data, n, hash);
          bool ok = t ? m_id(key) : !strcmp(key, hash);
          J *table = ok ? m_parse_hosts(m, data, n,
                                        t ? m_bool(cfg, "allow_special") : true,
                                        NULL, NULL)
                        : NULL;
          free(data);
          if (!table)
            goto invalid;
          json_object_put(table);
        }
      }
    }
  }
  for (unsigned t = 0; t < 2; t++) {
    J *files = m_get(snapshot, types[t]);
    if (files) {
      {
        json_object_object_foreach(files, key, v) {
          size_t n = 0;
          char *data = decoded(v, &n);
          char rel[128], path[4096];
          snprintf(rel, sizeof(rel), "%s/%s.hosts", types[t], key);
          m_path(m, path, rel);
          int r = data ? m_write(path, data, n) : -1;
          free(data);
          if (r)
            goto invalid;
        }
      }
    }
  }
  char path[4096];
  m_path(m, path, "active.hosts");
  if (m_write(path, hosts, hn))
    goto invalid;
  bool restart = false;
  if (settings) {
    size_t oldn = 0;
    char *old = m_read(m->conf, 1 << 20, &oldn);
    restart = !old || oldn != en || memcmp(old, engine, en);
    free(old);
    if (restart && m_write(m->conf, engine, en))
      goto invalid;
    if (save_named(m, "config.json", cfg))
      goto invalid;
    J *copy = m_copy(cfg);
    json_object_put(m->config);
    m->config = copy;
    m_add(m->state, "sources", m_copy(m_get(snapshot, "sources")));
  }
  free(hosts);
  free(engine);
  if (restart ? (m_service(m, "restart") || m_verify(m, NULL)) : m_reload(m))
    return -1;
  if (save_named(m, "active-config.json", cfg) ||
      save_named(m, "active-sources.json", m_get(snapshot, "sources"))) return -1;
  if (settings) {
    J *preference = json_object_new_object();
    m_num(preference,"capacity",m_get(cfg,"query_log_capacity") ? m_int(cfg,"query_log_capacity") : DNS_JOURNAL_CAPACITY);
    m_flag(preference, "enabled", m_bool(cfg, "query_log_enabled"));
    J *answer = m_ipc(m, "POST", "/journal", preference);
    json_object_put(preference);
    if (!answer)
      return -1;
    json_object_put(answer);
  }
  return 0;
invalid:
  free(hosts);
  free(engine);
  return m_error(m, "Повреждённая копия или ошибка сохранения файлов");
}
int m_restore(struct manager *m, J *s, bool settings) {
  J *old = m_snapshot(m);
  if (!old)
    return -1;
  if (m_backup(m, old) || save_named(m, "transaction.json", old)) {
    json_object_put(old);
    return -1;
  }
  int result = restore_files(m, s, settings);
  if (result) {
    char error[512];
    snprintf(error, sizeof(error), "%s", m->error);
    if (!restore_files(m, old, true)) {
      char path[4096];
      m_path(m, path, "transaction.json");
      unlink(path);
    }
    m_error(m, "Восстановление отменено: %s", error);
  } else {
    m_text(m->state, "pending", "");
    json_timestamp(m->state, "applied", time(NULL));
    m_event(m, "backup", "восстановлено", NULL, NULL);
    result = m_save(m);
    if (!result) {
      char path[4096];
      m_path(m, path, "transaction.json");
      unlink(path);
    }
  }
  json_object_put(old);
  return result;
}
int m_recover(struct manager *m) {
  char path[4096];
  m_path(m, path, "transaction.json");
  if (access(path, F_OK))
    return 0;
  J *s = m_json_file(path);
  if (!s || !json_object_is_type(m_get(s, "config"), json_type_object) ||
      !json_object_is_type(m_get(s, "sources"), json_type_object) ||
      !json_object_is_type(m_get(s, "hosts"), json_type_string) ||
      !json_object_is_type(m_get(s, "engine"), json_type_string)) {
    json_object_put(s);
    m_error(m, "Не удалось прочитать transaction.json");
    return M_RECOVERY_UNREADABLE;
  }
  if (m->packed_state) {
    J *state = m_state_snapshot(m);
    if (!state) {
      json_object_put(s);
      return m_error(m, "Не удалось прочитать историю для восстановления");
    }
    json_object_put(m->state);
    m->state = state;
    free(m->packed_state);
    m->packed_state = NULL;
  }
  int r = restore_files(m, s, true);
  json_object_put(s);
  if (!r) {
    m_event(m, "hosts", "восстановлено после прерванной операции", NULL, NULL);
    r = m_save(m);
    if (!r)
      unlink(path);
  }
  m_pack_state(m);
  return r;
}
/* A metadata-only edit can leave the generated HOSTS byte-for-byte identical. */
bool m_rule_config_changed(J *active,J *desired,bool copy_changes) {
  const char *fields[] = {"groups", "dns_profiles", "rule_groups", "hosts_enabled",
                          "manual", "disabled", "exclusions", "selected", "pinned",
                          "disabled_imported_groups"};
  bool changed=false;
  for (size_t i=0;i<sizeof(fields)/sizeof(*fields);i++) {
    const char *key=fields[i];
    J *value=m_get(desired,key);
    if (json_object_equal(m_get(active,key),value)) continue;
    changed=true;
    if (!copy_changes) break;
    if (value) m_add(active,key,json_object_get(value));
    else json_object_object_del(active,key);
  }
  return changed;
}
int m_apply(struct manager *m, struct preview *p, const char *confirmed) {
  if (confirmed && *confirmed && strcmp(confirmed, p->hash))
    return m_error(m, "Снимок изменился. Проверьте изменения ещё раз");
  if ((dns_ai_profiles_any(p->ai_profiles)) && m_ai_apply_ready(m, p->ai_profiles))
    return -1;
  char existing_path[4096];
  m_path(m, existing_path, "active.hosts");
  size_t existing_size = 0;
  char *existing = m_read(existing_path, 64 << 20, &existing_size);
  char existing_hash[65] = "";
  if (existing)
    m_hash(existing, existing_size, existing_hash);
  free(existing);
  if (!strcmp(existing_hash, p->hash)) {
    if (m_verify(m, NULL))
      return -1;
    /* Explicit choices can change while the generated rules stay identical. */
    char config_path[4096];
    m_path(m, config_path, "active-config.json");
    J *active = m_json_file(config_path);
    bool changed = !active;
    if (!active) active = m_copy(m->config);
    if (!active) return m_error(m, "Не хватает памяти для снимка групп");
    if (!changed) changed=m_rule_config_changed(active,m->config,true);
    int result = changed ? save_named(m, "active-config.json", active) : 0;
    json_object_put(active);
    if (result) return -1;
    m_text(m->state, "pending", "");
    return m_save(m);
  }
  if (m_bool(p->diff, "suspicious") && m_bool(m->config, "guard_changes") &&
      strcmp(confirmed, p->hash)) {
    m_text(m->state, "pending", p->hash);
    m_save(m);
    return m_error(
        m, "Подозрительные изменения: подтвердите просмотренный снимок");
  }
  if (m_bool(m->config, "check_ips") && m_bool(p->diff, "hosts_enabled")) {
    J *checked = json_object_new_object();
    uint64_t end = dns_now_ms() + 90000;
    {
      json_object_object_foreach(p->entries, domain, ips) {
        if (!strncmp(domain, "*.", 2))
          continue;
        for (size_t i = 0; i < json_object_array_length(ips); i++) {
          const char *ip =
              json_object_get_string(json_object_array_get_idx(ips, i));
          if (m_get(checked, ip))
            continue;
          J *check = m_check_ip(m, domain, ip);
          bool ok = m_bool(check, "tls");
          json_object_put(check);
          if (!ok || dns_now_ms() > end) {
            json_object_put(checked);
            return m_error(m, "Проверка IP перед применением не пройдена");
          }
          m_flag(checked, ip, true);
        }
      }
    }
    json_object_put(checked);
  }
  J *old = m_snapshot(m);
  if (!old)
    return -1;
  if (m_backup(m, old) || save_named(m, "transaction.json", old)) {
    json_object_put(old);
    return -1;
  }
  char path[4096];
  m_path(m, path, "active.hosts");
  int result = m_write(path, p->hosts.data, p->hosts.size) || m_reload(m);
  if (!result)
    result = save_named(m, "active-config.json", m->config) ||
             save_named(m, "active-sources.json", m_get(m->state, "sources"));
  if (!result) {
    json_timestamp(m->state, "applied", time(NULL));
    m_text(m->state, "pending", "");
    m_text(m->state, "last_error", "");
    m_event(m, "hosts", "применено и проверено", NULL, p->diff);
    result = m_save(m);
  }
  if (result) {
    char error[512];
    snprintf(error, sizeof(error), "%s", m->error);
    if (!restore_files(m, old, false)) {
      m_path(m, path, "transaction.json");
      unlink(path);
    }
    m_event(m, "hosts", "откат", error, p->diff);
    m_save(m);
    m_error(m, "Применение отменено: %s", error);
  } else {
    m_path(m, path, "transaction.json");
    if (unlink(path))
      result = m_error(m, "Не удалось завершить транзакцию");
  }
  json_object_put(old);
  return result;
}
static void keep_source_hashes(J *keep, J *sources) {
  if (!sources || !json_object_is_type(sources, json_type_object))
    return;
  json_object_object_foreach(sources, id, source) {
    (void)id;
    const char *hash = m_str(source, "sha256");
    if (strlen(hash) == 64 && strspn(hash, "0123456789abcdef") == 64)
      m_flag(keep, hash, true);
  }
}
static void cache_gc(struct manager *m) {
  J *keep = json_object_new_object();
  keep_source_hashes(keep, m_get(m->state, "sources"));
  char path[4096];
  m_path(m, path, "active-sources.json");
  J *active = m_json_file(path);
  keep_source_hashes(keep, active);
  if (active)
    json_object_put(active);
  J *backups = m_backups(m);
  for (size_t i = 0; i < json_object_array_length(backups); i++) {
    char rel[128];
    snprintf(rel, sizeof(rel), "backups/%s.json",
             m_str(json_object_array_get_idx(backups, i), "id"));
    m_path(m, path, rel);
    J *snapshot = m_json_file(path);
    keep_source_hashes(keep, m_get(snapshot, "sources"));
    if (snapshot)
      json_object_put(snapshot);
  }
  json_object_put(backups);
  m_path(m, path, "cache");
  DIR *directory = opendir(path);
  if (directory) {
    struct dirent *entry;
    while ((entry = readdir(directory))) {
      if (strlen(entry->d_name) != 70 || strcmp(entry->d_name + 64, ".hosts") ||
          strspn(entry->d_name, "0123456789abcdef") != 64)
        continue;
      char hash[65];
      memcpy(hash, entry->d_name, 64);
      hash[64] = 0;
      if (!m_get(keep, hash)) {
        char file[4352];
        snprintf(file, sizeof(file), "%s/%s", path, entry->d_name);
        unlink(file);
      }
    }
    closedir(directory);
  }
  json_object_put(keep);
}
static time_t source_time(const char *text) {
  int y, mo, d, h, mi, s;
  if (sscanf(text, "%d-%d-%dT%d:%d:%d", &y, &mo, &d, &h, &mi, &s) != 6 ||
      y < 1970 || y > 9999 || mo < 1 || mo > 12 || d < 1 || d > 31 ||
      h < 0 || h > 23 || mi < 0 || mi > 59 || s < 0 || s > 60)
    return 0;
  /* The stored timestamps are UTC. Convert without using the router timezone. */
  int year = y - (mo <= 2);
  int era = year / 400;
  unsigned yoe = (unsigned)(year - era * 400);
  unsigned mp = (unsigned)(mo + (mo > 2 ? -3 : 9));
  unsigned days = (153 * mp + 2) / 5 + d - 1;
  unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + days;
  return (time_t)((int64_t)(era * 146097 + (int)doe - 719468) * 86400 +
                  h * 3600 + mi * 60 + s);
}
time_t m_next_source_check(J *config, J *source, J *state) {
  if (strcmp(m_str(source, "url"), m_str(state, "url")))
    return 0;
  int64_t failures = m_int(state, "failures");
  time_t checked = source_time(m_str(state, "checked"));
  if (!checked)
    return source_time(m_str(state, "next"));
  if (failures > 0 && failures < 4)
    return checked + (60 << failures);
  int minutes = m_interval_minutes(source);
  int global = m_interval_minutes(config);
  if (global < minutes)
    minutes = global;
  time_t success = failures ? 0 : source_time(m_str(state, "success"));
  return (success ? success : checked) + minutes * 60;
}
static int fetch_hosts(struct manager *m, const char *url, J *previous, bool force,
                       struct buffer *data, J **meta, bool *cached_copy) {
  int error = m_fetch(m, url, previous, force, data, meta);
  if (error || data->data)
    return error;
  /* A 304 validates the remote version, not the file still on the router. */
  const char *hash = m_str(previous, "sha256");
  if (strlen(hash) == 64 && strspn(hash, "0123456789abcdef") == 64) {
    char rel[96], path[4096];
    snprintf(rel, sizeof(rel), "cache/%s.hosts", hash);
    m_path(m, path, rel);
    data->data = m_read(path, 8 << 20, &data->size);
    if (data->data) {
      char actual[65];
      m_hash(data->data, data->size, actual);
      if (!strcmp(actual, hash)) {
        *cached_copy = true;
        return 0;
      }
    }
  }
  free(data->data);
  *data = (struct buffer){0};
  json_object_put(*meta);
  *meta = NULL;
  return m_fetch(m, url, previous, true, data, meta);
}
int m_update(struct manager *m, bool force, const char *id, bool apply) {
  if (m->resident) {
    char executable[4096];
    ssize_t length =
        readlink("/proc/self/exe", executable, sizeof(executable) - 1);
    if (length < 0)
      return m_error(m, "Не удалось запустить обработчик подписок");
    executable[length] = 0;
    char *arguments[] = {executable,   "sync-hosts",      "--data",
                         m->dir,       "--dns-config",    m->conf,
                         "--dns-init", m->init,           "--source",
                         (char *)id,   "--force",         force ? "1" : "0",
                         "--apply",    apply ? "1" : "0", NULL};
    struct buffer output = {0};
    pthread_mutex_unlock(&m->lock);
    int result = m_exec(executable, arguments, &output, 300);
    pthread_mutex_lock(&m->lock);
    m->error[0] = 0;
    char path[4096];
    m_path(m, path, "state.json");
    J *state = m_json_file(path);
    if (m_prepare_state(state)) {
      m_replace_state(m, state);
    } else {
      if (state)
        json_object_put(state);
      result = -1;
    }
    if (result)
      m_error(m, "%.450s",
              output.data && *output.data
                  ? output.data
                  : "Обработчик подписок завершился с ошибкой");
    free(output.data);
    m_path(m, path, "transaction.json");
    if (result && access(path, F_OK) == 0 && m_recover(m))
      return m_error(
          m, "Не подтверждено восстановление после остановки обработчика");
    return result;
  }
  if (apply && !strcmp(id, "@commit")) {
    if (m_bool(m->config, "auto_select_ip") && m_select_ips(m))
      return -1;
    struct preview candidate;
    if (m_preview(m, &candidate))
      return -1;
    int result = m_apply(m, &candidate, "");
    m_preview_free(&candidate);
    return result;
  }
  J *sources = m_get(m->config, "sources"),
    *states = m_get(m->state, "sources");
  bool failed = false;
  char last_error[512] = "";
  for (size_t i = 0; i < json_object_array_length(sources); i++) {
    J *s = json_object_array_get_idx(sources, i);
    const char *sid = m_str(s, "id"), *url = m_str(s, "url");
    if ((*id && strcmp(id, sid)) || (!m_bool(s, "enabled") && strcmp(id, sid)))
      continue;
    J *previous = m_get(states, sid), *st = !strcmp(m_str(previous, "url"), url)
                                                ? m_copy(previous)
                                                : json_object_new_object();
    m_text(st, "url", url);
    json_timestamp(st, "checked", time(NULL));
    struct buffer data = {0};
    J *meta = NULL;
    int error = 0;
    bool cached_copy = false;
    if (!strncmp(url, "local:", 6)) {
      if (!m_id(url + 6))
        error = m_error(m, "Неверный ID файла");
      else {
        char rel[128], path[4096];
        snprintf(rel, sizeof(rel), "imports/%s.hosts", url + 6);
        m_path(m, path, rel);
        data.data = m_read(path, 8 << 20, &data.size);
        if (!data.data)
          error = m_error(m, "Локальный файл не найден");
        else {
          char hash[65];
          m_hash(data.data, data.size, hash);
          meta = json_object_new_object();
          m_text(meta, "sha256", hash);
          m_flag(meta, "unchanged", !strcmp(hash, m_str(st, "sha256")));
        }
      }
    } else
      error = fetch_hosts(m, url, st, force, &data, &meta, &cached_copy);
    bool unchanged = meta && m_bool(meta, "unchanged");
    J *parsed =
        !error ? m_parse_hosts(m, data.data, data.size,
                               m_bool(m->config, "allow_special"), NULL, NULL)
               : NULL;
    if (!error && (!parsed || !json_object_object_length(parsed)))
      error = m_error(m, "HOSTS не содержит рабочих записей");
    if (!error) {
      const char *hash = m_str(meta, "sha256");
      char rel[96], path[4096];
      snprintf(rel, sizeof(rel), "cache/%s.hosts", hash);
      m_path(m, path, rel);
      if (!cached_copy && m_write(path, data.data, data.size))
        error = m_error(m, "Не удалось сохранить источник");
      else {
        const char *fields[] = {"etag", "last_modified", "sha256"};
        for (size_t k = 0; k < 3; k++)
          m_text(st, fields[k], m_str(meta, fields[k]));
        m_num(st, "domains", json_object_object_length(parsed));
        J *ips = json_object_new_object();
        {
          json_object_object_foreach(parsed, key, values) {
            (void)key;
            for (size_t k = 0; k < json_object_array_length(values); k++)
              m_flag(
                  ips,
                  json_object_get_string(json_object_array_get_idx(values, k)),
                  true);
          }
        }
        m_num(st, "ips", json_object_object_length(ips));
        json_object_put(ips);
        json_timestamp(st, "success", time(NULL));
        m_num(st, "failures", 0);
        m_text(st, "error", "");
        m_text(st, "status", unchanged ? "Без изменений" : "Обновлён");
        m_event(m, sid, m_str(st, "status"), NULL, NULL);
        if (strcmp(m_str(previous, "sha256"), hash))
          m_add(m->state, "selections", json_object_new_object());
      }
    }
    if (error) {
      failed = true;
      snprintf(last_error, sizeof(last_error), "%s", m->error);
      int64_t n = m_int(st, "failures") + 1;
      m_num(st, "failures", n);
      m_text(st, "status", "Ошибка; сохранена последняя рабочая версия");
      m_text(st, "error", m->error);
      m_event(m, sid, "ошибка", m->error, NULL);
    }
    json_timestamp(st, "next", m_next_source_check(m->config, s, st));
    m_add(states, sid, st);
    if (parsed)
      json_object_put(parsed);
    if (meta)
      json_object_put(meta);
    free(data.data);
    if (m_save(m))
      return -1;
  }
  struct preview p;
  if (m_preview(m, &p))
    return -1;
  char path[4096];
  m_path(m, path, "active.hosts");
  size_t n;
  char *data = m_read(path, 64 << 20, &n);
  char hash[65] = "";
  if (data)
    m_hash(data, n, hash);
  free(data);
  if (strcmp(hash, p.hash)) {
    m_text(m->state, "pending", p.hash);
    if (apply && m_apply(m, &p, ""))
      failed = true;
  } else {
    m_text(m->state, "pending", "");
  }
  m_preview_free(&p);
  if (m_save(m))
    return -1;
  cache_gc(m);
  if (failed) {
    if (*last_error)
      m_error(m, "%s", last_error);
    return -1;
  }
  return 0;
}
