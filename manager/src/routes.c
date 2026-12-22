/* SPDX-License-Identifier: MIT */
/* glibc hides SO_MARK in strict POSIX builds. */
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#include "manager.h"
#include "priority.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
extern const unsigned char smartdns_builtin_hosts[];
extern const size_t smartdns_builtin_hosts_size;
static void reply(struct manager *m, struct response *r, J *data, bool error) {
  J *out = data;
  if (error) {
    if (r->status < 400)
      r->status = 400;
    out = json_object_new_object();
    m_text(out, "error", *m->error ? m->error : "Операция не выполнена");
    m_add(out, "data", data);
  }
  const char *s = json_object_to_json_string_ext(out, JSON_C_TO_STRING_PLAIN);
  m_buffer(&r->body, s ? s : "null", s ? strlen(s) : 4);
  if (out)
    json_object_put(out);
  r->type = "application/json; charset=utf-8";
}
static void refresh_counts(struct manager *m) {
  char path[4096];
  m_path(m, path, "active.hosts");
  struct stat st;
  if (stat(path, &st))
    return;
  if (m->view_inode == st.st_ino && m->view_size == st.st_size &&
      m->view_time == st.st_mtime)
    return;
  if (m->resident) {
    struct response result = {0};
    int error = m_remote_task(m, "GET", "/api/counts", NULL, &result);
    J *counts = !error && result.status == 200 && result.body.data
                    ? json_tokener_parse(result.body.data)
                    : NULL;
    free(result.body.data);
    if (!counts)
      return;
    m->domains = m_int(counts, "domains");
    m->wildcards = m_int(counts, "wildcards");
    m->ips = m_int(counts, "ips");
    snprintf(m->marker, sizeof(m->marker), "%s", m_str(counts, "marker"));
    json_object_put(counts);
    m->view_inode = st.st_ino;
    m->view_size = st.st_size;
    m->view_time = st.st_mtime;
    return;
  }
  size_t n;
  char *data = m_read(path, 64 << 20, &n);
  if (!data)
    return;
  J *table = m_parse_hosts(m, data, n, true, NULL, NULL);
  free(data);
  if (!table)
    return;
  J *ips = json_object_new_object();
  m->domains = m->wildcards = 0;
  m->marker[0] = 0;
  {
    json_object_object_foreach(table, k, v) {
      if (dns_service_marker(k)) {
        snprintf(m->marker, sizeof(m->marker), "%s", k);
        continue;
      }
      m->domains++;
      if (!strncmp(k, "*.", 2))
        m->wildcards++;
      for (size_t i = 0; i < json_object_array_length(v); i++)
        m_flag(ips, json_object_get_string(json_object_array_get_idx(v, i)),
               true);
    }
  }
  m->ips = json_object_object_length(ips);
  json_object_put(ips);
  json_object_put(table);
  m->view_inode = st.st_ino;
  m->view_size = st.st_size;
  m->view_time = st.st_mtime;
}
/* A saved edit and the rules currently applied to DNS can differ. The
 * applied snapshot is replaced atomically, including after a rollback. */
static void applied_hosts_status(struct manager *m, J *out) {
  char path[4096];
  struct stat st;
  m_path(m, path, "active-config.json");
  if (stat(path, &st)) {
    m->applied_hosts_inode = 0;
    return;
  }
  if (m->applied_hosts_inode != st.st_ino ||
      m->applied_hosts_ctime.tv_sec != st.st_ctim.tv_sec ||
      m->applied_hosts_ctime.tv_nsec != st.st_ctim.tv_nsec) {
    J *applied = m_json_file(path);
    if (!json_object_is_type(applied, json_type_object)) {
      if (applied) json_object_put(applied);
      return;
    }
    m->applied_hosts_mode = !m_get(applied, "hosts_enabled") || m_bool(applied, "hosts_enabled");
    json_object_put(applied);
    m->applied_hosts_inode = st.st_ino;
    m->applied_hosts_ctime = st.st_ctim;
  }
  m_flag(out, "applied_hosts_enabled", m->applied_hosts_mode);
}
static J *status(struct manager *m, bool summary) {
  if (!m->recovery_read_only) refresh_counts(m);
  J *v = json_object_new_object();
  m_text(v, "version", SMARTDNS_VERSION);
  m_text(v, "engine_version", SMARTDNS_VERSION);
  m_text(v, "manager", "работает");
  m_text(v, "platform", m->platform);
#if defined(__aarch64__)
  m_text(v, "architecture", "arm64");
#elif defined(__arm__)
  m_text(v, "architecture", "armv7");
#elif defined(__mips__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
  m_text(v, "architecture", "mipsle");
#elif defined(__mips__)
  m_text(v, "architecture", "mips");
#else
  m_text(v, "architecture", "amd64");
#endif
  J *state = json_object_new_object();
  J *snapshot = summary ? json_object_get(m->state) : m_state_snapshot(m);
  if (!snapshot) {
    json_object_put(v);
    json_object_put(state);
    m_error(m, "Не удалось прочитать состояние панели");
    return NULL;
  }
  json_object_object_foreach(snapshot, key, value) {
    if (summary && strcmp(key, "applied") && strcmp(key, "pending") &&
        strcmp(key, "last_error"))
      continue;
    /* Only the per-source response gets a computed next check. */
    m_add(state, key, !strcmp(key, "sources") ? m_copy(value) : json_object_get(value));
  }
  json_object_put(snapshot);
  if (m->recovery_read_only) {
    m_flag(v, "read_only", true);
    m_text(state, "last_error", "Не удалось прочитать transaction.json. Доступен только просмотр.");
  }
  m_add(v, "state", state);
  m_num(v, "domains", m->domains);
  m_num(v, "wildcards", m->wildcards);
  m_num(v, "ips", m->ips);
  m_num(v, "sources", json_object_array_length(m_get(m->config, "sources")));
  m_flag(v, "auto_update", m_bool(m->config, "auto_update"));
  time_t next = 0;
  J *sources = m_get(m->config, "sources");
  for (size_t i = 0; i < json_object_array_length(sources); i++) {
    J *s = json_object_array_get_idx(sources, i);
    if (!m_bool(s, "enabled"))
      continue;
    const char *id = m_str(s, "id");
    J *source_state = m_get(m_get(m->state, "sources"), id);
    time_t due = m_next_source_check(m->config, s, source_state);
    if (source_state && !summary)
      json_timestamp(m_get(m_get(state, "sources"), id), "next", due);
    if (due && (!next || due < next))
      next = due;
  }
  json_timestamp(v, "next_update", next);
  J *profile = m_profile(m);
  if (profile) {
    m_text(v, "dns_profile", m_str(profile, "mode"));
    if (!strcmp(m_str(profile, "mode"), "gateway")) {
      J *a = json_object_new_array();
      json_object_array_add(a,
                            json_object_new_string(m_str(profile, "endpoint")));
      m_add(v, "upstreams", a);
    } else
      m_add(v, "upstreams", m_copy(m_get(profile, "upstreams")));
    json_object_put(profile);
  }
  m_text(v, "dns_address", m->address);
  json_object_object_add(v, "applied_hosts_enabled", NULL);
  applied_hosts_status(m, v);
  m_priority_status(v);
  bool running = m_running(m);
  m_flag(v, "dns_running", running);
  uint8_t *wire = malloc(DNS_MAX_PACKET);
  size_t n = 0;
  bool ok = running && wire && *m->marker &&
            !m_dns(m->address, m->marker, 1, false, wire, &n) &&
            dns_u16(wire + 6) > 0;
  free(wire);
  m_flag(v, "dns_ok", ok);
  return v;
}
/* Compare only visible rows. Source data may have changed since the last apply. */
static void record_state(J *row, const struct preview *draft, J *cfg, J *active,
                         J *applied_ips, const char *domain) {
  J *disabled = m_get(cfg, "disabled");
  bool switched_off = m_contains(disabled, domain);
  const char *exception = m_matching_rule(m_get(cfg, "exclusions"), domain);
  const char *inherited = m_matching_rule(disabled, domain);
  const char *blocked = m_matching_rule(draft->exclusions, domain);
  J *ips = blocked ? NULL : m_get(draft->entries, domain);
  bool hosts_on = !m_get(cfg, "hosts_enabled") || m_bool(cfg, "hosts_enabled");
  bool active_on = !m_get(active, "hosts_enabled") || m_bool(active, "hosts_enabled");
  const char *old_exception = m_matching_rule(m_get(active, "exclusions"), domain);
  bool pending = !active || !applied_ips || hosts_on != active_on ||
      !json_object_equal(ips, m_get(applied_ips, domain)) ||
      !json_object_equal(m_get(m_get(active, "manual"), domain), m_get(m_get(cfg, "manual"), domain)) ||
      strcmp(m_str(m_get(active, "rule_groups"), domain), m_str(m_get(cfg, "rule_groups"), domain)) ||
      switched_off != m_contains(m_get(active, "disabled"), domain) ||
      strcmp(exception ? exception : "", old_exception ? old_exception : "");
  m_flag(row, "enabled", !switched_off);
  m_flag(row, "pending", pending);
  m_flag(row, "hosts_enabled", hosts_on);
  if (exception) m_text(row, "exclusion", exception);
  if (!switched_off && inherited) m_text(row, "disabled_by", inherited);
  if (blocked && !exception && !inherited) m_flag(row, "group_disabled", true);
}
static J *records(struct manager *m, const char *target) {
  struct preview p;
  if (m_record_list(m, &p))
    return NULL;
  char q[256], source[64], filter[128], group[128], offset_text[32],
      limit_text[32];
  m_query_parameter(target, "q", q, sizeof(q));
  m_query_parameter(target, "source", source, sizeof(source));
  m_query_parameter(target, "state", filter, sizeof(filter));
  m_query_parameter(target, "group", group, sizeof(group));
  m_query_parameter(target, "offset", offset_text, sizeof(offset_text));
  m_query_parameter(target, "limit", limit_text, sizeof(limit_text));
  int offset = atoi(offset_text), limit = atoi(limit_text);
  if (offset < 0)
    offset = 0;
  if (limit < 1 || limit > 100)
    limit = 50;
  J *v = json_object_new_object(), *rows = json_object_new_array();
  m_add(v, "rows", rows);
  size_t n;
  char **keys = m_keys(p.entries, &n);
  if (!keys) {
    m_preview_free(&p);
    json_object_put(v);
    m_error(m, "Не хватает памяти для списка доменов");
    return NULL;
  }
  char path[4096];
  m_path(m, path, "active-config.json");
  J *active = m_json_file(path);
  m_path(m, path, "active.hosts");
  size_t size = 0;
  char *text = m_read(path, 64 << 20, &size);
  J *applied_ips = text ? m_parse_hosts(m, text, size, true, NULL, NULL) : NULL;
  free(text);
  int total = 0;
  for (size_t i = 0; i < n; i++) {
    const char *domain = keys[i], *owner = m_str(p.owners, domain),
               *assigned = m_str(p.assignments, domain);
    if (*q && !strstr(domain, q))
      continue;
    if (*source && strcmp(source, owner))
      continue;
    if (*group && ((!strcmp(group, "ungrouped") && *assigned) ||
                   (strcmp(group, "ungrouped") && strcmp(group, assigned))))
      continue;
    J *diagnostic = m_get(m_get(m->state, "diagnostics"), domain),
      *checks = m_get(diagnostic, "checks");
    const char *state = "Не проверено";
    if (checks && json_object_array_length(checks))
      state = m_str(json_object_array_get_idx(
                        checks, json_object_array_length(checks) - 1),
                    "status");
    if (*filter && strcmp(filter, state))
      continue;
    if (total++ < offset || json_object_array_length(rows) >= (size_t)limit)
      continue;
    J *row = json_object_new_object();
    m_text(row, "domain", domain);
    m_text(row, "source", owner);
    m_text(row, "type", !strncmp(domain, "*.", 2) ? "wildcard" : "точная");
    m_text(row, "status", state);
    record_state(row, &p, m->config, active, applied_ips, domain);
    m_text(row, "group", assigned);
    const char *name = "";
    for (size_t g = 0; g < json_object_array_length(p.groups); g++) {
      J *meta = json_object_array_get_idx(p.groups, g);
      if (!strcmp(m_str(meta, "id"), assigned))
        name = m_str(meta, "name");
    }
    m_text(row, "group_name", name);
    m_add(row, "ips", m_copy(m_get(p.entries, domain)));
    m_add(row, "conflicts", m_copy(m_get(p.conflicts, domain)));
    m_add(row, "last_check", m_copy(diagnostic));
    json_object_array_add(rows, row);
  }
  free(keys);
  if (active) json_object_put(active);
  if (applied_ips) json_object_put(applied_ips);
  m_num(v, "total", total);
  m_num(v, "offset", offset);
  m_num(v, "limit", limit);
  m_add(v, "imported_groups", m_copy(p.groups));
  m_preview_free(&p);
  return v;
}
/* Compare saved groups with the last verified snapshot only when opening Groups. */
static J *group_changes(struct manager *m) {
  char file[4096];
  m_path(m, file, "active-config.json");
  J *active = m_json_file(file), *result = json_object_new_object();
  J *changed = json_object_new_object();
  m_add(result, "changed", changed);
  m_flag(result, "known", active != NULL);
  J *active_profiles=json_object_new_object();
  m_add(result,"active_profiles",active_profiles);
  if (!active) return result;
  J *profiles=m_get(active,"dns_profiles");
  for (size_t i=0;profiles && i<json_object_array_length(profiles);i++) {
    J *p=json_object_array_get_idx(profiles,i);
    m_flag(active_profiles,m_str(p,"id"),!m_get(p,"enabled") || m_bool(p,"enabled"));
  }
  m_flag(result, "hosts_enabled", !m_get(active, "hosts_enabled") || m_bool(active, "hosts_enabled"));
  J *old_groups = m_get(active, "groups"), *groups = m_get(m->config, "groups");
  for (size_t i = 0; groups && i < json_object_array_length(groups); i++) {
    J *group = json_object_array_get_idx(groups, i), *old = NULL;
    const char *id = m_str(group, "id");
    for (size_t j = 0; old_groups && j < json_object_array_length(old_groups); j++) {
      J *item = json_object_array_get_idx(old_groups, j);
      if (!strcmp(m_str(item, "id"), id)) { old = item; break; }
    }
    const char *ref = m_str(group, "dns_profile_id");
    if (!old || !json_object_equal(group, old) ||
        (*ref && !json_object_equal(m_named_profile(active,ref),m_named_profile(m->config,ref))))
      m_flag(changed, id, true);
  }
  J *old_rules = m_get(active, "rule_groups"), *rules = m_get(m->config, "rule_groups");
  for (unsigned pass = 0; pass < 2; pass++) {
    J *left = pass ? rules : old_rules, *right = pass ? old_rules : rules;
    if (!left) continue;
    json_object_object_foreach(left, domain, value) {
      const char *id = json_object_get_string(value);
      if (strcmp(id, m_str(right, domain))) m_flag(changed, id, true);
    }
  }
  json_object_put(active);
  return result;
}

static int import_file(struct manager *m, const char *id, const char *data,
                       size_t n) {
  if (!m_id(id) || n > 8 << 20)
    return m_error(m, "Неверный ID или файл больше 8 МиБ");
  J *table =
      m_parse_hosts(m, data, n, m_bool(m->config, "allow_special"), NULL, NULL);
  if (!table)
    return -1;
  bool empty = !json_object_object_length(table);
  json_object_put(table);
  if (empty)
    return m_error(m, "HOSTS не содержит рабочих записей");
  char rel[128], path[4096];
  snprintf(rel, sizeof(rel), "imports/%s.hosts", id);
  m_path(m, path, rel);
  return m_write(path, data, n) ? m_error(m, "Не удалось сохранить импорт") : 0;
}
/* Commit the config last. A failed state write must not leave a rejected
 * edit in config.json or in the running manager. */
static int save_edit(struct manager *m, J *next) {
  char path[4096];
  m_path(m, path, "config.json");
  J *pending = NULL;
  if (*m_str(m->state, "pending")) {
    pending = json_object_get(m_get(m->state, "pending"));
    m_text(m->state, "pending", "");
    if (m_save(m)) {
      m_add(m->state, "pending", pending);
      return -1;
    }
  }
  if (m_json_save(path, next)) {
    if (pending) {
      m_add(m->state, "pending", pending);
      if (m_save(m))
        return m_error(m, "Не удалось записать настройки и восстановить состояние");
    }
    return m_error(m, "Не удалось записать настройки");
  }
  if (pending) json_object_put(pending);
  json_object_put(m->config);
  m->config = json_object_get(next);
  return 0;
}

static J *import_manual_hosts(struct manager *m, J *request) {
  J *content = m_get(request, "content");
  if (!json_object_is_type(content, json_type_string)) {
    m_error(m, "Ожидается текст HOSTS");
    return NULL;
  }
  const char *text = json_object_get_string(content);
  size_t size = (size_t)json_object_get_string_len(content);
  J *draft = NULL, *result = m_manual_import(m, text, size, &draft);
  if (!result) return NULL;

  /* Confirm against the same settings, source snapshots and pasted text. */
  const char *config = json_object_to_json_string_ext(m->config, JSON_C_TO_STRING_PLAIN);
  const char *sources = json_object_to_json_string_ext(m_get(m->state, "sources"), JSON_C_TO_STRING_PLAIN);
  char hashes[3][65], confirmation[65];
  m_hash(config, strlen(config), hashes[0]);
  m_hash(sources, strlen(sources), hashes[1]);
  m_hash(text, size, hashes[2]);
  m_hash(hashes, sizeof(hashes), confirmation);
  if (strcmp(m_str(request, "confirmation"), confirmation)) {
    m_text(result, "confirmation", confirmation);
  } else if (!json_object_equal(m->config, draft) && save_edit(m, draft)) {
    json_object_put(result);
    result = NULL;
  } else {
    m_flag(result, "saved", true);
  }
  json_object_put(draft);
  return result;
}

static J *import_source(struct manager *m, J *request) {
  J *source = m_get(request, "source");
  const char *id = m_str(source, "id"), *body = m_str(request, "content");
  if (!m_id(id)) { m_error(m, "Неверный ID источника"); return NULL; }
  char url[64], rel[96], path[4096];
  snprintf(url, sizeof(url), "local:%s", id);
  J *next = m_copy(m->config), *sources = m_get(next, "sources");
  if (!sources) { if (next) json_object_put(next); return NULL; }
  for (size_t i = 0; i < json_object_array_length(sources); i++) {
    J *entry = json_object_array_get_idx(sources, i);
    if (!strcmp(m_str(entry, "id"), id) || !strcmp(m_str(entry, "url"), url)) {
      m_error(m, "ID или файл уже используется другим источником");
      goto fail;
    }
  }
  m_text(source, "url", url);
  json_object_array_add(sources, json_object_get(source));
  if (m_validate(m, next)) goto fail;
  snprintf(rel, sizeof(rel), "imports/%s.hosts", id);
  m_path(m, path, rel);
  bool exists = access(path, F_OK) == 0;
  if (exists) {
    size_t size;
    char *prior = m_read(path, 8 << 20, &size);
    bool same = prior && size == strlen(body) && !memcmp(prior, body, size);
    free(prior);
    if (!same) { m_error(m, "Файл с этим ID уже существует. Выберите другой ID"); goto fail; }
  }
  /* The first refresh also writes source metadata and pending selections.
   * Keep the pre-import state in this short-lived RPC task until it succeeds. */
  J *old_state = m_copy(m->state);
  if (!old_state) {
    m_error(m, "Не хватает памяти для импорта");
    goto fail;
  }
  J *old_config = json_object_get(m->config);
  if ((!exists && import_file(m, id, body, strlen(body))) || save_edit(m, next)) {
    json_object_put(old_state);
    json_object_put(old_config);
    if (!exists) unlink(path);
    goto fail;
  }
  json_object_put(next);
  if (m_update(m, false, id, false)) {
    char config_path[4096];
    m_path(m, config_path, "config.json");
    if (m_json_save(config_path, old_config)) {
      json_object_put(old_state);
      json_object_put(old_config);
      m_error(m, "Не удалось загрузить источник и отменить его добавление");
      return NULL;
    }
    json_object_put(m->config);
    m->config = old_config;
    m_replace_state(m, old_state);
    if (!exists) unlink(path);
    if (m_save(m)) m_error(m, "Источник удалён, но не удалось восстановить состояние");
    return NULL;
  }
  json_object_put(old_state);
  json_object_put(old_config);
  return json_object_new_string("Источник добавлен");
fail:
  json_object_put(next);
  return NULL;
}

static J *engine_action(struct manager *m, J *a) {
  const char *command = m_str(a, "command"), *argument = m_str(a, "argument");
  if (!strcmp(command, "verify")) {
    if (m_verify(m, NULL))
      return NULL;
    return json_object_new_string("DNS и активный HOSTS проверены");
  }
  if (!strcmp(command, "start") || !strcmp(command, "stop") ||
      !strcmp(command, "restart")) {
    if (m_service(m, command))
      return NULL;
    return json_object_new_string("Готово");
  }
  if (!strcmp(command, "hosts-reload")) {
    if (m_reload(m))
      return NULL;
    return json_object_new_string("HOSTS перечитан и проверен");
  }
  if (!strcmp(command, "version"))
    return json_object_new_string("SmartDNS Manager " SMARTDNS_VERSION " C11");
  if (!strcmp(command, "hosts-export"))
    return json_object_new_string_len((const char *)smartdns_builtin_hosts,
                                      (int)smartdns_builtin_hosts_size);
  J *profile = m_profile(m);
  if (!profile)
    return NULL;
  if (!strcmp(command, "list") || !strcmp(command, "status") ||
      !strcmp(command, "hosts-status") || !strcmp(command, "hosts-check")) {
    struct buffer out = {0};
    if (!strcmp(command, "list")) {
      const char *names[] = {"upstreams", "fallbacks"};
      for (unsigned i = 0; i < 2; i++) {
        J *list = m_get(profile, names[i]);
        for (size_t k = 0; k < json_object_array_length(list); k++)
          m_printf(&out, "%s %s\n", i ? "Резерв" : "Основной",
                   json_object_get_string(json_object_array_get_idx(list, k)));
      }
    } else
      m_printf(&out, "DNS: %s\nПрофиль: %s\n",
               m_running(m) ? "работает" : "остановлен",
               m_str(profile, "mode"));
    J *v = json_object_new_string(out.data ? out.data : "");
    free(out.data);
    json_object_put(profile);
    return v;
  }
  if (!strcmp(command, "test")) {
    struct upstream u;
    if (upstream_init(&u, argument)) {
      json_object_put(profile);
      m_error(m, "Неверный DNS URL");
      return NULL;
    }
    const char *ips[] = {"1.1.1.1", "8.8.8.8", "77.88.8.8"};
    struct bootstrap_servers boot = {ips, 3};
    uint8_t q[512], *answer = malloc(DNS_MAX_PACKET);
    size_t qn = dns_make_question(q, "example.com", 1, 0), an = 0;
    int r = answer ? upstream_exchange(&u, &boot, NULL, q, qn, answer, &an,
                                       dns_now_ms() + 5000)
                   : -1;
    free(answer);
    upstream_free(&u);
    json_object_put(profile);
    if (r) {
      char detail[512];
      m_error(m,"%s",u.health.tls_error.stage ? tls_failure_text(&u.health.tls_error,detail,sizeof(detail)) :
              u.health.timed_out ? "Тайм-аут DNS" : "DNS-сервер не ответил");
      return NULL;
    }
    return json_object_new_string("DNS-сервер ответил; TLS проверен");
  }
  if (!strcmp(command, "add") || !strcmp(command, "fallback") ||
      !strcmp(command, "remove")) {
    struct upstream u;
    if (upstream_init(&u, argument)) {
      json_object_put(profile);
      m_error(m, "Неверный DNS URL");
      return NULL;
    }
    upstream_free(&u);
    if (!strcmp(command, "remove")) {
      const char *fields[] = {"upstreams", "fallbacks"};
      for (unsigned i = 0; i < 2; i++) {
        J *old = m_get(profile, fields[i]), *next = json_object_new_array();
        for (size_t k = 0; k < json_object_array_length(old); k++) {
          J *v = json_object_array_get_idx(old, k);
          if (strcmp(json_object_get_string(v), argument))
            json_object_array_add(next, json_object_get(v));
        }
        m_add(profile, fields[i], next);
      }
    } else {
      J *list = m_get(profile,
                      !strcmp(command, "fallback") ? "fallbacks" : "upstreams");
      if (!m_contains(list, argument))
        json_object_array_add(list, json_object_new_string(argument));
    }
    int r = m_set_profile(m, profile);
    json_object_put(profile);
    return r ? NULL
             : json_object_new_string("DNS-серверы сохранены и проверены");
  }
  json_object_put(profile);
  m_error(m, "Команда не разрешена");
  return NULL;
}
/* The preview and commit run under the normal manager operation lock. Only
 * the HOSTS flag comes from the browser; other drafts stay server-owned. */
static J *set_hosts_mode(struct manager *m, J *request) {
  if (!json_object_is_type(m_get(request,"enabled"),json_type_boolean)) {
    m_error(m,"Ожидается переключатель HOSTS");
    return NULL;
  }
  char path[4096];
  m_path(m,path,"active-config.json");
  J *active=m_json_file(path);
  if (!json_object_is_type(active,json_type_object)) {
    json_object_put(active);
    m_error(m,"Не удалось определить действующий режим HOSTS");
    return NULL;
  }
  J *saved=m->config, *draft=m_copy(saved), *reply=NULL;
  if (!draft) { json_object_put(active); return NULL; }
  bool enabled=m_bool(request,"enabled");
  /* Compare other drafts with the mode held at its applied value. */
  J *flag=m_get(active,"hosts_enabled");
  if (flag) m_add(draft,"hosts_enabled",json_object_get(flag));
  else json_object_object_del(draft,"hosts_enabled");
  bool other=m_rule_config_changed(active,draft,false);
  json_object_put(active);
  struct preview p;
  m->config=draft;
  if (!other) {
    if (m_preview(m,&p)) goto done;
    other=m_bool(p.diff,"pending_rules");
    m_preview_free(&p);
  }
  m_flag(draft,"hosts_enabled",enabled);
  if (m_preview(m,&p)) goto done;
  bool guarded=m_bool(draft,"guard_changes") && m_bool(p.diff,"suspicious");
  const char *confirmation=m_str(request,"confirmation");
  if (other || guarded || *confirmation) {
    /* Metadata-only changes can leave the generated HOSTS hash unchanged. */
    const char *json=json_object_to_json_string_ext(draft,JSON_C_TO_STRING_PLAIN);
    char conf_hash[65], token[132];
    m_hash(json,strlen(json),conf_hash);
    snprintf(token,sizeof(token),"%s.%s",p.hash,conf_hash);
    if (strcmp(confirmation,token)) {
      reply=m_preview_json(&p);
      m_text(reply,"confirmation",token);
      m_flag(reply,"other_changes",other);
      m_flag(reply,"guarded",guarded);
      m_preview_free(&p);
      goto done;
    }
  }
  m->config=saved;
  json_object_get(saved);
  if (!save_edit(m,draft)) {
    if (!m_apply(m,&p,*confirmation?p.hash:"")) {
      reply=json_object_new_object();
      m_flag(reply,"applied",true);
    } else if (save_edit(m,saved))
      m_error(m,"Применение не завершено. Не удалось восстановить сохранённый режим HOSTS");
  }
  json_object_put(saved);
  m_preview_free(&p);
  json_object_put(draft);
  return reply;
done:
  m->config=saved;
  json_object_put(draft);
  return reply;
}

static J *action(struct manager *m, J *a) {
  const char *name = m_str(a, "action");
  if (!strcmp(name, "import-manual-hosts")) return import_manual_hosts(m, a);
  if (!strcmp(name,"set-hosts-mode")) return set_hosts_mode(m,a);
  if (!strcmp(name, "dns-catalog-refresh")) return m_ai_catalog_status(m, true);
  if (!strcmp(name, "dns-subscription-refresh"))
    return m_dns_subscription_status(m, m_str(a, "id"), true);
  if (!strcmp(name, "preview") || !strcmp(name, "apply") || !strcmp(name, "apply-rules") ||
      !strcmp(name, "update")) {
    if (!strcmp(name, "update") &&
        m_update(m, m_bool(a, "force"), m_str(a, "id"), m_bool(a, "apply")))
      return NULL;
    struct preview p;
    if (m_preview(m, &p))
      return NULL;
    if (!strcmp(name,"preview") && !m_bool(p.diff,"pending_rules")) {
      char path[4096];
      m_path(m,path,"active-config.json");
      J *active=m_json_file(path);
      m_flag(p.diff,"pending_rules",!active || m_rule_config_changed(active,m->config,false));
      json_object_put(active);
    }
    if (!strcmp(name, "apply-rules") &&
        !(m_bool(m->config, "guard_changes") && m_bool(p.diff, "suspicious"))) {
      int result = m_apply(m, &p, "");
      m_preview_free(&p);
      if (result) return NULL;
      J *reply = json_object_new_object();
      m_flag(reply, "applied", true);
      return reply;
    }
    if (!strcmp(name, "apply") && m_apply(m, &p, m_str(a, "hash"))) {
      m_preview_free(&p);
      return NULL;
    }
    J *v = m_preview_json(&p);
    m_preview_free(&p);
    return v;
  }
  if (!strcmp(name, "engine"))
    return engine_action(m, a);
  if (!strcmp(name, "diagnose"))
    return m_diagnose(m, m_str(a, "domain"), m_str(a, "public"));
  if (!strcmp(name, "backup")) {
    J *s = m_snapshot(m);
    if (s && m_backup(m, s)) {
      json_object_put(s);
      return NULL;
    }
    return s;
  }
  if (!strcmp(name, "restore") || !strcmp(name, "restore-upload")) {
    J *s = NULL;
    if (!strcmp(name, "restore")) {
      const char *id = m_str(a, "id");
      if (!m_id(id)) {
        m_error(m, "Неверный ID копии");
        return NULL;
      }
      char rel[128], path[4096];
      snprintf(rel, sizeof(rel), "backups/%s.json", id);
      m_path(m, path, rel);
      s = m_json_file(path);
    } else
      s = m_copy(m_get(a, "snapshot"));
    if (!s) {
      m_error(m, "Резервная копия не найдена");
      return NULL;
    }
    int result = m_restore(m, s, true);
    json_object_put(s);
    return result ? NULL
                  : json_object_new_string("Копия восстановлена и проверена");
  }
  if (!strcmp(name, "import-source")) return import_source(m, a);
  if (!strcmp(name, "import")) {
    const char *data = m_str(a, "content");
    return import_file(m, m_str(a, "id"), data, strlen(data))
               ? NULL
               : json_object_new_string("Файл сохранён");
  }
  if (!strcmp(name, "select-ips"))
    return m_select_ips(m)
               ? NULL
               : json_object_new_string("Альтернативные IP проверены");
  if (!strcmp(name, "reset") || !strcmp(name, "builtin")) {
    J *c = !strcmp(name, "reset") ? m_default() : m_copy(m->config);
    if (!strcmp(name, "reset")) {
      const char *keep[] = {"manual", "exclusions",    "disabled",
                            "pinned", "allow_special", "listen"};
      for (size_t i = 0; i < 6; i++)
        m_add(c, keep[i], m_copy(m_get(m->config, keep[i])));
    } else {
      if (import_file(m, "builtin", (const char *)smartdns_builtin_hosts,
                      smartdns_builtin_hosts_size)) {
        json_object_put(c);
        return NULL;
      }
      J *sources = m_get(c, "sources");
      bool found = false;
      for (size_t i = 0; i < json_object_array_length(sources); i++) {
        J *s = json_object_array_get_idx(sources, i);
        bool builtin = !strcmp(m_str(s, "id"), "builtin");
        m_flag(s, "enabled", builtin);
        if (builtin)
          found = true;
      }
      if (!found) {
        J *s = json_object_new_object();
        m_text(s, "id", "builtin");
        m_text(s, "name", "Встроенный DNS-список");
        m_text(s, "description", "Начальный набор DNS-записей");
        m_text(s, "url", "local:builtin");
        m_text(s, "format", "hosts");
        m_flag(s, "enabled", true);
        m_num(s, "priority", 10);
        m_num(s, "interval_minutes", 1440);
        json_object_array_add(sources, s);
      }
    }
    char path[4096];
    m_path(m, path, "config.json");
    if (m_validate(m, c) || m_json_save(path, c)) {
      json_object_put(c);
      return NULL;
    }
    json_object_put(m->config);
    m->config = c;
    if (!strcmp(name, "builtin") && m_update(m, true, "builtin", false))
      return NULL;
    return json_object_new_string("Настройки подготовлены");
  }
  m_error(m, "Неизвестное действие");
  return NULL;
}
static int tar_file(struct buffer *tar, const char *name, const char *data,
                    size_t size) {
  char header[512] = {0};
  snprintf(header, 100, "%s", name);
  snprintf(header + 100, 8, "%07o", 0600);
  snprintf(header + 108, 8, "%07o", 0);
  snprintf(header + 116, 8, "%07o", 0);
  snprintf(header + 124, 12, "%011llo", (unsigned long long)size);
  snprintf(header + 136, 12, "%011o", 0);
  memset(header + 148, ' ', 8);
  header[156] = '0';
  memcpy(header + 257, "ustar", 5);
  memcpy(header + 263, "00", 2);
  unsigned sum = 0;
  for (unsigned i = 0; i < 512; i++)
    sum += (unsigned char)header[i];
  snprintf(header + 148, 8, "%06o", sum);
  header[154] = 0;
  header[155] = ' ';
  if (m_buffer(tar, header, 512) || m_buffer(tar, data, size))
    return -1;
  char zero[512] = {0};
  return m_buffer(tar, zero, (512 - size % 512) % 512);
}
static int gzip_store(struct buffer *out, const char *data, size_t n) {
  const unsigned char header[] = {31, 139, 8, 0, 0, 0, 0, 0, 0, 255};
  if (m_buffer(out, header, sizeof(header)))
    return -1;
  uint32_t crc = 0xffffffffU;
  for (size_t i = 0; i < n; i++) {
    crc ^= (unsigned char)data[i];
    for (unsigned k = 0; k < 8; k++)
      crc = (crc >> 1) ^ (0xedb88320U & (0U - (crc & 1)));
  }
  size_t offset = 0;
  do {
    size_t size = n - offset;
    if (size > 65535)
      size = 65535;
    unsigned char block[5] = {(unsigned char)(offset + size == n),
                              (unsigned char)size, (unsigned char)(size >> 8),
                              (unsigned char)~size,
                              (unsigned char)(~size >> 8)};
    if (m_buffer(out, block, 5) || m_buffer(out, data + offset, size))
      return -1;
    offset += size;
  } while (offset < n);
  unsigned char tail[8];
  crc = ~crc;
  for (unsigned k = 0; k < 4; k++) {
    tail[k] = (unsigned char)(crc >> (8 * k));
    tail[4 + k] = (unsigned char)((uint32_t)n >> (8 * k));
  }
  return m_buffer(out, tail, 8);
}
static int export_data(struct manager *m, const char *target,
                       struct response *r) {
  char kind[32], id[64], path[4096];
  m_query_parameter(target, "kind", kind, sizeof(kind));
  m_query_parameter(target, "id", id, sizeof(id));
  r->type = "application/octet-stream";
  r->filename = "smartdns-export.json";
  if (!strcmp(kind, "journal")) {
    r->type = "application/json; charset=utf-8";
    r->filename = "smartdns-journal.json";
    return m_ipc_raw(m, "GET", "/journal", NULL, &r->body);
  }
  if (!strcmp(kind, "config")) {
    const char *s =
        json_object_to_json_string_ext(m->config, JSON_C_TO_STRING_PRETTY);
    return m_buffer(&r->body, s, strlen(s));
  }
  if (!strcmp(kind, "hosts")) {
    m_path(m, path, "active.hosts");
    r->filename = "active.hosts";
  } else if (!strcmp(kind, "backup")) {
    if (!m_id(id))
      return m_error(m, "Неверный ID копии");
    char rel[128];
    snprintf(rel, sizeof(rel), "backups/%s.json", id);
    m_path(m, path, rel);
    r->filename = "smartdns-backup.json";
  } else if (!strcmp(kind, "source")) {
    if (!m_id(id))
      return m_error(m, "Неверный ID источника");
    const char *hash = m_str(m_get(m_get(m->state, "sources"), id), "sha256");
    if (strlen(hash) != 64 || strspn(hash, "0123456789abcdef") != 64)
      return m_error(m, "Источник ещё не загружен");
    char rel[96];
    snprintf(rel, sizeof(rel), "cache/%s.hosts", hash);
    m_path(m, path, rel);
    r->filename = "source.hosts";
  } else if (!strcmp(kind, "archive")) {
    J *snapshot = m_snapshot(m);
    if (!snapshot || m_backup(m, snapshot)) {
      if (snapshot)
        json_object_put(snapshot);
      return -1;
    }
    struct buffer tar = {0};
    const char *s =
        json_object_to_json_string_ext(snapshot, JSON_C_TO_STRING_PLAIN);
    int result = tar_file(&tar, "snapshot.json", s, strlen(s));
    s = json_object_to_json_string_ext(m_get(snapshot, "config"),
                                       JSON_C_TO_STRING_PRETTY);
    result = result || tar_file(&tar, "config.json", s, strlen(s));
    m_path(m, path, "active.hosts");
    size_t n;
    char *data = m_read(path, 24 << 20, &n);
    if (data) {
      result = result || tar_file(&tar, "active.hosts", data, n);
      free(data);
    } else
      result = -1;
    char zeros[1024] = {0};
    result = result || m_buffer(&tar, zeros, sizeof(zeros));
    if (!result)
      result = gzip_store(&r->body, tar.data, tar.size);
    free(tar.data);
    json_object_put(snapshot);
    r->type = "application/gzip";
    r->filename = "smartdns-backup.tar.gz";
    return result;
  } else
    return m_error(m, "Неизвестный вид экспорта");
  size_t n;
  char *data = m_read(path, 32 << 20, &n);
  if (!data)
    return m_error(m, "Файл экспорта не найден");
  r->body = (struct buffer){data, n, n + 1};
  return 0;
}
static bool isolation_socket_supported(void) {
#ifdef SO_MARK
  int fd=socket(AF_INET,SOCK_DGRAM,0);
  if (fd<0) return false;
  const unsigned bit=SDM_ISOLATION_BIT;
  bool ok=!setsockopt(fd,SOL_SOCKET,SO_MARK,&bit,sizeof(bit));
  close(fd);
  return ok;
#else
  return false;
#endif
}

static void isolation_status(struct manager *m,J *data) {
  bool wrt=!strcmp(m->platform,"OpenWrt");
  char *args[]={m->init,wrt?"isolation":"isolation-details",wrt?"details":NULL,NULL};
  struct buffer output={0};
  int rc=m_exec_stdout(m->init,args,&output,8);
  char ipv4[32],ipv6[32];
  if (!rc && output.size) {
    char *families=strchr(output.data,'\n');
    char backend[32]={0};
    if (families && sscanf(families+1,"%31s %31s %31s",ipv4,ipv6,backend)>=2) {
      if (!strcmp(backend,"nft") || !strcmp(backend,"iptables"))
        m_text(data,"isolation_backend",!strcmp(backend,"nft")?"nftables":"iptables");
      m_text(data,"isolation_ipv4",ipv4);
      m_text(data,"isolation_ipv6",ipv6);
      for (int i=0;i<2;i++) {
        unsigned mark=dns_isolation_mark(i!=0);
        if (!mark) continue;
        char value[12];
        snprintf(value,sizeof(value),"0x%08x",mark);
        m_text(data,i?"isolation_mark_ipv6":"isolation_mark_ipv4",value);
      }
    }
    output.data[strcspn(output.data,"\r\n")]=0;
  }
  const char *state=rc || !output.size ? "unknown" : output.data;
  if (strcmp(state,"absent") && strcmp(state,"nft") && !isolation_socket_supported())
    state="socket";
  const char *wanted=isolation_file(m);
  bool enabled=wanted && !access(wanted,F_OK);
  m_flag(data,"isolation_enabled",enabled);
  m_flag(data,"isolation_active",enabled && !strcmp(state,"active"));
  m_text(data,"isolation_state",state);
  free(output.data);
}

static int isolation_change(struct manager *m,bool on,J **data) {
  static pthread_mutex_t changing=PTHREAD_MUTEX_INITIALIZER;
  if (on && !isolation_socket_supported())
    return m_error(m,"Прошивка не позволяет назначить сетевую метку SO_MARK");
  if (pthread_mutex_trylock(&changing))
    return m_error(m,"Настройка изоляции уже выполняется");
  bool wrt=!strcmp(m->platform,"OpenWrt");
  char *args[]={m->init,wrt?"isolation":on?"isolation-on":"isolation-off",wrt?(on?"on":"off"):NULL,NULL};
  struct buffer output={0};
  /* opkg may wait for the feed. Keep other panel requests and DNS-AI running. */
  if (m->resident) pthread_mutex_unlock(&m->lock);
  int rc=m_exec_stdout(m->init,args,&output,on?120:12);
  if (m->resident) pthread_mutex_lock(&m->lock);
  pthread_mutex_unlock(&changing);
  const char *reason=output.size?output.data:"";
  int failed=0;
  if (output.size) output.data[strcspn(output.data,"\r\n")]=0;
  if (rc && wrt && !strcmp(reason,"feed"))
    failed=m_error(m,"Не удалось обновить списки пакетов OpenWrt. Проверьте доступ к репозиторию.");
  else if (rc && wrt && !strncmp(reason,"no_pm:",6))
    failed=m_error(m,"Не найден штатный apk или opkg. Нужны пакеты OpenWrt — %s",reason+6);
  else if (rc && wrt && !strncmp(reason,"install:",8))
    failed=m_error(m,"Не удалось установить или проверить пакеты OpenWrt — %s",reason+8);
  else if (rc && !strcmp(reason,"feed"))
    failed=m_error(m,"Не удалось обновить списки пакетов Entware. Проверьте доступ к репозиторию.");
  else if (rc && (!strncmp(reason,"install:",8) || !strncmp(reason,"missing:",8)))
    failed=m_error(m,"После установки недоступны компоненты Entware — %s",reason+8);
  else if (rc && !strncmp(reason,"opkg:",5))
    failed=m_error(m,"Для установки %s требуется opkg",reason+5);
  else if (rc && !strcmp(reason,"absent"))
    failed=m_error(m,"D2K не установлен");
  else if (rc && !on)
    failed=m_error(m,"Не удалось подтвердить очистку правил изоляции SmartDNS. Повторите отключение позже.");
  else if (rc && !strcmp(reason,"rules"))
    failed=m_error(m,"Не удалось добавить правила. Проверьте поддержку conntrack, connmark, addrtype и comment в прошивке.");
  else if ((rc && (!on || strcmp(reason,"stopped"))) ||
           (!access(isolation_file(m),F_OK))!=on)
    failed=m_error(m,"Не удалось изменить изоляцию DNS. Проверьте совместимость в настройках.");
  else {
    *data=json_object_new_object();
    m_flag(*data,"enabled",on);
    isolation_status(m,*data);
    m_flag(*data,"active",m_bool(*data,"isolation_active"));
  }
  free(output.data);
  return failed;
}

void m_route(struct manager *m, const char *method, const char *target,
             const char *body, struct response *r) {
  r->status = 200;
  m->error[0] = 0;
  if (m->resident &&
      ((!strncmp(target, "/api/action", 11) && !strcmp(method, "POST")) ||
       (!strncmp(target, "/api/dns-profile", 16) && !strcmp(method, "PUT")) ||
       (!strcmp(method, "GET") &&
        (!strncmp(target, "/api/records", 12) ||
         !strncmp(target, "/api/imported-groups", 20) ||
         !strncmp(target, "/api/export", 11) ||
         !strncmp(target, "/api/dns-catalog", 16) ||
         !strncmp(target, "/api/dns-subscriptions", 22))))) {
    if (m_remote_task(m, method, target, body, r))
      reply(m, r, NULL, true);
    return;
  }
  char path[256];
  const char *query = strchr(target, '?');
  size_t n = query ? (size_t)(query - target) : strlen(target);
  if (n >= sizeof(path)) {
    m_error(m, "Слишком длинный адрес");
    reply(m, r, NULL, true);
    return;
  }
  memcpy(path, target, n);
  path[n] = 0;
  J *data = NULL, *input = NULL;
  bool failed = false;
  if (strcmp(method, "GET")) {
    input = m_json_parse(body && *body ? body : "{}");
    if (!input || !json_object_is_type(input, json_type_object)) {
      if (input)
        json_object_put(input);
      m_error(m, "Ожидается один JSON-объект");
      reply(m, r, NULL, true);
      return;
    }
  }
  if (!strcmp(method, "GET") && !strcmp(path, "/api/status")) {
    char summary[8];
    m_query_parameter(target, "summary", summary, sizeof(summary));
    data = status(m, !strcmp(summary, "1"));
  } else if (!strcmp(method, "GET") && !strcmp(path, "/api/counts")) {
    refresh_counts(m);
    data = json_object_new_object();
    m_num(data, "domains", m->domains);
    m_num(data, "wildcards", m->wildcards);
    m_num(data, "ips", m->ips);
    m_text(data, "marker", m->marker);
  } else if (!strcmp(method, "GET") && !strcmp(path, "/api/config"))
    data = m_copy(m->config);
  else if (!strcmp(method, "GET") && !strcmp(path, "/api/ai-domains"))
    data = m_ai_domains();
  else if (!strcmp(method, "GET") && !strcmp(path, "/api/group-changes"))
    data = group_changes(m);
  else if (!strcmp(method, "GET") && !strcmp(path, "/api/ai-dns"))
    data = m_ai_status(m);
  else if (!strcmp(method, "GET") && !strcmp(path, "/api/dns-catalog"))
    data = m_ai_catalog_status(m, false);
  else if (!strcmp(method, "GET") && !strcmp(path, "/api/dns-subscriptions")) {
    char id[49];
    m_query_parameter(target, "id", id, sizeof(id));
    data = m_dns_subscription_status(m, id, false);
  } else if (!strcmp(method, "PUT") && !strcmp(path, "/api/config")) {
    if (json_object_is_type(input,json_type_object)) m_journal_preferences(input,m->config);
    failed = m_validate(m, input) || save_edit(m, input);
    data = json_object_new_object();
    m_flag(data, "saved", !failed);
  } else if (!strcmp(path, "/api/dns-isolation") && (!strcmp(method,"PUT") || !strcmp(method,"GET"))) {
    J *enabled=m_get(input,"enabled");
    bool wrt=!strcmp(m->platform,"OpenWrt");
    J *owner=m_json_file(wrt?SDM_WRT_OWNER:SDM_PRIORITY_OWNER);
    if (!isolation_file(m) || !m_bool(owner,"committed") ||
        strcmp(m_str(owner,"platform"),wrt?"openwrt":"keenetic"))
      failed=m_error(m,"Не найдена активная установка SmartDNS");
    else if (!strcmp(method,"GET")) {
      data=json_object_new_object();
      isolation_status(m,data);
    }
    else if (!json_object_is_type(enabled,json_type_boolean))
      failed=m_error(m,"Ожидается переключатель изоляции DNS");
    else failed=isolation_change(m,json_object_get_boolean(enabled),&data);
    if (owner) json_object_put(owner);
  } else if (!strcmp(path, "/api/dns-priority") &&
             (!strcmp(method,"GET") || !strcmp(method,"PUT"))) {
    bool wrt=!strcmp(m->platform,"OpenWrt");
    if (!isolation_file(m))
      failed=m_error(m,"Не найдена установка SmartDNS");
    else if (!strcmp(method,"PUT")) {
      J *enabled=m_get(input,"enabled");
      if (!json_object_is_type(enabled,json_type_boolean))
        failed=m_error(m,"Ожидается переключатель приоритета");
      else {
        char *args[]={"/proc/self/exe","priority-setting",json_object_get_boolean(enabled)?"on":"off",NULL};
        struct buffer output={0};
        if (m_exec(args[0],args,&output,300))
          failed=m_error(m,"%s",output.size?output.data:"Не удалось изменить приоритет SmartDNS");
        free(output.data);
      }
    }
    if (!failed) {
      J *owner=m_json_file(wrt?SDM_WRT_OWNER:SDM_PRIORITY_OWNER);
      if (!m_bool(owner,"committed") || strcmp(m_str(owner,"platform"),wrt?"openwrt":"keenetic"))
        failed=m_error(m,"Не удалось прочитать режим установленного менеджера");
      else {
        data=json_object_new_object();
        m_flag(data,"enabled",wrt ? !m_bool(owner,"wrt_shared") : m_bool(owner,"priority"));
        isolation_status(m,data);
        m_priority_status(data);
      }
      if (owner) json_object_put(owner);
    }
  } else if (!strcmp(method, "PUT") && !strcmp(path, "/api/update-schedule")) {
    if (!m_valid_schedule(input)) {
      failed = m_error(m, "Укажите время проверки от 00:00 до 23:59");
    } else {
      char file[4096];
      m_path(m, file, "config.json");
      J *next = m_copy(m->config);
      data = json_object_new_object();
      m_flag(data, "enabled", m_bool(input, "enabled"));
      m_num(data, "minute", m_int(input, "minute"));
      if (next)
        m_add(next, "manager_update", json_object_get(data));
      if (!next || m_json_save(file, next)) {
        json_object_put(next);
        failed = m_error(m, "Не удалось сохранить расписание");
      } else {
        json_object_put(m->config);
        m->config = next;
      }
    }
  } else if (!strcmp(method, "PUT") && !strcmp(path, "/api/panel-access")) {
    J *enabled = m_get(input, "reverse_proxy");
    if (!json_object_is_type(enabled, json_type_boolean))
      failed = m_error(m, "Ожидается переключатель доступа через прокси");
    else {
      char file[4096];
      m_path(m, file, "config.json");
      J *previous = json_object_get(m_get(m->config, "reverse_proxy"));
      bool value = json_object_get_boolean(enabled);
      m_flag(m->config, "reverse_proxy", value);
      failed = m_json_save(file, m->config);
      if (failed) {
        if (previous)
          m_add(m->config, "reverse_proxy", previous);
        else
          json_object_object_del(m->config, "reverse_proxy");
      } else {
        if (previous)
          json_object_put(previous);
        data = json_object_new_boolean(value);
      }
    }
  } else if (!strcmp(method, "GET") && !strcmp(path, "/api/upstreams")) {
    if (!m_ipc_raw(m, "GET", "/upstreams", NULL, &r->body)) {
      r->type = "application/json; charset=utf-8";
      return;
    }
  } else if (!strcmp(method, "GET") && !strcmp(path, "/api/journal-page")) {
    struct buffer address = {0};
    int rc = m_printf(&address, "/journal-page%s", query ? query : "?limit=50");
    if (!rc) rc = m_ipc_raw(m, "GET", address.data, NULL, &r->body);
    free(address.data);
    if (!rc) {
      r->type = "application/json; charset=utf-8";
      return;
    }
    failed = true;
  } else if (!strcmp(method, "GET") && !strcmp(path, "/api/runtime")) {
    struct buffer address = {0}, snapshot = {0};
    m_printf(&address, "/snapshot%s", query ? query : "?limit=10");
    int result = m_ipc_raw(m, "GET", address.data, NULL, &snapshot);
    free(address.data);
    if (!result && snapshot.size >= 2 && snapshot.data[0] == '{' &&
        snapshot.data[snapshot.size - 1] == '}') {
      data = json_object_new_object();
      J *resources = m_resources();
      m_num(data, "manager_rss_kib", m_int(resources, "rss_kib"));
      m_num(data, "manager_last_update_peak_kib",
            m_int(m->state, "last_update_peak_kib"));
      m_num(data, "manager_last_task_peak_kib",
            m_int(m->state, "last_task_peak_kib"));
      m_add(data, "manager_uptime_seconds",
            json_object_new_double((double)(dns_now_ms() - m->started) / 1000));
      m_add(data, "manager_resources", resources);
      m_add(data, "router_resources", m_router_resources());
      /* The DNS snapshot is already JSON. Parsing its history every poll keeps
         allocator pages resident in the long-lived panel process. */
      const char *metadata =
          json_object_to_json_string_ext(data, JSON_C_TO_STRING_PLAIN);
      snapshot.size--;
      if (!metadata || (snapshot.size > 1 && m_buffer(&snapshot, ",", 1)) ||
          m_buffer(&snapshot, metadata + 1, strlen(metadata) - 1)) {
        free(snapshot.data);
        json_object_put(data);
        m_error(m, "Не хватает памяти для ответа панели");
        reply(m, r, NULL, true);
        return;
      }
      r->body = snapshot;
      json_object_put(data);
      r->type = "application/json; charset=utf-8";
      if (input)
        json_object_put(input);
      return;
    }
    free(snapshot.data);
  } else if (!strcmp(method, "POST") &&
             (!strcmp(path, "/api/journal") || !strcmp(path, "/api/cache") ||
              !strcmp(path, "/api/explain"))) {
    if (!strcmp(path, "/api/explain")) {
      const char *raw = m_str(input, "domain");
      char domain[256];
      snprintf(domain, sizeof(domain), "%s", raw);
      if (strlen(raw) >= sizeof(domain) || !m_domain(domain) ||
          !strncmp(domain, "*.", 2)) {
        m_error(m, "Нужен точный домен");
        reply(m, r, NULL, true);
        if (input)
          json_object_put(input);
        return;
      }
      m_text(input, "domain", domain);
    }
    if (!strcmp(path,"/api/journal") && (m_get(input,"enabled") || m_get(input,"capacity"))) {
      J *enabled=m_get(input,"enabled"), *capacity=m_get(input,"capacity");
      if ((enabled && !json_object_is_type(enabled,json_type_boolean)) ||
          (capacity && !telemetry_valid_capacity(capacity))) {
        failed=m_error(m,"Некорректные настройки журнала");
      } else {
        J *next=m_copy(m->config);
        char file[4096];
        m_path(m,file,"config.json");
        if (!next) failed=m_error(m,"Не хватает памяти");
        else {
          if (enabled) m_add(next,"query_log_enabled",json_object_get(enabled));
          if (capacity) m_add(next,"query_log_capacity",json_object_get(capacity));
          if (m_json_save(file,next)) failed=m_error(m,"Не удалось сохранить настройки журнала");
          else {
            data=m_ipc(m,"POST","/journal",input);
            if (data) {
              json_object_put(m->config);
              m->config=json_object_get(next);
            } else if (m_json_save(file,m->config))
              failed=m_error(m,"Не удалось восстановить настройки журнала после ошибки DNS");
          }
          json_object_put(next);
        }
      }
    } else data=m_ipc(m,"POST",path+4,input);
  } else if (!strcmp(method, "GET") && !strcmp(path, "/api/records"))
    data = records(m, target);
  else if (!strcmp(method, "GET") && !strcmp(path, "/api/imported-groups")) {
    struct preview p;
    if (!m_preview(m, &p)) {
      data = m_copy(p.groups);
      m_preview_free(&p);
    }
  } else if (!strcmp(method, "GET") && !strcmp(path, "/api/dns-profile"))
    data = m_profile(m);
  else if (!strcmp(method, "PUT") && !strcmp(path, "/api/dns-profile")) {
    failed = m_set_profile(m, input);
    data = json_object_new_object();
    m_flag(data, "saved", !failed);
  } else if (!strcmp(method, "GET") && !strcmp(path, "/api/backups"))
    data = m_backups(m);
  else if (!strcmp(method, "GET") && !strcmp(path, "/api/export")) {
    failed = export_data(m, target, r);
    if (!failed) {
      if (input)
        json_object_put(input);
      return;
    }
    free(r->body.data);
    memset(&r->body, 0, sizeof(r->body));
    r->filename = NULL;
  } else if (!strcmp(method, "POST") && !strcmp(path, "/api/action"))
    data = action(m, input);
  else {
    r->status = 404;
    m_error(m, "Адрес не найден");
    failed = true;
  }
  if (!data && !failed)
    failed = true;
  if (input)
    json_object_put(input);
  reply(m, r, data, failed);
}
