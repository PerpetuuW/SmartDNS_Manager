/* SPDX-License-Identifier: MIT */
#include "manager.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <sys/stat.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
extern const unsigned char smartdns_default_config[];
extern const size_t smartdns_default_config_size;
static void add_ip(J *, const char *, const char *);
static void normalize(J *);
J *m_default(void) {
  char *s = malloc(smartdns_default_config_size + 1);
  if (!s)
    return NULL;
  memcpy(s, smartdns_default_config, smartdns_default_config_size);
  s[smartdns_default_config_size] = 0;
  J *v = json_tokener_parse(s);
  free(s);
  return v;
}
int m_interval_minutes(J *settings) {
  J *value = NULL;
  if (!settings || !json_object_is_type(settings, json_type_object))
    return 0;
  if (!json_object_object_get_ex(settings, "interval_minutes", &value)) {
    int64_t hours = m_int(settings, "interval_hours");
    return hours == 3 || hours == 6 || hours == 12 || hours == 24
               ? (int)hours * 60 : 0;
  }
  if (!json_object_is_type(value, json_type_int))
    return 0;
  switch (json_object_get_int64(value)) {
  case 10:
  case 30:
  case 60:
  case 120:
  case 180:
  case 360:
  case 720:
  case 1440:
    return json_object_get_int(value);
  default:
    return 0;
  }
}
/* Live preferences are owned by /api/journal, not by an unrelated draft. */
void m_journal_preferences(J *to, J *from) {
  m_num(to,"query_log_capacity",m_get(from,"query_log_capacity") ?
        m_int(from,"query_log_capacity") : DNS_JOURNAL_CAPACITY);
  m_flag(to,"query_log_enabled",m_bool(from,"query_log_enabled"));
}

J *m_named_profile(J *config, const char *id) {
  J *profiles = m_get(config, "dns_profiles");
  if (!*id || !json_object_is_type(profiles, json_type_array)) return NULL;
  for (size_t i = 0; i < json_object_array_length(profiles); i++) {
    J *p = json_object_array_get_idx(profiles, i);
    if (!strcmp(id, m_str(p, "id"))) return p;
  }
  return NULL;
}

static const char *const profile_lists[] = {"upstreams", "fallbacks"};
static int validate_profiles(struct manager *m, J *profiles) {
  if (json_object_array_length(profiles) > 64)
    return m_error(m, "Не более 64 DNS-профилей");
  for (size_t i = 0; i < json_object_array_length(profiles); i++) {
    J *p = json_object_array_get_idx(profiles, i);
    const char *name = m_str(p, "name"), *id = m_str(p, "id");
    const char *mode = m_str(p, "server_selection");
    if (m_get(p,"enabled") && !json_object_is_type(m_get(p,"enabled"),json_type_boolean))
      return m_error(m, "Проверьте переключатель DNS-профиля");
    if (!m_id(id) || !*name || strlen(name) > 256 || !name[strspn(name, " \r\n\t")] ||
        (strcmp(mode,"ordered") && strcmp(mode,"fastest")))
      return m_error(m, "Проверьте название и способ выбора сервера DNS-профиля");
    for (size_t j = 0; j < i; j++) {
      J *prev = json_object_array_get_idx(profiles,j);
      if (!strcmp(m_str(prev,"id"),id) || !strcmp(m_str(prev,"name"),name))
        return m_error(m, "Такой DNS-профиль уже существует");
    }
    J *seen = json_object_new_object();
    for (unsigned pool = 0; pool < 2; pool++) {
      J *list = m_get(p, profile_lists[pool]);
      if (!json_object_is_type(list,json_type_array) || json_object_array_length(list)>64 ||
          (!pool && !json_object_array_length(list))) {
        json_object_put(seen);
        return m_error(m, "Нужен основной DNS. В каждом списке допускается до 64 адресов");
      }
      for (size_t k = 0; k < json_object_array_length(list); k++) {
        J *item = json_object_array_get_idx(list,k);
        const char *url = json_object_get_string(item);
        struct upstream server;
        if (!json_object_is_type(item,json_type_string) || strpbrk(url," \r\n\t") ||
            strlen(url)!=(size_t)json_object_get_string_len(item) || upstream_init(&server,url)) {
          json_object_put(seen);
          return m_error(m, "Профиль «%s». Неверный адрес DNS, строка %zu (%s)",name,k+1,
                         pool ? "резерв" : "основные");
        }
        char key[2048];
        upstream_key(&server,key);
        upstream_free(&server);
        if (m_get(seen,key)) {
          json_object_put(seen);
          return m_error(m, "В профиле «%s» повторяется адрес DNS",name);
        }
        m_flag(seen,key,true);
      }
    }
    json_object_put(seen);
  }
  return 0;
}

bool m_valid_schedule(J *schedule) {
  return json_object_is_type(m_get(schedule, "enabled"), json_type_boolean) &&
         json_object_is_type(m_get(schedule, "minute"), json_type_int) &&
         m_int(schedule, "minute") >= 0 && m_int(schedule, "minute") < 1440;
}

int m_validate(struct manager *m, J *c) {
  if (!c || !json_object_is_type(c, json_type_object) ||
      m_int(c, "schema") != 1)
    return m_error(m, "Неподдерживаемый формат настроек");
  if (m_get(c, "manager_update") && !m_valid_schedule(m_get(c, "manager_update")))
    return m_error(m, "Некорректное расписание обновления менеджера");
  J *legacy=m_get(c,"query_log_capacity");
  if (json_object_is_type(legacy,json_type_int) && json_object_get_int64(legacy)==8192)
    m_num(c,"query_log_capacity",4096);
  J *capacity=NULL;
  if (json_object_object_get_ex(c,"query_log_capacity",&capacity) && !telemetry_valid_capacity(capacity))
    return m_error(m,"Допустимая ёмкость журнала: 1024, 2048 или 4096 записи");
  const char *integer_fields[] = {"schema", "keep_backups",
                                  "diagnostic_retries",
                                  "diagnostic_interval_seconds"};
  for (size_t i = 0; i < sizeof(integer_fields) / sizeof(*integer_fields); i++)
    if (!json_object_is_type(m_get(c, integer_fields[i]), json_type_int))
      return m_error(m, "Ожидается целое число: %s", integer_fields[i]);
  const char *boolean_fields[] = {
      "auto_update",   "auto_apply",     "check_ips",        "guard_changes",
      "allow_special", "auto_select_ip", "query_log_enabled", "hosts_enabled",
      "reverse_proxy"};
  for (size_t i = 0; i < sizeof(boolean_fields) / sizeof(*boolean_fields); i++)
    if (m_get(c, boolean_fields[i]) &&
        !json_object_is_type(m_get(c, boolean_fields[i]), json_type_boolean))
      return m_error(m, "Ожидается переключатель: %s", boolean_fields[i]);
  if ((!m_get(c, "interval_minutes") &&
       !json_object_is_type(m_get(c, "interval_hours"), json_type_int)) ||
      !m_interval_minutes(c) || m_int(c, "keep_backups") < 1 ||
      m_int(c, "keep_backups") > 50 || m_int(c, "diagnostic_retries") < 1 ||
      m_int(c, "diagnostic_retries") > 3 ||
      m_int(c, "diagnostic_interval_seconds") < 1 ||
      m_int(c, "diagnostic_interval_seconds") > 30)
    return m_error(m, "Неверные интервалы или число резервных копий");
  const char *listen = m_str(c, "listen"), *colon = strrchr(listen, ':');
  char *end = NULL;
  long port = colon ? strtol(colon + 1, &end, 10) : 0;
  if (!colon || !end || *end || port < 1 || port > 65535 || port == 53 ||
      port == 5354 || port == 8090 || port == 8091)
    return m_error(m, "Неверный порт панели");
  const char *arrays[] = {"sources", "groups", "exclusions", "disabled",
                          "disabled_imported_groups", "dns_profiles"};
  for (size_t i = 0; i < sizeof(arrays)/sizeof(*arrays); i++) {
    J *v = m_get(c, arrays[i]);
    if (!v)
      m_add(c, arrays[i], json_object_new_array());
    else if (!json_object_is_type(v, json_type_array))
      return m_error(m, "Ожидается список: %s", arrays[i]);
  }
  const char *objects[] = {"manual", "selected", "pinned", "rule_groups"};
  for (size_t i = 0; i < 4; i++) {
    J *v = m_get(c, objects[i]);
    if (!v)
      m_add(c, objects[i], json_object_new_object());
    else if (!json_object_is_type(v, json_type_object))
      return m_error(m, "Ожидается объект: %s", objects[i]);
  }
  J *sources = m_get(c, "sources"), *seen = json_object_new_object();
  if (json_object_array_length(sources) > 32) {
    json_object_put(seen);
    return m_error(m, "Не более 32 источников");
  }
  for (size_t i = 0; i < json_object_array_length(sources); i++) {
    J *s = json_object_array_get_idx(sources, i);
    const char *id = m_str(s, "id"), *url = m_str(s, "url");
    bool valid = m_id(id) && !m_get(seen, id) &&
                 strlen(m_str(s, "name")) <= 120 &&
                 !strcmp(m_str(s, "format"), "hosts") &&
                 m_interval_minutes(s);
    if (!strncmp(url, "local:", 6))
      valid = valid && m_id(url + 6);
    else {
      struct upstream u;
      valid = valid && !strncmp(url, "https://", 8) && !strchr(url, '@') &&
              !strchr(url, '#') && !m_source_url(url, &u);
      if (valid) {
        uint8_t numeric[16];
        valid = !strcmp(u.port, "443") &&
                ((inet_pton(AF_INET, u.host, numeric) != 1 &&
                  inet_pton(AF_INET6, u.host, numeric) != 1) ||
                 m_public(u.host));
        upstream_free(&u);
      }
    }
    if (!valid) {
      json_object_put(seen);
      return m_error(m, "Неверный источник или HTTPS URL");
    }
    m_flag(seen, id, true);
  }
  json_object_put(seen);
  J *subscriptions = m_get(c, "dns_subscriptions");
  if (subscriptions && (!json_object_is_type(subscriptions, json_type_array) ||
                         json_object_array_length(subscriptions) > 16))
    return m_error(m, "Не более 16 DNS-подписок");
  J *subscription_ids = json_object_new_object();
  for (size_t i = 0; subscriptions && i < json_object_array_length(subscriptions); i++) {
    J *s = json_object_array_get_idx(subscriptions, i);
    const char *id = m_str(s, "id"), *name = m_str(s, "name"), *url = m_str(s, "url");
    int64_t interval = m_int(s, "interval_minutes");
    struct upstream server;
    bool valid = m_id(id) && !m_get(subscription_ids, id) && *name && strlen(name) <= 120 &&
                 json_object_is_type(m_get(s, "enabled"), json_type_boolean) &&
                 json_object_is_type(m_get(s, "interval_minutes"), json_type_int) &&
                 interval >= 10 && interval <= 1440 && !m_source_url(url, &server);
    if (!valid) {
      json_object_put(subscription_ids);
      return m_error(m, "Неверные параметры DNS-подписки");
    }
    upstream_free(&server);
    m_flag(subscription_ids, id, true);
  }
  json_object_put(subscription_ids);
  J *local_urls=m_get(c,"manual_smart_dns");
  if (local_urls) {
    if (!json_object_is_type(local_urls,json_type_array) || json_object_array_length(local_urls)>32)
      return m_error(m,"В ручном каталоге допускается до 32 адресов");
    for(size_t i=0;i<json_object_array_length(local_urls);i++) {
      J *entry=json_object_array_get_idx(local_urls,i);
      if(!json_object_is_type(entry,json_type_string) || !m_ai_url(json_object_get_string(entry)) ||
          strlen(json_object_get_string(entry))!=(size_t)json_object_get_string_len(entry))
        return m_error(m,"Проверьте адрес в ручном каталоге Smart DNS");
    }
  }
  if (validate_profiles(m,m_get(c,"dns_profiles"))) return -1;
  J *groups = m_get(c, "groups");
  if (json_object_array_length(groups) > 64)
    return m_error(m, "Не более 64 групп");
  seen = json_object_new_object();
  for (size_t i = 0; i < json_object_array_length(groups); i++) {
    J *g = json_object_array_get_idx(groups, i);
    const char *id = m_str(g, "id"), *name = m_str(g, "name");
    J *ai = NULL;
    if (json_object_is_type(g, json_type_object) &&
        json_object_object_get_ex(g, "ai_dns", &ai) &&
        !json_object_is_type(ai, json_type_boolean)) {
      json_object_put(seen);
      return m_error(m, "Неверный переключатель «Умный DNS-AI»");
    }
    if (!m_id(id) || m_get(seen, id) || !*name || strlen(name) > 256) {
      json_object_put(seen);
      return m_error(m, "Неверная группа правил");
    }
    J *transport = m_get(g, "ai_transport");
    if (transport && (!json_object_is_type(transport, json_type_string) ||
                      m_ai_transport(m_str(g, "ai_transport")) < 0)) {
      json_object_put(seen);
      return m_error(m, "Неизвестный транспорт DNS-AI");
    }
    const char *ref = m_str(g, "dns_profile_id");
    if ((m_get(g,"dns_profile_id") && !json_object_is_type(m_get(g,"dns_profile_id"),json_type_string)) ||
        (*ref && (!m_named_profile(c,ref) || m_bool(g,"ai_dns") || *m_str(g,"dns")))) {
      json_object_put(seen);
      return m_error(m, "Проверьте DNS-профиль группы «%s». Используемый профиль нельзя удалить",name);
    }
    J *dns = m_get(g, "dns");
    if (dns) {
      struct upstream server;
      const char *url = m_str(g, "dns");
      if (!json_object_is_type(dns, json_type_string) ||
          (*url && upstream_init(&server, url))) {
        json_object_put(seen);
        return m_error(m, "Неверный адрес DNS группы");
      }
      if (*url)
        upstream_free(&server);
    }
    m_flag(seen, id, true);
  }
  J *assign = m_get(c, "rule_groups");
  if (json_object_object_length(assign) > 200000 ||
      json_object_object_length(m_get(c, "manual")) > 200000) {
    json_object_put(seen);
    return m_error(m, "Не более 200 000 правил");
  }
  {
    json_object_object_foreach(assign, k, v) {
      char domain[256];
      snprintf(domain, sizeof(domain), "%s", k);
      if (!m_group_domain(domain) || strcmp(domain, k) ||
          !json_object_is_type(v, json_type_string) ||
          !m_get(seen, json_object_get_string(v))) {
        json_object_put(seen);
        return m_error(m, "Неверное назначение группы");
      }
    }
  }
  json_object_put(seen);
  J *manual = m_get(c, "manual");
  {
    json_object_object_foreach(manual, k, v) {
      char domain[256];
      snprintf(domain, sizeof(domain), "%s", k);
      if (!m_domain(domain) || !json_object_is_type(v, json_type_array) ||
          !json_object_array_length(v))
        return m_error(m, "Неверная ручная запись");
      for (size_t i = 0; i < json_object_array_length(v); i++) {
        if (!json_object_is_type(json_object_array_get_idx(v, i),
                                 json_type_string))
          return m_error(m, "IP должен быть строкой");
        const char *ip =
            json_object_get_string(json_object_array_get_idx(v, i));
        uint8_t numeric[16];
        if ((inet_pton(AF_INET, ip, numeric) != 1 &&
             inet_pton(AF_INET6, ip, numeric) != 1) ||
            (!m_bool(c, "allow_special") && !m_public(ip)))
          return m_error(m, "Специальный или неверный IP: %s", ip);
      }
    }
  }
  J *normalized_manual = json_object_new_object();
  {
    json_object_object_foreach(manual, manual_name, manual_values) {
      char domain[256];
      snprintf(domain, sizeof(domain), "%s", manual_name);
      m_domain(domain);
      for (size_t i = 0; i < json_object_array_length(manual_values); i++) {
        const char *raw =
            json_object_get_string(json_object_array_get_idx(manual_values, i));
        uint8_t address[16];
        int family = inet_pton(AF_INET, raw, address) == 1 ? AF_INET : AF_INET6;
        if (family == AF_INET6)
          inet_pton(AF_INET6, raw, address);
        if (family == AF_INET6 &&
            !memcmp(address, "\0\0\0\0\0\0\0\0\0\0\xff\xff", 12)) {
          memmove(address, address + 12, 4);
          family = AF_INET;
        }
        char ip[INET6_ADDRSTRLEN];
        inet_ntop(family, address, ip, sizeof(ip));
        add_ip(normalized_manual, domain, ip);
      }
    }
  }
  normalize(normalized_manual);
  m_add(c, "manual", normalized_manual);
  const char *lists[] = {"exclusions", "disabled"};
  for (size_t i = 0; i < 2; i++) {
    J *a = m_get(c, lists[i]);
    for (size_t n = 0; n < json_object_array_length(a); n++) {
      if (!json_object_is_type(json_object_array_get_idx(a, n),
                               json_type_string))
        return m_error(m, "Домен должен быть строкой");
      const char *s = json_object_get_string(json_object_array_get_idx(a, n));
      char domain[256];
      snprintf(domain, sizeof(domain), "%s", s);
      if (!m_domain(domain))
        return m_error(m, "Неверный домен исключения");
      json_object_array_put_idx(a, n, json_object_new_string(domain));
    }
  }
  J *disabled = m_get(c, "disabled_imported_groups");
  if (json_object_array_length(disabled) > 2048)
    return m_error(m, "Слишком много групп");
  for (size_t i = 0; i < json_object_array_length(disabled); i++) {
    if (!json_object_is_type(json_object_array_get_idx(disabled, i),
                             json_type_string))
      return m_error(m, "ID группы должен быть строкой");
    const char *s =
        json_object_get_string(json_object_array_get_idx(disabled, i));
    if (strlen(s) != 37 || strncmp(s, "auto:", 5) ||
        strspn(s + 5, "0123456789abcdef") != 32)
      return m_error(m, "Неверная импортированная группа");
  }
  const char *maps[] = {"selected", "pinned"};
  for (size_t index = 0; index < 2; index++) {
    J *values = m_get(c, maps[index]);
    json_object_object_foreach(values, key, value) {
      char domain[256];
      snprintf(domain, sizeof(domain), "%s", key);
      if (!m_domain(domain) || strcmp(domain, key) ||
          !json_object_is_type(value, json_type_string))
        return m_error(m, "Неверное назначение источника или IP");
      const char *text = json_object_get_string(value);
      if (!index && !m_id(text))
        return m_error(m, "Неверный ID выбранного источника");
      if (index) {
        uint8_t address[16];
        if ((inet_pton(AF_INET, text, address) != 1 &&
             inet_pton(AF_INET6, text, address) != 1) ||
            (!m_bool(c, "allow_special") && !m_public(text)))
          return m_error(m, "Неверный закреплённый IP");
      }
    }
  }
  return 0;
}
static void add_ip(J *table, const char *domain, const char *ip) {
  J *a = m_get(table, domain);
  if (!a) {
    a = json_object_new_array_ext(1);
    m_add(table, domain, a);
  }
  if (!m_contains(a, ip))
    json_object_array_add(a, json_object_new_string(ip));
}
static int value_compare(const void *a, const void *b) {
  return strcmp(json_object_get_string(*(J *const *)a),
                json_object_get_string(*(J *const *)b));
}
static void normalize(J *table) {
  {
    json_object_object_foreach(table, k, a) {
      (void)k;
      json_object_array_sort(a, value_compare);
    }
  }
}
static const char *section(const char *url, char *text) {
  while (isspace((unsigned char)*text))
    text++;
  size_t n = strlen(text);
  while (n && isspace((unsigned char)text[n - 1]))
    text[--n] = 0;
  if (!strncmp(text, "group:", 6)) {
    text += 6;
    while (isspace((unsigned char)*text))
      text++;
  } else if (strstr(url, "RussiaFancyLists")) {
    if (strcmp(text, "Geoblock") && strcmp(text, "Loopback"))
      return NULL;
  } else if (!strstr(url, "ImMALWARE/dns.malw.link") || *text == '#' ||
             !strncmp(text, "Последнее обновление:",
                      sizeof("Последнее обновление:") - 1))
    return NULL;
  if (!*text || strlen(text) > 256)
    return NULL;
  size_t letters = 0;
  for (const unsigned char *p = (const unsigned char *)text; *p; p++)
    if ((*p & 0xc0) != 0x80)
      letters++;
  if (letters > 64)
    return NULL;
  char validated[1024];
  if (m_lower_utf8(text, validated, sizeof(validated)))
    return NULL;
  for (char *p = text; *p; p++)
    if ((unsigned char)*p < 32)
      return NULL;
  return text;
}
static J *parse_hosts(struct manager *m, const char *data, size_t n, bool allow,
                      const char *url, J **sections, size_t *duplicates) {
  bool manual = duplicates != NULL;
  if (n > 64 << 20 || memchr(data, 0, n)) {
    m_error(m, "Повреждён HOSTS");
    return NULL;
  }
  char *text = malloc(n + 1);
  if (!text)
    return NULL;
  memcpy(text, data, n);
  text[n] = 0;
  J *table = json_object_new_object(),
    *meta = sections ? json_object_new_object() : NULL;
  char current[257] = "";
  size_t count = 0, line = 0;
  const char *reason = "неверный адрес или домен";
  char *row = text, *next;
  if (n >= 3 && !memcmp(text, "\xef\xbb\xbf", 3))
    row += 3;
  for (; row; row = next) {
    next = strchr(row, '\n');
    if (next) *next++ = 0;
    line++;
    while (isspace((unsigned char)*row))
      row++;
    if (*row == '#') {
      if (meta) {
        char *header = row + 1;
        while (isspace((unsigned char)*header)) header++;
        bool group_header = !strncmp(header, "group:", 6);
        const char *s = section(url ? url : "", header);
        if (manual && group_header && !s) {
          reason = "неверное название группы";
          goto invalid;
        }
        if (s)
          snprintf(current, sizeof(current), "%s", s);
      }
      continue;
    }
    char *comment = strchr(row, '#');
    if (comment)
      *comment = 0;
    char *state, *raw = strtok_r(row, " \t\r", &state);
    if (!raw)
      continue;
    uint8_t numeric[16];
    int family = inet_pton(AF_INET, raw, numeric) == 1 ? AF_INET : AF_INET6;
    if (family == AF_INET6 && inet_pton(family, raw, numeric) != 1)
      goto invalid;
    char ip[INET6_ADDRSTRLEN];
    inet_ntop(family, numeric, ip, sizeof(ip));
    bool any = false;
    while ((raw = strtok_r(NULL, " \t\r", &state))) {
      any = true;
      if (++count > 200001)
        goto invalid;
      char domain[256];
      if (strlen(raw) >= sizeof(domain))
        goto invalid;
      strcpy(domain, raw);
      if (!strcmp(domain, "localhost") || !strcmp(domain, "broadcasthost") ||
          !strncmp(domain, "ip6-", 4) || strstr(domain, ".localhost")) {
        if (manual) {
          reason = "системное имя не поддерживается в ручных HOSTS";
          goto invalid;
        }
        continue;
      }
      if (!m_domain(domain))
        goto invalid;
      if (!allow && !m_public(ip)) {
        if (manual) {
          reason = "локальный или специальный IP. Включите «Разрешить специальные и локальные IP» в DNS-записях";
          goto invalid;
        }
        continue;
      }
      if (manual) {
        J *previous = m_get(meta, domain);
        if (previous) {
          char old[1024], group[1024];
          if (m_lower_utf8(m_str(previous, "group"), old, sizeof(old)) ||
              m_lower_utf8(current, group, sizeof(group)) || strcmp(old, group)) {
            reason = "домен указан в разных группах";
            goto invalid;
          }
        } else {
          J *location = json_object_new_object();
          m_text(location, "group", current);
          m_num(location, "line", (int64_t)line);
          m_add(meta, domain, location);
        }
        if (m_contains(m_get(table, domain), ip)) (*duplicates)++;
      } else if (meta && !m_get(table, domain))
        m_text(meta, domain, current);
      add_ip(table, domain, ip);
    }
    if (!any)
      goto invalid;
  }
  free(text);
  normalize(table);
  if (sections)
    *sections = meta;
  return table;
invalid:
  free(text);
  json_object_put(table);
  if (meta)
    json_object_put(meta);
  if (manual) m_error(m, "Строка %zu: %s", line, reason);
  else m_error(m, "Неверная строка HOSTS: %zu", line);
  return NULL;
}
J *m_parse_hosts(struct manager *m, const char *data, size_t n, bool allow,
                 const char *url, J **sections) {
  return parse_hosts(m, data, n, allow, url, sections, NULL);
}
const char *m_matching_rule(J *list, const char *name) {
  if (!list) return NULL;
  for (size_t i = 0; i < json_object_array_length(list); i++)
    if (hosts_pattern_matches(json_object_get_string(json_object_array_get_idx(list, i)),
               name))
      return json_object_get_string(json_object_array_get_idx(list, i));
  return NULL;
}
static bool same(J *a, J *b) { return json_object_equal(a, b); }
J *m_compare(J *old, J *now) {
  J *d = json_object_new_object(), *added = json_object_new_array(),
    *changed = json_object_new_array(), *removed = json_object_new_array();
  size_t n;
  char **keys = m_keys(now, &n);
  if (!keys) goto failed;
  for (size_t i = 0; i < n; i++) {
    J *a = m_get(old, keys[i]);
    if (!a)
      json_object_array_add(added, json_object_new_string(keys[i]));
    else if (!same(a, m_get(now, keys[i])))
      json_object_array_add(changed, json_object_new_string(keys[i]));
  }
  free(keys);
  keys = m_keys(old, &n);
  if (!keys) goto failed;
  for (size_t i = 0; i < n; i++)
    if (!m_get(now, keys[i]))
      json_object_array_add(removed, json_object_new_string(keys[i]));
  free(keys);
  m_num(d, "added_count", json_object_array_length(added));
  m_num(d, "changed_count", json_object_array_length(changed));
  m_num(d, "removed_count", json_object_array_length(removed));
  m_flag(d, "suspicious",
         n >= 10 && ((size_t)json_object_object_length(now) * 100 < n * 70 ||
                     json_object_array_length(changed) * 100 > n * 50));
  m_add(d, "added", added);
  m_add(d, "changed", changed);
  m_add(d, "removed", removed);
  return d;
failed:
  json_object_put(added);
  json_object_put(changed);
  json_object_put(removed);
  json_object_put(d);
  return NULL;
}
void m_preview_free(struct preview *p) {
  J *objects[] = {p->entries, p->owners,     p->conflicts, p->assignments,
                  p->groups,  p->exclusions, p->diff};
  for (size_t i = 0; i < 7; i++)
    if (objects[i])
      json_object_put(objects[i]);
  free(p->hosts.data);
  memset(p, 0, sizeof(*p));
}
J *m_preview_json(struct preview *p) {
  J *v = json_object_new_object();
  m_text(v, "hash", p->hash);
  m_add(v, "diff", json_object_get(p->diff));
  return v;
}
static int source_order(const void *a, const void *b) {
  J *x = *(J *const *)a, *y = *(J *const *)b;
  int64_t left = m_int(x, "priority"), right = m_int(y, "priority");
  return left < right ? -1 : left > right ? 1 : strcmp(m_str(x, "id"), m_str(y, "id"));
}
static void append_choice(J *choices, J *source, J *ips) {
  J *choice = json_object_new_object();
  m_add(choice, "source", json_object_get(source));
  m_add(choice, "ips", json_object_get(ips));
  json_object_array_add(choices, choice);
}

/* Both metadata prefixes sort before the HOSTS rows. Within each prefix,
   domain order is the byte order of the original complete lines. */
static int append_metadata(struct buffer *hosts, const char *prefix, J *values) {
  size_t count;
  char **keys = m_keys(values, &count);
  if (!keys) return -1;
  for (size_t i = 0; i < count; i++) {
    if (m_printf(hosts, "%s %s %s\n", prefix, keys[i], m_str(values, keys[i]))) {
      free(keys);
      return -1;
    }
  }
  free(keys);
  return 0;
}

static int append_profiles(struct manager *m, struct preview *p, J *groups) {
  J *profiles=m_get(m->config,"dns_profiles");
  if (!profiles || !json_object_array_length(profiles)) return 0;
  /* Only publish profiles referenced by enabled groups with actual rules. */
  J *assigned_groups = json_object_new_object(), *emitted = json_object_new_object();
  json_object_object_foreach(p->assignments, pattern, owner) {
    (void)pattern;
    const char *group_id=json_object_get_string(owner);
    if (!m_get(assigned_groups,group_id)) m_flag(assigned_groups,group_id,true);
  }
  int profile_error = 0;
  for (size_t i=0; i<json_object_array_length(groups) && !profile_error; i++) {
    J *g = json_object_array_get_idx(groups,i);
    const char *ref=m_str(g,"dns_profile_id"), *id=m_str(g,"id");
    if (!*ref || !m_bool(g,"enabled") || !m_get(assigned_groups,id)) continue;
    J *profile=m_named_profile(m->config,ref);
    if (!profile) { profile_error=-1; break; }
    if (m_get(profile,"enabled") && !m_bool(profile,"enabled")) continue;
    profile_error=m_printf(&p->hosts,"# smartdns-group-profile %s %s\n",id,ref);
    if (profile_error || m_get(emitted,ref)) continue;
    m_flag(emitted,ref,true);
    profile_error=m_printf(&p->hosts,"# smartdns-profile %s %s %zu",ref,
                           m_str(profile,"server_selection"),json_object_array_length(m_get(profile,"upstreams")));
    for (unsigned pool=0; pool<2 && !profile_error; pool++) {
      J *list=m_get(profile,profile_lists[pool]);
      for (size_t j=0; j<json_object_array_length(list) && !profile_error; j++)
        profile_error=m_printf(&p->hosts," %s",json_object_get_string(json_object_array_get_idx(list,j)));
    }
    if (!profile_error) profile_error=m_printf(&p->hosts,"\n");
  }
  json_object_put(assigned_groups);
  json_object_put(emitted);
  return profile_error;
}

static int build_rules(struct manager *m, struct preview *p, bool listing,
                       bool selecting) {
  memset(p, 0, sizeof(*p));
  p->entries = json_object_new_object();
  p->owners = json_object_new_object();
  p->conflicts = json_object_new_object();
  p->assignments = m_copy(m_get(m->config, "rule_groups"));
  p->groups = json_object_new_array();
  p->exclusions = m_copy(m_get(m->config, "exclusions"));
  J *sections = json_object_new_object(),
    *source_names = json_object_new_object(),
    *group_map = json_object_new_object(),
    *sources = m_get(m->config, "sources");
  size_t count = json_object_array_length(sources);
  J *ordered[32];
  for (size_t i = 0; i < count; i++)
    ordered[i] = json_object_array_get_idx(sources, i);
  qsort(ordered, count, sizeof(*ordered), source_order);
  int result = -1;
  for (size_t i = 0; i < count; i++) {
    J *s = ordered[i];
    if (!m_bool(s, "enabled"))
      continue;
    const char *id = m_str(s, "id"), *url = m_str(s, "url");
    J *st = m_get(m_get(m->state, "sources"), id);
    if (strcmp(m_str(st, "url"), url)) {
      m_error(m, "%s: сначала загрузите источник после смены URL",
              m_str(s, "name"));
      goto done;
    }
    const char *hash = m_str(st, "sha256");
    if (strlen(hash) != 64 || strspn(hash, "0123456789abcdef") != 64) {
      m_error(m, "%s: нет рабочей версии", m_str(s, "name"));
      goto done;
    }
    char path[4096], rel[96];
    snprintf(rel, sizeof(rel), "cache/%s.hosts", hash);
    m_path(m, path, rel);
    size_t n;
    char *data = m_read(path, 8 << 20, &n);
    char actual[65];
    if (data)
      m_hash(data, n, actual);
    if (!data || strcmp(hash, actual)) {
      free(data);
      m_error(m, "Повреждён кэш источника");
      goto done;
    }
    J *meta = NULL,
      *table = m_parse_hosts(m, data, n, m_bool(m->config, "allow_special"),
                             url, m_bool(s, "import_groups") ? &meta : NULL);
    free(data);
    if (!table)
      goto done;
    if (meta) {
      m_add(sections, id, meta);
      m_text(source_names, id, m_str(s, "name"));
    }
    {
      json_object_object_foreach(table, domain, ips) {
        J *first = m_get(p->entries, domain);
        if (first) {
          J *choices = m_get(p->conflicts, domain);
          if (!choices) {
            choices = json_object_new_array_ext(2);
            m_add(p->conflicts, domain, choices);
            append_choice(choices, m_get(p->owners, domain), first);
          }
          append_choice(choices, m_get(s, "id"), ips);
          if (strcmp(id, m_str(m_get(m->config, "selected"), domain)))
            continue;
        }
        m_add(p->entries, domain, json_object_get(ips));
        m_add(p->owners, domain, json_object_get(m_get(s, "id")));
      }
    }
    json_object_put(table);
  }
  J *manual = m_get(m->config, "manual");
  {
    json_object_object_foreach(manual, domain, ips) {
      J *addresses = m_copy(ips);
      if (listing) json_object_array_sort(addresses, value_compare);
      m_add(p->entries, domain, addresses);
      m_text(p->owners, domain, "manual");
    }
  }
  J *disabled = m_get(m->config, "disabled");
  for (size_t i = 0; i < json_object_array_length(disabled); i++)
    json_object_array_add(p->exclusions,
                          m_copy(json_object_array_get_idx(disabled, i)));
  J *groups = m_get(m->config, "groups"),
    *group_enabled = json_object_new_object();
  for (size_t i = 0; i < json_object_array_length(groups); i++) {
    J *g = json_object_array_get_idx(groups, i);
    /* Only HOSTS groups can disable local rows. DNS groups control routing. */
    if (!m_bool(g, "ai_dns") && !*m_str(g, "dns") && !*m_str(g,"dns_profile_id"))
      m_flag(group_enabled, m_str(g, "id"), m_bool(g, "enabled"));
  }
  {
    json_object_object_foreach(p->assignments, assigned_domain,
                               assigned_value) {
      J *enabled = m_get(group_enabled, json_object_get_string(assigned_value));
      if (enabled && !json_object_get_boolean(enabled))
        json_object_array_add(p->exclusions,
                              json_object_new_string(assigned_domain));
    }
  }
  size_t length;
  char **keys;
  if (!listing) {
    keys = m_keys(p->entries, &length);
    if (!keys) { json_object_put(group_enabled); goto buffer_error; }
    for (size_t i = 0; i < length; i++)
      if (m_matching_rule(p->exclusions, keys[i])) {
        char name[256];
        snprintf(name, sizeof(name), "%s", keys[i]);
        json_object_object_del(p->entries, name);
        json_object_object_del(p->owners, name);
      }
    free(keys);
  }
  keys = m_keys(p->entries, &length);
  if (!keys) { json_object_put(group_enabled); goto buffer_error; }
  J *group_counts = json_object_new_object();
  for (size_t i = 0; i < length; i++) {
    const char *domain = keys[i], *owner = m_str(p->owners, domain),
               *assigned = m_str(p->assignments, domain);
    J *meta = m_get(sections, owner);
    if (!*assigned && meta) {
      const char *name = m_str(meta, domain);
      char lower[1024];
      if (m_lower_utf8(name, lower, sizeof(lower))) {
        free(keys);
        json_object_put(group_counts);
        json_object_put(group_enabled);
        m_error(m, "Неверное имя группы");
        goto done;
      }
      struct buffer seed = {0};
      m_buffer(&seed, owner, strlen(owner) + 1);
      m_buffer(&seed, lower, strlen(lower));
      char hash[65], id[38];
      m_hash(seed.data, seed.size, hash);
      free(seed.data);
      snprintf(id, sizeof(id), "auto:%.32s", hash);
      J *g = m_get(group_map, id);
      if (!g) {
        if (m_int(group_counts, owner) >= 64) {
          json_object_put(group_counts);
          json_object_put(group_enabled);
          free(keys);
          m_error(m, "Не более 64 групп в одном источнике");
          goto done;
        }
        m_num(group_counts, owner, m_int(group_counts, owner) + 1);
        g = json_object_new_object();
        m_text(g, "id", id);
        m_text(g, "name", *name ? name : "Без категории");
        m_text(g, "source", m_str(source_names, owner));
        m_flag(g, "enabled",
               !m_contains(m_get(m->config, "disabled_imported_groups"), id));
        m_add(g, "sample", json_object_new_array());
        m_add(group_map, id, g);
        json_object_array_add(p->groups, json_object_get(g));
      }
      m_num(g, "count", m_int(g, "count") + 1);
      J *sample = m_get(g, "sample");
      if (json_object_array_length(sample) < 8)
        json_object_array_add(sample, json_object_new_string(domain));
      m_text(p->assignments, domain, id);
      assigned = m_str(p->assignments, domain);
      m_flag(group_enabled, id, m_bool(g, "enabled"));
    }
    J *enabled = m_get(group_enabled, assigned);
    if (enabled && !json_object_get_boolean(enabled))
      json_object_array_add(p->exclusions, json_object_new_string(domain));
  }
  free(keys);
  json_object_put(group_counts);
  json_object_put(group_enabled);
  keys = m_keys(p->entries, &length);
  if (!keys) goto buffer_error;
  for (size_t i = 0; i < length; i++) {
    char domain[256];
    snprintf(domain, sizeof(domain), "%s", keys[i]);
    if (m_matching_rule(p->exclusions, domain)) {
      if (listing) continue;
      json_object_object_del(p->entries, domain);
      json_object_object_del(p->owners, domain);
      continue;
    }
    const char *pinned = m_str(m_get(m->config, "pinned"), domain);
    /* Earlier versions stored selections based on a single TLS handshake. */
    if (!*pinned && !selecting && m_bool(m->config, "auto_select_ip") &&
        m_bool(m->state, "selections_verified"))
      pinned = m_str(m_get(m->state, "selections"), domain);
    if (*pinned) {
      J *ips = m_get(p->entries, domain);
      if (m_contains(ips, pinned)) {
        J *one = json_object_new_array_ext(1);
        json_object_array_add(one, json_object_new_string(pinned));
        m_add(p->entries, domain, one);
      } else if (*m_str(m_get(m->config, "pinned"), domain)) {
        free(keys);
        m_error(m, "Закреплённый IP отсутствует у выбранного источника");
        goto done;
      }
    }
  }
  free(keys);
  if (json_object_object_length(p->entries) > 200000) {
    m_error(m, "Больше 200 000 доменов");
    goto done;
  }
  if (listing || selecting) { result = 0; goto done; }
  /* Match the deterministic snapshot format, with metadata before HOSTS rows.
   */
  if (append_metadata(&p->hosts, "# smartdns-group", p->assignments) ||
      append_metadata(&p->hosts, "# smartdns-owner", p->owners) ||
      (!p->hosts.size && m_buffer(&p->hosts, "\n", 1)) ||
      m_printf(&p->hosts, "# SmartDNS Manager; generated, do not edit\n"))
    goto buffer_error;
  J *hosts_enabled = m_get(m->config, "hosts_enabled");
  bool local_disabled = hosts_enabled && !json_object_get_boolean(hosts_enabled);
  if (local_disabled && m_printf(&p->hosts, "# smartdns-disable-local\n")) goto buffer_error;
  if (append_profiles(m,p,groups)) goto buffer_error;
  J *ai_profiles = m_ai_group_profiles(m->config);
  for (size_t i = 0; i < json_object_array_length(groups); i++) {
    J *group = json_object_array_get_idx(groups, i);
    const char *url = m_str(group, "dns");
    if (!m_bool(group, "enabled"))
      continue;
    const char *id = m_str(group, "id");
    int failed = 0;
    if (m_bool(group, "ai_dns")) {
      unsigned profile = (unsigned)m_int(ai_profiles, id);
      dns_ai_profiles_add(&p->ai_profiles, profile);
      failed = m_printf(&p->hosts, "# smartdns-group-ai %s %u\n", id, profile);
    } else if (*url)
      failed = m_printf(&p->hosts, "# smartdns-group-dns %s %s\n", id, url);
    if (failed) {
      json_object_put(ai_profiles);
      goto buffer_error;
    }
  }
  if (ai_profiles) json_object_put(ai_profiles);
  json_object_array_sort(p->exclusions, value_compare);
  for (size_t i = 0; i < json_object_array_length(p->exclusions); i++)
    if (m_printf(
        &p->hosts, "# smartdns-exclude %s\n",
        json_object_get_string(json_object_array_get_idx(p->exclusions, i)))) goto buffer_error;
  keys = m_keys(p->entries, &length);
  if (!keys) goto buffer_error;
  for (size_t i = 0; i < length; i++) {
    J *ips = m_get(p->entries, keys[i]);
    json_object_array_sort(ips, value_compare);
    for (size_t j = 0; j < json_object_array_length(ips); j++)
      if (m_printf(&p->hosts, "%s %s\n",
               json_object_get_string(json_object_array_get_idx(ips, j)),
               keys[i])) {
        free(keys);
        goto buffer_error;
      }
  }
  free(keys);
  char seal[65];
  m_hash(p->hosts.data, p->hosts.size, seal);
  if (m_printf(&p->hosts, "1.0.0.1 %.32s.snapshot.smartdns.example.com\n", seal))
    goto buffer_error;
  m_hash(p->hosts.data, p->hosts.size, p->hash);
  char path[4096];
  m_path(m, path, "active.hosts");
  size_t old_size = 0;
  char *old_data = m_read(path, 64 << 20, &old_size);
  if (!old_data) {
    struct stat st;
    if (!lstat(path, &st) || errno != ENOENT) {
      m_error(m, "Не удалось прочитать действующий HOSTS для сравнения");
      goto done;
    }
  }
  J *old =
      m_parse_hosts(m, old_data ? old_data : "", old_size, true, NULL, NULL);
  char old_hash[65]="";
  if (old_data) m_hash(old_data,old_size,old_hash);
  free(old_data);
  if (!old)
    goto done;
  keys = m_keys(old, &length);
  if (!keys) { json_object_put(old); goto buffer_error; }
  for (size_t i = 0; i < length; i++)
    if (dns_service_marker(keys[i]))
      json_object_object_del(old, keys[i]);
  free(keys);
  p->diff = m_compare(old, p->entries);
  json_object_put(old);
  if (!p->diff) goto buffer_error;
  m_flag(p->diff,"pending_rules",strcmp(old_hash,p->hash)!=0);
  m_flag(p->diff, "hosts_enabled", !local_disabled);
  result = 0;
  goto done;
buffer_error:
  m_error(m, "Не удалось сформировать полный снимок HOSTS");
done:
  json_object_put(sections);
  json_object_put(source_names);
  json_object_put(group_map);
  if (result)
    m_preview_free(p);
  return result;
}

int m_preview(struct manager *m, struct preview *p) {
  return build_rules(m, p, false, false);
}

int m_record_list(struct manager *m, struct preview *p) {
  return build_rules(m, p, true, false);
}

int m_preview_candidates(struct manager *m, struct preview *p) {
  return build_rules(m, p, false, true);
}

static J *group_by_id(J *groups, const char *id) {
  for (size_t i = 0; i < json_object_array_length(groups); i++) {
    J *group = json_object_array_get_idx(groups, i);
    if (!strcmp(m_str(group, "id"), id)) return group;
  }
  return NULL;
}

static J *manual_import_group(struct manager *m, J *groups, const char *name,
                              int64_t line, J *created) {
  char lower[1024], key[1024];
  if (m_lower_utf8(name, lower, sizeof(lower))) return NULL;
  J *found = NULL;
  for (size_t i = 0; i < json_object_array_length(groups); i++) {
    J *group = json_object_array_get_idx(groups, i);
    if (m_lower_utf8(m_str(group, "name"), key, sizeof(key)) || strcmp(key, lower))
      continue;
    if (found) {
      m_error(m, "Строка %lld: несколько групп с названием «%s»", (long long)line, name);
      return NULL;
    }
    found = group;
  }
  if (found) return found;
  if (json_object_array_length(groups) >= 64) {
    m_error(m, "Строка %lld: достигнут лимит 64 групп", (long long)line);
    return NULL;
  }
  char hash[65], id[48];
  m_hash(lower, strlen(lower), hash);
  snprintf(id, sizeof(id), "hosts-%.32s", hash);
  if (group_by_id(groups, id)) {
    m_error(m, "Строка %lld: ID группы «%s» уже занят", (long long)line, name);
    return NULL;
  }
  found = json_object_new_object();
  m_text(found, "id", id);
  m_text(found, "name", name);
  m_flag(found, "enabled", true);
  json_object_array_add(groups, found);
  json_object_array_add(created, json_object_new_string(name));
  return found;
}

static void import_ip_sample(J *row, const char *key, J *ips) {
  J *sample = json_object_new_array();
  size_t count = ips ? json_object_array_length(ips) : 0;
  for (size_t i = 0; i < count && i < 8; i++)
    json_object_array_add(sample, json_object_get(json_object_array_get_idx(ips, i)));
  m_add(row, key, sample);
}

J *m_manual_import(struct manager *m, const char *text, size_t size, J **draft) {
  size_t duplicates = 0;
  J *locations = NULL;
  *draft = NULL;
  if (size > 8U << 20) {
    m_error(m, "Список HOSTS больше 8 МиБ");
    return NULL;
  }
  J *entries = parse_hosts(m, text, size, m_bool(m->config, "allow_special"),
                           NULL, &locations, &duplicates);
  if (!entries) return NULL;
  if (!json_object_object_length(entries)) {
    m_error(m, "Введите хотя бы одну запись HOSTS");
    json_object_put(entries);
    json_object_put(locations);
    return NULL;
  }
  struct preview existing;
  if (m_record_list(m, &existing)) {
    json_object_put(entries);
    json_object_put(locations);
    return NULL;
  }
  J *next = m_copy(m->config), *result = json_object_new_object();
  J *created = json_object_new_array(), *rows = json_object_new_array(),
    *warnings = json_object_new_array();
  m_add(result, "groups", created);
  m_add(result, "rows", rows);
  m_add(result, "warnings", warnings);
  size_t added = 0, changed = 0, unchanged = 0, conflicts = 0;
  if (!next) goto failed;
  J *groups = m_get(next, "groups"), *manual = m_get(next, "manual"),
    *assignments = m_get(next, "rule_groups"), *pinned = m_get(next, "pinned");
  {
    json_object_object_foreach(entries, domain, ips) {
      J *location = m_get(locations, domain);
      const char *name = m_str(location, "group");
      int64_t line = m_int(location, "line");
      const char *old_id = m_str(existing.assignments, domain);
      J *old_group = group_by_id(groups, old_id);
      if (!old_group) old_group = group_by_id(existing.groups, old_id);
      J *group = group_by_id(groups, m_str(assignments, domain));
      if (*name) {
        group = manual_import_group(m, groups, name, line, created);
        if (!group) goto failed;
        m_text(assignments, domain, m_str(group, "id"));
      }
      bool group_changed = strcmp(old_id, m_str(group, "id")) != 0;
      J *old_manual = m_get(manual, domain);
      J *previous = old_manual ? old_manual : m_get(existing.entries, domain);
      const char *pin = m_str(pinned, domain);
      bool pin_removed = *pin && !m_contains(ips, pin);
      bool modified = !old_manual || !same(old_manual, ips) || group_changed || pin_removed;
      bool conflict = (previous && modified) || (*old_id && group_changed) || pin_removed;
      const char *state = !old_manual ? "added" : modified ? "changed" : "unchanged";
      if (!old_manual) added++;
      else if (modified) changed++;
      else unchanged++;
      if (conflict) conflicts++;
      if (json_object_array_length(rows) < 50 || (conflict && json_object_array_length(warnings) < 50)) {
        J *row = json_object_new_object();
        m_text(row, "domain", domain);
        m_num(row, "line", line);
        m_text(row, "state", state);
        m_text(row, "group", m_str(group, "name"));
        m_text(row, "old_group", m_str(old_group, "name"));
        m_flag(row, "group_disabled", group && !m_bool(group, "enabled"));
        m_text(row, "source", m_str(existing.owners, domain));
        m_flag(row, "conflict", conflict);
        m_flag(row, "pin_removed", pin_removed);
        m_num(row, "ip_count", json_object_array_length(ips));
        m_num(row, "old_ip_count", previous ? json_object_array_length(previous) : 0);
        import_ip_sample(row, "ips", ips);
        import_ip_sample(row, "old_ips", previous);
        if (json_object_array_length(rows) < 50)
          json_object_array_add(rows, json_object_get(row));
        if (conflict && json_object_array_length(warnings) < 50)
          json_object_array_add(warnings, json_object_get(row));
        json_object_put(row);
      }
      if (pin_removed) json_object_object_del(pinned, domain);
      m_add(manual, domain, json_object_get(ips));
    }
  }
  if (m_validate(m, next)) goto failed;
  m_num(result, "added", added);
  m_num(result, "changed", changed);
  m_num(result, "unchanged", unchanged);
  m_num(result, "duplicates", duplicates);
  m_num(result, "conflicts", conflicts);
  *draft = next;
  goto done;
failed:
  json_object_put(next);
  json_object_put(result);
  result = NULL;
done:
  m_preview_free(&existing);
  json_object_put(entries);
  json_object_put(locations);
  return result;
}
