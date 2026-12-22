/* SPDX-License-Identifier: MIT */
#include "manager.h"
#include "priority.h"
#include <arpa/inet.h>
#include <netdb.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
extern J *process_resources(void);
extern int core_validate_file(const char *);
extern const unsigned char smartdns_builtin_hosts[];
extern const size_t smartdns_builtin_hosts_size;
J *m_resources(void) { return process_resources(); }
J *m_router_resources(void) {
  J *r = json_object_new_object();
  FILE *f = fopen("/proc/meminfo", "r");
  if (!f) {
    m_flag(r, "available", false);
    return r;
  }
  char line[256];
  unsigned long long total = 0, available = 0, free_mem = 0, buffers = 0,
                     cached = 0, reclaim = 0, shared = 0, value;
  bool have_available = false;
  while (fgets(line, sizeof(line), f)) {
    if (sscanf(line, "MemTotal: %llu", &value) == 1)
      total = value;
    else if (sscanf(line, "MemAvailable: %llu", &value) == 1) {
      available = value;
      have_available = true;
    }
    else if (sscanf(line, "MemFree: %llu", &value) == 1)
      free_mem = value;
    else if (sscanf(line, "Buffers: %llu", &value) == 1)
      buffers = value;
    else if (sscanf(line, "Cached: %llu", &value) == 1)
      cached = value;
    else if (sscanf(line, "SReclaimable: %llu", &value) == 1)
      reclaim = value;
    else if (sscanf(line, "Shmem: %llu", &value) == 1)
      shared = value;
  }
  fclose(f);
  if (!have_available) {
    available = free_mem + buffers + cached + reclaim;
    available = available > shared ? available - shared : 0;
  }
  if (available > total)
    available = total;
  m_flag(r, "available", true);
  m_num(r, "total_kib", total);
  m_num(r, "available_kib", available);
  m_num(r, "used_kib", total - available);
  m_num(r, "cores", sysconf(_SC_NPROCESSORS_ONLN));
  f = fopen("/proc/uptime", "r");
  double uptime = 0;
  if (f) {
    if (fscanf(f, "%lf", &uptime) != 1)
      uptime = 0;
    fclose(f);
  }
  m_add(r, "uptime_seconds", json_object_new_double(uptime));
  static uint64_t prev_total, prev_idle;
  static double cpu = -1;
  uint64_t sums = 0, idle = 0;
  f = fopen("/proc/stat", "r");
  if (f) {
    if (fgets(line, sizeof(line), f)) {
      unsigned long long fields[8] = {0};
      int n = sscanf(line, "cpu %llu %llu %llu %llu %llu %llu %llu %llu",
                     &fields[0], &fields[1], &fields[2], &fields[3], &fields[4],
                     &fields[5], &fields[6], &fields[7]);
      for (int i = 0; i < n; i++)
        sums += fields[i];
      idle = fields[3] + fields[4];
    }
    fclose(f);
  }
  if (prev_total && sums > prev_total) {
    uint64_t diff = sums - prev_total,
             off = idle >= prev_idle ? idle - prev_idle : 0;
    cpu = off < diff ? 100.0 * (double)(diff - off) / (double)diff : 0;
  }
  prev_total = sums;
  prev_idle = idle;
  m_add(r, "cpu_percent", cpu < 0 ? NULL : json_object_new_double(cpu));
  return r;
}
J *m_profile(struct manager *m) {
  size_t n;
  char *data = m_read(m->conf, 1 << 20, &n);
  if (!data) {
    m_error(m, "Конфигурация DNS не найдена");
    return NULL;
  }
  J *p = json_object_new_object(), *primary = json_object_new_array(),
    *reserve = json_object_new_array(), *gateways = json_object_new_array();
  m_text(p, "mode", "normal");
  m_text(p, "server_selection", "ordered");
  m_text(p, "gateway_selection", "ordered");
  m_text(p, "endpoint", "");
  m_flag(p, "local", true);
  m_flag(p, "allow_fallback", false);
  m_add(p, "upstreams", primary);
  m_add(p, "fallbacks", reserve);
  m_add(p, "gateway_endpoints", gateways);
  char *state, *line = strtok_r(data, "\n", &state);
  for (; line; line = strtok_r(NULL, "\n", &state)) {
    char key[64], value[2048];
    if (sscanf(line, "%63s %2047s", key, value) != 2)
      continue;
    if (!strcmp(key, "dns_profile"))
      m_text(p, "mode", value);
    else if (!strcmp(key, "server_selection"))
      m_text(p, "server_selection", value);
    else if (!strcmp(key, "gateway_selection"))
      m_text(p, "gateway_selection", value);
    else if (!strcmp(key, "gateway_endpoint")) {
      if (!json_object_array_length(gateways)) m_text(p, "endpoint", value);
      json_object_array_add(gateways, json_object_new_string(value));
    }
    else if (!strcmp(key, "gateway_local"))
      m_flag(p, "local", !strcmp(value, "true") || !strcmp(value, "1"));
    else if (!strcmp(key, "gateway_fallback"))
      m_flag(p, "allow_fallback",
             !strcmp(value, "true") || !strcmp(value, "1"));
    else if (!strcmp(key, "upstream"))
      json_object_array_add(primary, json_object_new_string(value));
    else if (!strcmp(key, "fallback"))
      json_object_array_add(reserve, json_object_new_string(value));
    else if (!strcmp(key, "listen"))
      snprintf(m->address, sizeof(m->address), "%.319s", value);
  }
  free(data);
  return p;
}
static int probe_server(struct manager *m, const char *url, uint64_t deadline) {
  struct upstream s;
  if (upstream_init(&s, url))
    return m_error(m, "Неверный адрес DNS-сервера");
  char boot_text[16][320];
  const char *boot_values[16];
  size_t count = 0, n;
  char *data = m_read(m->conf, 1 << 20, &n);
  if (data) {
    char *save, *line = strtok_r(data, "\n", &save);
    for (; line && count < 16; line = strtok_r(NULL, "\n", &save))
      if (sscanf(line, "bootstrap %319s", boot_text[count]) == 1) {
        boot_values[count] = boot_text[count];
        count++;
      }
    free(data);
  }
  if (!count) {
    boot_values[0] = "1.1.1.1";
    boot_values[1] = "8.8.8.8";
    count = 2;
  }
  struct bootstrap_servers boot = {boot_values, count};
  uint8_t question[512], *answer = malloc(DNS_MAX_PACKET);
  size_t q = dns_make_question(question, "example.com", 1, 0), length = 0;
  int r = answer ? upstream_exchange(&s, &boot, NULL, question, q, answer,
                                     &length, deadline)
                 : -1;
  free(answer);
  upstream_free(&s);
  char detail[512];
  return r ? m_error(m,"%s",s.health.tls_error.stage ? tls_failure_text(&s.health.tls_error,detail,sizeof(detail)) :
                     "DNS-сервер не ответил или не прошёл TLS-проверку") : 0;
}
int m_set_profile(struct manager *m, J *p) {
  const char *mode = m_str(p, "mode"), *endpoint = m_str(p, "endpoint");
  const char *selection = m_str(p, "server_selection");
  const char *gateway_selection = m_str(p, "gateway_selection");
  bool set_selection = m_get(p, "server_selection") != NULL;
  bool set_gateway_selection = m_get(p, "gateway_selection") != NULL;
  if ((set_selection && strcmp(selection, "ordered") && strcmp(selection, "fastest")) ||
      (set_gateway_selection && strcmp(gateway_selection, "ordered") && strcmp(gateway_selection, "fastest")))
    return m_error(m, "Неизвестный режим выбора сервера");
  J *primary = m_get(p, "upstreams"), *reserve = m_get(p, "fallbacks"),
    *gateways = m_get(p, "gateway_endpoints");
  if ((strcmp(mode, "normal") && strcmp(mode, "gateway")) || !primary ||
      !json_object_is_type(primary, json_type_array) ||
      !json_object_array_length(primary) ||
      json_object_array_length(primary) > 64 || !reserve ||
      !json_object_is_type(reserve, json_type_array) ||
      json_object_array_length(reserve) > 64 ||
      (gateways && (!json_object_is_type(gateways, json_type_array) ||
                    json_object_array_length(gateways) > 64)))
    return m_error(m, "Неверный DNS-профиль");
  bool gateway_mode = !strcmp(mode, "gateway");
  size_t gateway_count = gateways ? json_object_array_length(gateways) : (size_t)(*endpoint != '\0');
  if (gateway_mode && !strcmp(m->platform,"OpenWrt")) {
    J *owner=m_json_file(SDM_WRT_OWNER);
    bool shared=m_bool(owner,"wrt_shared");
    json_object_put(owner);
    if (shared) return m_error(m,"Перед включением Gateway включите приоритет SmartDNS в настройках");
  }
  if (gateway_mode && !gateway_count)
    return m_error(m, "Укажите хотя бы один персональный адрес Gateway");
  size_t n;
  char *old = m_read(m->conf, 1 << 20, &n);
  if (!old)
    return -1;
  struct buffer next = {0};
  char *state, *line = strtok_r(old, "\n", &state);
  for (; line; line = strtok_r(NULL, "\n", &state)) {
    char key[64] = "";
    sscanf(line, "%63s", key);
    if (!strcmp(key, "dns_profile") || !strcmp(key, "gateway_endpoint") ||
        !strcmp(key, "gateway_local") || !strcmp(key, "gateway_fallback") ||
        (set_selection && !strcmp(key, "server_selection")) ||
        (set_gateway_selection && !strcmp(key, "gateway_selection")) ||
        !strcmp(key, "upstream") || !strcmp(key, "fallback"))
      continue;
    m_printf(&next, "%s\n", line);
  }
  free(old);
  m_printf(&next, "dns_profile %s\ngateway_local %s\ngateway_fallback %s\n",
           mode, m_bool(p, "local") ? "true" : "false",
           m_bool(p, "allow_fallback") ? "true" : "false");
  if (!strcmp(selection, "fastest"))
    m_printf(&next, "server_selection fastest\n");
  if (!strcmp(gateway_selection, "fastest"))
    m_printf(&next, "gateway_selection fastest\n");
  const char *probe_urls[64];
  size_t probe_count = 0;
  const struct { const char *key; J *list; size_t count; } pools[] = {
    {"upstream", primary, json_object_array_length(primary)},
    {"fallback", reserve, json_object_array_length(reserve)},
    {"gateway_endpoint", gateways, gateway_count}
  };
  for (unsigned pool = 0; pool < sizeof(pools) / sizeof(*pools); pool++) {
    J *list = pools[pool].list;
    for (size_t i = 0; i < pools[pool].count; i++) {
      J *entry = list ? json_object_array_get_idx(list, i) : NULL;
      if (list && !json_object_is_type(entry, json_type_string)) {
        free(next.data);
        return m_error(m, "URL DNS-сервера должен быть строкой");
      }
      const char *url = list ? json_object_get_string(entry) : endpoint;
      struct upstream s;
      if ((list && strlen(url) != (size_t)json_object_get_string_len(entry)) ||
          strpbrk(url, "\r\n\t ") || upstream_init(&s, url)) {
        free(next.data);
        return m_error(m, "Неверный URL DNS-сервера");
      }
      upstream_free(&s);
      m_printf(&next, "%s %s\n", pools[pool].key, url);
      if (pool == (gateway_mode ? 2U : 0U)) probe_urls[probe_count++] = url;
    }
  }
  char candidate[4096];
  m_path(m, candidate, "candidate.conf");
  if (m_write(candidate, next.data, next.size) ||
      core_validate_file(candidate)) {
    unlink(candidate);
    free(next.data);
    return m_error(m, "Конфигурация DNS отклонена");
  }
  unlink(candidate);
  uint64_t probe_deadline = dns_now_ms() + 60000;
  bool alive = false;
  for (size_t i = 0; i < probe_count; i++) {
    uint64_t now = dns_now_ms();
    if (now >= probe_deadline) {
      free(next.data);
      return m_error(m, "Истекло время проверки DNS-профиля. Проверено серверов: %zu из %zu", i, probe_count);
    }
    uint64_t slice = (probe_deadline - now) / (probe_count - i);
    if (!probe_server(m, probe_urls[i], now + (slice < 5000 ? slice : 5000))) {
      alive = true;
      break;
    }
  }
  if (!alive) {
    free(next.data);
    if (!strncmp(m->error,"OpenSSL ",8)) {
      char detail[sizeof(m->error)];
      snprintf(detail,sizeof(detail),"%s",m->error);
      return m_error(m,"Профиль оставлен без изменений. %s",detail);
    }
    return m_error(m, "Ни один выбранный DNS-сервер не ответил; профиль "
                      "сохранён без изменений");
  }
  J *snap = m_snapshot(m);
  if (!snap) {
    free(next.data);
    return -1;
  }
  char transaction[4096];
  m_path(m, transaction, "transaction.json");
  if (m_backup(m, snap) || m_json_save(transaction, snap)) {
    json_object_put(snap);
    free(next.data);
    return -1;
  }
  json_object_put(snap);
  int r = m_write(m->conf, next.data, next.size) || m_service(m, "restart") ||
          m_verify(m, NULL);
  free(next.data);
  if (r) {
    char error[512];
    snprintf(error, sizeof(error), "%s", m->error);
    if (m_recover(m))
      return m_error(m, "Не подтверждён откат DNS-профиля");
    return m_error(m, "Профиль отменён: %s", error);
  }
  unlink(transaction);
  return 0;
}
J *m_diagnose(struct manager *m, const char *raw, const char *public_dns) {
  const uint64_t checks_until = dns_now_ms() + 240000;
  char domain[256];
  snprintf(domain, sizeof(domain), "%s", raw);
  if (!m_domain(domain) || !strncmp(domain, "*.", 2)) {
    m_error(m, "Нужен точный домен");
    return NULL;
  }
  J *trace_payload = json_object_new_object();
  m_text(trace_payload, "domain", domain);
  m_text(trace_payload, "type", "A");
  J *trace = m_ipc(m, "POST", "/explain", trace_payload);
  json_object_put(trace_payload);
  if (!trace)
    return NULL;
  J *r = json_object_new_object(), *expected = json_object_new_array(),
    *checks = json_object_new_array(), *dns = json_object_new_array();
  m_text(r, "domain", domain);
  m_text(r, "source",
         *m_str(trace, "source") ? m_str(trace, "source")
                                 : m_str(trace, "path"));
  m_text(r, "rule", m_str(trace, "rule"));
  bool local = !strcmp(m_str(trace, "path"), "hosts");
  m_flag(r, "expected_override", local);
  m_add(r, "expected", expected);
  m_add(r, "checks", checks);
  m_add(r, "dns", dns);
  json_timestamp(r, "time", time(NULL));
  J *all_ips = json_object_new_object();
  bool confirmed = true;
  if (local) {
    J *answers = m_get(trace, "answers");
    for (size_t i = 0; i < json_object_array_length(answers); i++) {
      const char *ip =
          json_object_get_string(json_object_array_get_idx(answers, i));
      uint8_t numeric[16];
      if (inet_pton(AF_INET, ip, numeric) == 1 && !m_contains(expected, ip))
        json_object_array_add(expected, json_object_new_string(ip));
    }
    J *request = json_object_new_object();
    m_text(request, "domain", domain);
    m_text(request, "type", "AAAA");
    J *v6 = m_ipc(m, "POST", "/explain", request);
    json_object_put(request);
    if (v6) {
      J *values = m_get(v6, "answers");
      for (size_t i = 0; i < json_object_array_length(values); i++) {
        const char *ip =
            json_object_get_string(json_object_array_get_idx(values, i));
        uint8_t numeric[16];
        if (inet_pton(AF_INET6, ip, numeric) == 1 && !m_contains(expected, ip))
          json_object_array_add(expected, json_object_new_string(ip));
      }
      json_object_put(v6);
    } else
      confirmed = false;
  }
  uint16_t types[] = {1, 28, 65, 64};
  for (unsigned i = 0; i < 4; i++) {
    J *answer = m_dns_result(m->address, domain, types[i]);
    if (*m_str(answer, "error") || strcmp(m_str(answer, "rcode"), "NOERROR"))
      confirmed = false;
    J *ips = m_get(answer, "ips");
    for (size_t k = 0; k < json_object_array_length(ips); k++) {
      const char *ip =
          json_object_get_string(json_object_array_get_idx(ips, k));
      m_flag(all_ips, ip, true);
    }
    if (local && (types[i] == 1 || types[i] == 28)) {
      size_t wanted = 0;
      for (size_t k = 0; k < json_object_array_length(expected); k++) {
        const char *ip =
            json_object_get_string(json_object_array_get_idx(expected, k));
        uint8_t numeric[16];
        if (inet_pton(types[i] == 1 ? AF_INET : AF_INET6, ip, numeric) == 1) {
          wanted++;
          if (!m_contains(ips, ip))
            confirmed = false;
        }
      }
      if (wanted != json_object_array_length(ips))
        confirmed = false;
    }
    json_object_array_add(dns, answer);
  }
  m_flag(r, "dns_confirmed", confirmed);
  m_flag(r, "override", confirmed && local);
  J *system = json_object_new_array();
  m_add(r, "system_dns", system);
  struct addrinfo hints = {0}, *addresses = NULL;
  hints.ai_socktype = SOCK_STREAM;
  if (!getaddrinfo(domain, NULL, &hints, &addresses)) {
    for (struct addrinfo *a = addresses; a; a = a->ai_next) {
      char ip[INET6_ADDRSTRLEN];
      if (!getnameinfo(a->ai_addr, a->ai_addrlen, ip, sizeof(ip), NULL, 0,
                       NI_NUMERICHOST) &&
          !m_contains(system, ip))
        json_object_array_add(system, json_object_new_string(ip));
    }
    freeaddrinfo(addresses);
  } else
    m_text(r, "system_error", "Системный DNS не ответил");
  if (local) {
    bool match = false;
    for (size_t i = 0; i < json_object_array_length(system); i++)
      if (m_contains(expected, json_object_get_string(
                                   json_object_array_get_idx(system, i))))
        match = true;
    m_flag(r, "system_bypass_suspected", !match);
  }
  size_t n;
  char **ips = m_keys(all_ips, &n);
  if (!ips) {
    json_object_put(all_ips);
    json_object_put(trace);
    json_object_put(r);
    m_error(m, "Не хватает памяти для диагностики");
    return NULL;
  }
  for (size_t i = 0; i < n && json_object_array_length(checks) < 24; i++)
    for (int k = 0; k < m_int(m->config, "diagnostic_retries"); k++) {
      if (dns_now_ms() >= checks_until) {
        m_flag(r, "checks_truncated", true);
        goto checks_done;
      }
      J *check = m_check_ip_until(m, domain, ips[i], checks_until);
      if (!confirmed && m_bool(check, "tls")) {
        m_text(check, "status", "Неизвестно");
        m_text(check, "error", "TCP/TLS ответил, но DNS не подтверждён");
        m_flag(check, "service", false);
      }
      json_object_array_add(checks, check);
      if (k + 1 < m_int(m->config, "diagnostic_retries")) {
        struct timespec delay = {
            (time_t)m_int(m->config, "diagnostic_interval_seconds"), 0};
        if (dns_now_ms() + (uint64_t)delay.tv_sec * 1000 >= checks_until) {
          m_flag(r, "checks_truncated", true);
          goto checks_done;
        }
        nanosleep(&delay, NULL);
      }
    }
checks_done:
  free(ips);
  json_object_put(all_ips);
  J *attempts=m_get(trace,"attempts");
  if (attempts) json_object_get(attempts);
  json_object_put(trace);
  if (*public_dns) {
    const char *url = !strcmp(public_dns, "cloudflare")
                          ? "https://cloudflare-dns.com/dns-query"
                      : !strcmp(public_dns, "google")
                          ? "https://dns.google/dns-query"
                          : NULL;
    if (!url)
      m_text(r, "public_dns_error", "Выберите Cloudflare или Google");
    else {
      struct upstream server;
      if (!upstream_init(&server, url)) {
        const char *boot_ip[] = {"1.1.1.1", "8.8.8.8"};
        struct bootstrap_servers boot = {boot_ip, 2};
        uint8_t q[512], *wire = malloc(DNS_MAX_PACKET);
        size_t qn = dns_make_question(q, domain, 1, 0), an = 0;
        J *out = json_object_new_array();
        if (wire && !upstream_exchange(&server, &boot, NULL, q, qn, wire, &an,
                                       dns_now_ms() + 5000)) {
          J *event = telemetry_event(q, qn, wire, an, "upstream", "", "", "",
                                     url, "", true, 0);
          J *answers = m_get(event, "answers");
          for (size_t i = 0; i < json_object_array_length(answers); i++) {
            const char *ip =
                json_object_get_string(json_object_array_get_idx(answers, i));
            uint8_t address[16];
            if (inet_pton(AF_INET, ip, address) == 1)
              json_object_array_add(out, json_object_new_string(ip));
          }
          json_object_put(event);
        } else {
          char detail[512];
          m_text(r,"public_dns_error",server.health.tls_error.stage ?
                 tls_failure_text(&server.health.tls_error,detail,sizeof(detail)) : "Публичный DNS не ответил");
        }
        m_add(r, "public_dns", out);
        m_text(r, "public_dns_note",
               "Обычные IP; это не адреса Smart DNS-прокси");
        free(wire);
        upstream_free(&server);
      }
    }
  }
  J *diagnostics = m_get(m->state, "diagnostics");
  m_add(diagnostics, domain, m_copy(r));
  if (json_object_object_length(diagnostics) > 200) {
    const char *oldest_domain = NULL, *oldest_time = NULL;
    json_object_object_foreach(diagnostics, name, entry) {
      if (!strcmp(name, domain)) continue;
      /* Diagnostic times use fixed-width UTC format. Missing times sort first. */
      const char *checked = m_str(entry, "time");
      if (!oldest_time || strcmp(checked, oldest_time) < 0) {
        oldest_domain = name;
        oldest_time = checked;
      }
    }
    if (oldest_domain) json_object_object_del(diagnostics, oldest_domain);
  }
  m_save(m);
  /* Do not persist the upstream URLs from the live diagnostic trace. */
  if (attempts) m_add(r,"attempts",attempts);
  return r;
}
int m_select_ips(struct manager *m) {
  struct preview p;
  if (m_preview_candidates(m, &p))
    return -1;
  J *selected = json_object_new_object();
  uint64_t end = dns_now_ms() + 180000;
  int result = 0;
  size_t count;
  char **keys = m_keys(p.entries, &count);
  if (!keys) {
    m_preview_free(&p);
    json_object_put(selected);
    return m_error(m, "Не хватает памяти для выбора IP");
  }
  for (size_t i = 0; i < count; i++) {
    if (!m_ip_service_path(keys[i]) ||
        *m_str(m_get(m->config, "pinned"), keys[i]))
      continue;
    J *ips = m_get(p.entries, keys[i]);
    if (json_object_array_length(ips) < 2)
      continue;
    int64_t best = INT64_MAX;
    const char *chosen = NULL;
    for (size_t k = 0; k < json_object_array_length(ips); k++) {
      const char *ip =
          json_object_get_string(json_object_array_get_idx(ips, k));
      int64_t elapsed = 0;
      bool confirmed = true;
      for (unsigned attempt = 0; attempt < 2; attempt++) {
        if (dns_now_ms() >= end) { confirmed = false; break; }
        J *check = m_check_ip_until(m, keys[i], ip, end);
        confirmed = m_bool(check, "service");
        elapsed += m_int(check, "milliseconds");
        json_object_put(check);
        if (!confirmed) break;
      }
      if (confirmed && elapsed < best) {
        best = elapsed;
        chosen = ip;
      }
      if (dns_now_ms() >= end) {
        result = m_error(m, "Истекло время проверки альтернативных IP");
        break;
      }
    }
    if (result)
      break;
    if (chosen)
      m_text(selected, keys[i], chosen);
  }
  free(keys);
  m_preview_free(&p);
  if (result) {
    json_object_put(selected);
    return result;
  }
  m_add(m->state, "selections", selected);
  m_flag(m->state, "selections_verified", true);
  json_timestamp(m->state, "selection_checked", time(NULL));
  return m_save(m);
}
