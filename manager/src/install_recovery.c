/* SPDX-License-Identifier: MIT */
#include "install_internal.h"

int route_dns(struct installation *i, bool install) {
  if (i->keenetic && m_bool(i->owner,"priority")) return install ? priority_start(i) : priority_remove(i);
  if (i->keenetic && m_bool(i->owner,"home_profile")) return home_route(i,install);
  if (i->keenetic) {
    char command[512];
    if (m_bool(i->owner, "registration_only")) {
      return register_plain(i,install);
    }
    if (install) {
      snprintf(command, sizeof(command), "ip name-server %s",
               m_str(i->owner, "target"));
      if (ndm(i, command, NULL) || providers(i, false) ||
          encrypted_dns(i, false))
        return -1;
      J *manuals = m_get(i->owner, "manuals");
      for (size_t n = 0; n < json_object_array_length(manuals); n++) {
        const char *ip =
            json_object_get_string(json_object_array_get_idx(manuals, n));
        uint8_t numeric[4];
        if (inet_pton(AF_INET, ip, numeric) != 1)
          return -1;
        snprintf(command, sizeof(command), "no ip name-server %s", ip);
        if (ndm(i, command, NULL))
          return -1;
      }
    } else {
      J *manuals = m_get(i->owner, "manuals");
      for (size_t n = 0; n < json_object_array_length(manuals); n++) {
        const char *ip =
            json_object_get_string(json_object_array_get_idx(manuals, n));
        uint8_t numeric[4];
        if (inet_pton(AF_INET, ip, numeric) != 1)
          return -1;
        snprintf(command, sizeof(command), "ip name-server %s", ip);
        if (ndm(i, command, NULL))
          return -1;
      }
      if (providers(i, true) || encrypted_dns(i, true))
        return -1;
      snprintf(command, sizeof(command), "no ip name-server %s",
               m_str(i->owner, "target"));
      if (ndm(i, command, NULL) && registration_present(i) != 0)
        return -1;
    }
    return ndm(i, "system configuration save", NULL);
  }
  return wrt_route(i,install);
}
static unsigned probe_domain(const char *address, const char *domain) {
  uint8_t *wire = malloc(DNS_MAX_PACKET);
  if (!wire)
    return 0;
  unsigned result = 0;
  for (unsigned tcp = 0; tcp < 2; tcp++) {
    size_t n = 0;
    if (!m_dns(address, domain, 1, tcp != 0, wire, &n) &&
        m_recovery_answer(wire, n))
      result |= 1U << tcp;
  }
  free(wire);
  return result;
}
unsigned recovery_probe(const char *address) {
  return probe_domain(address, "example.com");
}
int plain_probe(const char *address) {
  return recovery_probe(address) ? 0 : -1;
}
bool resolver_answers(const char *endpoint) {
  /* A valid positive answer proves the resolver can serve an ordinary query.
     Try other real domains if the first is filtered or unavailable. */
  const char *const domains[] = {"example.com", "www.iana.org", "github.com"};
  for (size_t n = 0; n < sizeof(domains) / sizeof(domains[0]); n++) {
    unsigned transports = probe_domain(endpoint, domains[n]);
    fprintf(stderr, "DNS recovery %s %s: UDP=%s TCP=%s\n", endpoint, domains[n],
            transports & 1 ? "OK" : "FAIL", transports & 2 ? "OK" : "FAIL");
    if (transports)
      return true;
  }
  return false;
}
void bootstrap_config(struct installation *i, struct buffer *conf) {
  const char *tested[] = {"1.1.1.1:53", "77.88.8.8:53", "8.8.8.8:53"};
  const char *defaults[] = {"77.88.8.8:53",
                            "77.88.8.8:1253",
                            "8.8.8.8:53",
                            "1.1.1.1:53",
                            "[2606:4700:4700::1111]:53",
                            "[2001:4860:4860::8888]:53"};
  J *seen = json_object_new_array(),
    *checks = m_get(i->owner, "recovery_transports");
  for (unsigned phase = 0; phase < 2; phase++) {
    size_t count = phase ? 6 : 3;
    for (size_t n = 0; n < count; n++) {
      const char *address = phase ? defaults[n] : tested[n];
      if ((!phase && !m_bool(m_get(checks, address), "tcp")) ||
          m_contains(seen, address))
        continue;
      m_printf(conf, "bootstrap %s\n", address);
      json_object_array_add(seen, json_object_new_string(address));
    }
  }
  json_object_put(seen);
}
int verify_original_dns(struct installation *i) {
  struct ifaddrs *addresses = NULL;
  getifaddrs(&addresses);
  J *endpoints = m_recovery_endpoints(m_str(i->owner, "target"), addresses);
  if (addresses)
    freeifaddrs(addresses);
  const char *saved = m_str(i->owner, "recovery_endpoint");
  if (*saved && m_contains(endpoints, saved) && resolver_answers(saved)) {
    json_object_put(endpoints);
    return 0;
  }
  for (size_t n = 0; n < json_object_array_length(endpoints); n++) {
    const char *endpoint =
        json_object_get_string(json_object_array_get_idx(endpoints, n));
    if (strcmp(saved, endpoint) && resolver_answers(endpoint)) {
      m_text(i->owner, "recovery_endpoint", endpoint);
      json_object_put(endpoints);
      return 0;
    }
  }
  json_object_put(endpoints);
  return m_error(&i->m, "Не подтверждена работа исходного системного DNS");
}
int restore_original_dns(struct installation *i, bool verify) {
  if (i->keenetic && m_bool(i->owner,"priority")) return priority_remove(i);
  if (i->keenetic && m_bool(i->owner,"home_profile"))
    return home_route(i,false);
  if (route_dns(i, false) || (i->keenetic && registration_present(i) != 0) ||
      run_command(i, i->m.init, "stop", NULL, NULL, NULL))
    goto protect;
  if (!verify)
    return 0;
  for (unsigned n = 0; n < 4; n++) {
    if (!verify_original_dns(i))
      return 0;
    struct timespec pause = {0, 250000000};
    nanosleep(&pause, NULL);
  }
protect:
  run_command(i, i->m.init, "start", NULL, NULL, NULL);
  route_dns(i, true);
  return m_error(&i->m, verify ?
      "Восстановление исходного DNS не подтверждено; SmartDNS и файлы сохранены" :
      "Не удалось восстановить настройки штатного DNS; SmartDNS и файлы сохранены");
}
static bool owned_file_matches(struct installation *i, const char *path) {
  struct stat st;
  if (lstat(path, &st) || !S_ISREG(st.st_mode)) return false;
  const char *expected = m_str(m_get(i->owner, "files"), path);
  if (strlen(expected) != 64) return false;
  size_t size;
  char *data = m_read(path, 32 << 20, &size);
  if (!data) return false;
  char hash[65];
  m_hash(data, size, hash);
  free(data);
  return !strcmp(hash, expected);
}
/* Only stock Keenetic commands are needed to detach a plain or home route. */
int recover_changed_files(struct installation *i) {
  if (i->keenetic && !m_bool(i->owner, "priority") && m_bool(i->owner, "dns_touched")) {
    if (route_dns(i, false)) return -1;
    return m_error(&i->m, "Маршрут SmartDNS снят. Файлы изменены и сохранены для восстановления.");
  }
  if (m_bool(i->owner, "dns_touched") && owned_file_matches(i, i->bin) &&
      owned_file_matches(i, i->m.init)) {
    if (restore_original_dns(i, true)) return -1;
    return m_error(&i->m, "Маршрут SmartDNS снят. Изменённые файлы панели сохранены.");
  }
  return m_error(&i->m, "Файлы установки изменены. Восстановите службы из проверенного пакета.");
}
int recover_install(struct installation *i) {
  if (!owner_valid(i))
    return m_error(&i->m, "Неверный журнал прерванной установки");
  const char *paths[] = {i->bin, i->m.init, i->panel};
  for (size_t n = 0; n < 3; n++) {
    struct stat st;
    if (lstat(paths[n], &st)) {
      if (errno == ENOENT) continue;
      return -1;
    }
    if (!owned_file_matches(i, paths[n])) return recover_changed_files(i);
  }
  if (m_bool(i->owner, "dns_touched") && restore_original_dns(i, true))
    return -1;
  if (!access(i->panel, X_OK))
    run_command(i, i->panel, "stop", NULL, NULL, NULL);
  if (!access(i->m.init, X_OK))
    if (run_command(i, i->m.init, "stop", NULL, NULL, NULL))
      return -1;
  if (cleanup(i))
    return m_error(&i->m, "Не удалось убрать прерванную установку");
  return m_error(&i->m, "Прерванная установка отменена, исходный DNS "
                        "восстановлен. Повторите чистую установку.");
}
