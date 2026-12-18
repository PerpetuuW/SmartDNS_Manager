/* SPDX-License-Identifier: MIT */
#include "manager.h"
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void endpoint_add(J *list, const char *endpoint) {
  for (size_t n = 0; n < json_object_array_length(list); n++)
    if (!strcmp(json_object_get_string(json_object_array_get_idx(list, n)),
                endpoint))
      return;
  json_object_array_add(list, json_object_new_string(endpoint));
}
J *m_recovery_endpoints(const char *target, const struct ifaddrs *addresses) {
  J *list = json_object_new_array();
  char host[128], endpoint[256];
  snprintf(host, sizeof(host), "%s", target);
  char *port = strrchr(host, ':');
  if (port)
    *port = 0;
  struct in_addr ipv4;
  const char *lan = NULL;
  if (inet_pton(AF_INET, host, &ipv4) == 1) {
    for (const struct ifaddrs *a = addresses; a; a = a->ifa_next)
      if (a->ifa_addr && a->ifa_name && a->ifa_addr->sa_family == AF_INET &&
          ((const struct sockaddr_in *)a->ifa_addr)->sin_addr.s_addr ==
              ipv4.s_addr) {
        lan = a->ifa_name;
        break;
      }
    /* Link-local requires the interface zone; ::1 is not the LAN DNS path. */
    if (lan)
      for (unsigned link = 0; link < 2; link++)
        for (const struct ifaddrs *a = addresses; a; a = a->ifa_next) {
          if (!a->ifa_addr || !a->ifa_name || strcmp(a->ifa_name, lan) ||
              a->ifa_addr->sa_family != AF_INET6)
            continue;
          const struct in6_addr *ip =
              &((const struct sockaddr_in6 *)a->ifa_addr)->sin6_addr;
          if (IN6_IS_ADDR_UNSPECIFIED(ip) || IN6_IS_ADDR_MULTICAST(ip) ||
              IN6_IS_ADDR_LOOPBACK(ip))
            continue;
          bool local = IN6_IS_ADDR_LINKLOCAL(ip);
          if (local != (link == 0))
            continue;
          char numeric[INET6_ADDRSTRLEN];
          if (!inet_ntop(AF_INET6, ip, numeric, sizeof(numeric)))
            continue;
          int n =
              local ? snprintf(endpoint, sizeof(endpoint), "[%s%%%s]:53",
                               numeric, lan)
                    : snprintf(endpoint, sizeof(endpoint), "[%s]:53", numeric);
          if (n > 0 && n < (int)sizeof(endpoint))
            endpoint_add(list, endpoint);
        }
    snprintf(endpoint, sizeof(endpoint), "%s:53", host);
    if (lan || !addresses) endpoint_add(list, endpoint);
  }
  endpoint_add(list, "127.0.0.1:53");
  endpoint_add(list, "[::1]:53");
  return list;
}

/* Keep DNS configuration only: running-config may contain unrelated secrets. */
J *m_keenetic_dns_snapshot(const char *text) {
  J *result = json_object_new_object(), *https = json_object_new_array(),
    *tls = json_object_new_array(), *proxy = json_object_new_array(),
    *manual = json_object_new_array();
  json_object_object_add(result, "https", https);
  json_object_object_add(result, "tls", tls);
  json_object_object_add(result, "proxy_config", proxy);
  json_object_object_add(result, "ip_name_servers", manual);
  char *copy = strdup(text ? text : ""), *save = NULL;
  if (!copy) {
    json_object_put(result);
    return NULL;
  }
  bool inside = false;
  size_t direct_indent = 0;
  for (char *line = strtok_r(copy, "\n", &save); line;
       line = strtok_r(NULL, "\n", &save)) {
    size_t n = strlen(line);
    while (n &&
           (line[n - 1] == '\r' || line[n - 1] == ' ' || line[n - 1] == '\t'))
      line[--n] = 0;
    if (n > 4000) {
      free(copy);
      json_object_put(result);
      return NULL;
    }
    bool indented = *line == ' ' || *line == '\t';
    if (!indented && *line && strcmp(line, "!")) {
      inside = !strcmp(line, "dns-proxy");
      direct_indent = 0;
    }
    char *value = line;
    while (*value == ' ' || *value == '\t')
      value++;
    if (!indented && !strncmp(value, "ip name-server ", 15))
      json_object_array_add(manual, json_object_new_string(value));
    const char *command = NULL;
    if (inside && indented) {
      json_object_array_add(proxy, json_object_new_string(line));
      size_t indent = (size_t)(value - line);
      if (!direct_indent)
        direct_indent = indent;
      /* Custom filter profiles are saved but never rewritten as global DNS. */
      if (indent == direct_indent)
        command = value;
    } else if (!strncmp(value, "dns-proxy ", 10)) {
      json_object_array_add(proxy, json_object_new_string(value));
      command = value + 10;
    }
    if (command && (!strncmp(command, "https upstream ", 15) ||
                    !strncmp(command, "tls upstream ", 13))) {
      char full[4096];
      snprintf(full, sizeof(full), "dns-proxy %s", command);
      json_object_array_add(!strncmp(command, "https", 5) ? https : tls,
                            json_object_new_string(full));
    }
  }
  free(copy);
  return result;
}

/* An open TCP port or an empty/NXDOMAIN reply is not a resolution proof. */
bool m_recovery_answer(const uint8_t *wire, size_t size) {
  struct dns_question q;
  if (size < 12 || dns_validate(wire, size) || dns_question(wire, size, &q) ||
      !(dns_u16(wire + 2) & 0x8000) || (dns_u16(wire + 2) & 0x020f))
    return false;
  size_t pos = q.end;
  for (unsigned n = 0; n < dns_u16(wire + 6); n++) {
    char name[DNS_MAX_NAME];
    if (dns_name(wire, size, &pos, name) || pos + 10 > size)
      return false;
    unsigned type = dns_u16(wire + pos), klass = dns_u16(wire + pos + 2),
             length = dns_u16(wire + pos + 8);
    pos += 10;
    if (pos + length > size)
      return false;
    if (klass == 1 &&
        ((type == 1 && length == 4) || (type == 28 && length == 16)))
      return true;
    pos += length;
  }
  return false;
}
