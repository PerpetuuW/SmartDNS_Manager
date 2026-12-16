/* SPDX-License-Identifier: MIT */
#include "install_internal.h"

static int run_ndm(const char *path, const char *command, struct buffer *out) {
  char *args[] = {(char *)path, strstr(path, "ndmq") ? "-p" : "-c", (char *)command, NULL};
  if (!strncmp(path, "/opt/", 5) || (!getenv("LD_LIBRARY_PATH") && !getenv("LD_PRELOAD")))
    return m_exec(path, args, out, 45);
  extern char **environ;
  size_t count = 0;
  while (environ[count]) count++;
  char **env = calloc(count + 1, sizeof(*env));
  if (!env) return -1;
  size_t used = 0;
  for (size_t i = 0; i < count; i++)
    if (strncmp(environ[i], "LD_LIBRARY_PATH=", 16) && strncmp(environ[i], "LD_PRELOAD=", 11))
      env[used++] = environ[i];
  int result = m_exec_env(path, args, env, out, 45);
  free(env);
  return result;
}
int m_ndm_command(struct manager *m, const char *command,
               struct buffer *out) {
  const char *paths[] = {"/bin/ndmc",      "/usr/sbin/ndmc", "/usr/bin/ndmc",
                         "/opt/sbin/ndmc", "/opt/bin/ndmc",  "/bin/ndmq",
                         "/usr/sbin/ndmq", "/usr/bin/ndmq",  "/opt/bin/ndmq"};
  for (size_t n = 0; n < sizeof(paths) / sizeof(*paths); n++)
    if (!access(paths[n], X_OK)) {
      struct buffer own = {0};
      struct buffer *result = out ? out : &own;
      int r = run_ndm(paths[n], command, result);
      if (r) m_error(m, "Команда %s не выполнена: %.250s", paths[n],
                     result->data ? result->data : "");
      if (!r && result->data &&
          (strstr(result->data, "error[") ||
           strstr(result->data, "command failed") ||
           strstr(result->data, "Core::Configurator: not found")))
        r = m_error(m, "Keenetic отклонил настройку DNS");
      if (r && !strcmp(command, "show running-config"))
        m_error(m, "Не удалось прочитать исходные настройки DNS Keenetic");
      free(own.data);
      return r;
    }
  return m_error(m, "Не найдены ndmc/ndmq");
}
int ndm(struct installation *i,const char *command,struct buffer *out) {
  return m_ndm_command(&i->m,command,out);
}
static bool safe_interface(const char *s) {
  return *s && strlen(s) <= 80 &&
         strspn(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456"
                   "789_.:/-") == strlen(s);
}
static void capture_server(J *fields, J *providers, J *manuals) {
  const char *service = m_str(fields, "service"), *iface = NULL;
  bool ipv6 = false;
  if (!strncmp(service, "Dhcp::Client-", 13))
    iface = service + 13;
  else if (!strncmp(service, "Ip6::Dhcp::Client-", 18)) {
    iface = service + 18;
    ipv6 = true;
  }
  if (iface && safe_interface(iface)) {
    bool found = false;
    for (size_t n = 0; n < json_object_array_length(providers); n++) {
      J *v = json_object_array_get_idx(providers, n);
      if (!strcmp(m_str(v, "interface"), iface) && m_bool(v, "ipv6") == ipv6)
        found = true;
    }
    if (!found) {
      J *v = json_object_new_object();
      m_text(v, "interface", iface);
      m_flag(v, "ipv6", ipv6);
      json_object_array_add(providers, v);
    }
  }
  uint8_t ip[4];
  const char *address = m_str(fields, "address"), *port = m_str(fields, "port"),
             *global = m_str(fields, "global");
  if (inet_pton(AF_INET, address, ip) == 1 && ip[0] && ip[0] < 224 &&
      !strcmp(service, "Dns::Manager") && !*m_str(fields, "interface") &&
      !*m_str(fields, "domain") && (!*port || !strcmp(port, "53")) &&
      (!*global || !strcmp(global, "0")) && !m_contains(manuals, address))
    json_object_array_add(manuals, json_object_new_string(address));
}
int capture_dns(struct installation *i) {
  if (i->keenetic) {
    struct buffer output = {0};
    if (ndm(i, "show ip name-server", &output)) {
      free(output.data);
      return -1;
    }
    J *providers = json_object_new_array(), *manuals = json_object_new_array(),
      *fields = json_object_new_object();
    char *save, *line = strtok_r(output.data ? output.data : "", "\n", &save);
    for (; line; line = strtok_r(NULL, "\n", &save)) {
      while (isspace((unsigned char)*line))
        line++;
      char *colon = strchr(line, ':');
      if (!colon)
        continue;
      *colon++ = 0;
      while (isspace((unsigned char)*colon))
        colon++;
      size_t n = strlen(colon);
      while (n && isspace((unsigned char)colon[n - 1]))
        colon[--n] = 0;
      if (!strcmp(line, "server")) {
        capture_server(fields, providers, manuals);
        json_object_put(fields);
        fields = json_object_new_object();
      } else
        m_text(fields, line, colon);
    }
    capture_server(fields, providers, manuals);
    json_object_put(fields);
    free(output.data);
    m_add(i->owner, "providers", providers);
    m_add(i->owner, "manuals", manuals);
    output = (struct buffer){0};
    if (ndm(i, "show running-config", &output)) {
      free(output.data);
      return -1;
    }
    J *snapshot = m_keenetic_dns_snapshot(output.data);
    free(output.data);
    if (!snapshot)
      return m_error(&i->m, "Не удалось сохранить настройки DNS");
    m_add(i->owner, "original_dns", snapshot);
    /* show ip name-server can label an encrypted upstream as Dns::Manager.
       Restore only actual plain DNS directives, never invent an extra UDP DNS.
     */
    J *plain = json_object_new_array(),
      *directives = m_get(snapshot, "ip_name_servers");
    for (size_t n = 0; n < json_object_array_length(directives); n++) {
      const char *command =
          json_object_get_string(json_object_array_get_idx(directives, n));
      char address[128], extra[32];
      uint8_t numeric[4];
      if (sscanf(command, "ip name-server %127s %31s", address, extra) != 1)
        continue;
      char *port = strchr(address, ':');
      if (port) {
        if (strcmp(port, ":53"))
          continue;
        *port = 0;
      }
      if (inet_pton(AF_INET, address, numeric) == 1 &&
          !m_contains(plain, address))
        json_object_array_add(plain, json_object_new_string(address));
    }
    m_add(i->owner, "manuals", plain);
    return 0;
  }
  struct buffer value = {0};
  run_command(i, "/sbin/uci", "-q", "get", "dhcp.@dnsmasq[0].noresolv", &value);
  if (value.data)
    value.data[strcspn(value.data, "\r\n")] = 0;
  m_text(i->owner, "noresolv", value.data ? value.data : "");
  free(value.data);
  value = (struct buffer){0};
  run_command(i, "/sbin/uci", "-q", "get", "dhcp.@dnsmasq[0].server", &value);
  J *servers = json_object_new_array();
  if (value.data) {
    char *save, *s = strtok_r(value.data, " \t\r\n", &save);
    for (; s; s = strtok_r(NULL, " \t\r\n", &save))
      if (*s != '/')
        json_object_array_add(servers, json_object_new_string(s));
  }
  free(value.data);
  m_add(i->owner, "servers", servers);
  i->m.error[0] = 0;
  return 0;
}
int providers(struct installation *i, bool enable) {
  J *rows = m_get(i->owner, "providers");
  if (!rows)
    return 0;
  for (size_t n = 0; n < json_object_array_length(rows); n++) {
    J *row = json_object_array_get_idx(rows, n);
    const char *iface = m_str(row, "interface");
    if (!safe_interface(iface))
      return m_error(&i->m, "Неверный интерфейс DNS в журнале");
    char command[256];
    snprintf(command, sizeof(command), "%sinterface %s %s", enable ? "" : "no ",
             iface,
             m_bool(row, "ipv6") ? "ipv6 name-servers auto"
                                 : "ip dhcp client name-servers");
    if (ndm(i, command, NULL))
      return -1;
  }
  if (enable)
    for (size_t n = 0; n < json_object_array_length(rows); n++) {
      J *row = json_object_array_get_idx(rows, n);
      if (m_bool(row, "ipv6"))
        continue;
      char command[256];
      snprintf(command, sizeof(command), "interface %s ip dhcp client renew",
               m_str(row, "interface"));
      if (ndm(i, command, NULL))
        return -1;
    }
  return 0;
}
int registration_present(struct installation *i) {
  struct buffer output = {0};
  if (ndm(i, "show ip name-server", &output)) {
    free(output.data);
    return -1;
  }
  char expected[64];
  snprintf(expected, sizeof(expected), "%.63s", m_str(i->owner, "target"));
  char *colon = strrchr(expected, ':');
  if (!colon) {
    free(output.data);
    return -1;
  }
  *colon = 0;
  char address[128] = "", port[32] = "", *save,
       *line = strtok_r(output.data ? output.data : "", "\n", &save);
  bool found = false;
  for (; line; line = strtok_r(NULL, "\n", &save)) {
    while (isspace((unsigned char)*line))
      line++;
    if (!strncmp(line, "server:", 7) || !strncmp(line, "address:", 8)) {
      if (!strcmp(address, expected) && !strcmp(port, "5354"))
        found = true;
      address[0] = port[0] = 0;
    }
    if (!strncmp(line, "address:", 8))
      sscanf(line + 8, "%127s", address);
    else if (!strncmp(line, "port:", 5))
      sscanf(line + 5, "%31s", port);
  }
  if (!strcmp(address, expected) && !strcmp(port, "5354"))
    found = true;
  free(output.data);
  return found ? 1 : 0;
}
int encrypted_dns(struct installation *i, bool restore) {
  J *snapshot = m_get(i->owner, "original_dns");
  if (!snapshot)
    return 0; /* Older owned installations never changed DoH/DoT. */
  const char *names[] = {"https", "tls"};
  for (unsigned k = 0; k < 2; k++) {
    J *commands = m_get(snapshot, names[k]);
    if (restore) {
      for (size_t n = 0; n < json_object_array_length(commands); n++) {
        const char *command =
            json_object_get_string(json_object_array_get_idx(commands, n));
        char prefix[64];
        snprintf(prefix, sizeof(prefix), "dns-proxy %s upstream ", names[k]);
        if (strncmp(command, prefix, strlen(prefix)) ||
            strpbrk(command, "\r\n") || ndm(i, command, NULL))
          return -1;
      }
    } else if (json_object_array_length(commands)) {
      char command[64];
      snprintf(command, sizeof(command), "no dns-proxy %s upstream", names[k]);
      if (ndm(i, command, NULL))
        return -1;
    }
  }
  return 0;
}
/* Home-profile trial: only change the default for clients of Home. */
static bool host_mac(char *mac) {
  if (strlen(mac) != 17) return false;
  for (size_t n = 0; n < 17; n++) {
    unsigned char c = (unsigned char)mac[n];
    if (n % 3 == 2 ? c != ':' : !isxdigit(c)) return false;
    mac[n] = (char)tolower(c);
  }
  return !(strtol(mac, NULL, 16) & 1) && strcmp(mac, "00:00:00:00:00:00");
}
static int read_home(struct installation *i, struct home_state *s, J *bindings) {
  struct buffer conf = {0};
  memset(s, 0, sizeof(*s));
  if (ndm(i, "show running-config", &conf) || !conf.data) {
    free(conf.data);
    return -1;
  }
  bool inside = false;
  char *save = NULL;
  for (char *line = strtok_r(conf.data, "\r\n", &save); line;
       line = strtok_r(NULL, "\r\n", &save)) {
    if (!isspace((unsigned char)*line)) {
      inside = !strcmp(line, "dns-proxy");
      continue;
    }
    if (!inside) continue;
    while (isspace((unsigned char)*line)) line++;
    if (strncmp(line, "filter ", 7)) continue;
    char id[81], target[128], kind[81], iface[81], extra;
    if (sscanf(line, "filter engine %80s", s->engine) == 1) continue;
    if (sscanf(line, "filter assign interface %80s %80s %80s", kind, iface, id) == 3 &&
        (!strcmp(iface, "Bridge0") || !strcmp(iface,"Home"))) {
      if (strcmp(kind,"profile") && strcmp(kind,"preset")) goto invalid;
      if (*s->assignment || !safe_interface(id)) goto invalid;
      strcpy(s->kind,kind);
      strcpy(s->assignment,id);
      continue;
    }
    if (!strncmp(line, "filter assign host ", 19)) {
      char mac[81];
      if (sscanf(line + 19, "%80s %80s %80s %c", kind, mac, id, &extra) != 3 ||
          !host_mac(mac)) {
        /* Unknown syntax: never infer that this device has no policy. */
        if (bindings) goto invalid;
      } else {
        bool ours = !strcmp(kind,"profile") && !strcmp(id,HOME_PROFILE);
        if (bindings) m_flag(bindings, mac, ours);
        if (ours && m_bool(m_get(i->owner,"home_clients"),mac)) continue;
      }
    }
    if (sscanf(line, "filter profile %80s", id) == 1 && !strcmp(id, HOME_PROFILE)) {
      s->exists = true;
      if (sscanf(line, "filter profile " HOME_PROFILE " dns53 upstream %127s %c", target, &extra) == 1 &&
          !strcmp(target,m_str(i->owner,"target"))) s->upstream = true;
      else if (!strcmp(line,"filter profile " HOME_PROFILE " intercept enable")) s->intercept = true;
      else if (strcmp(line,"filter profile " HOME_PROFILE) &&
               strcmp(line,"filter profile " HOME_PROFILE " intercept disable") &&
               strcmp(line,"filter profile " HOME_PROFILE " intercept no enable")) s->modified = true;
      continue;
    }
    s->foreign = true;
    if (strstr(line, " " HOME_PROFILE)) s->referenced = true;
  }
  free(conf.data);
  return 0;
invalid:
  free(conf.data);
  return m_error(&i->m,"Не удалось распознать прежний профиль домашней сети");
}
static int home_state(struct installation *i, struct home_state *s) {
  return read_home(i, s, NULL);
}
/* Take one snapshot. Do not turn a client visit into a permanent DNS policy
 * unless the administrator explicitly requests device assignments. */
static void active_home_hosts(char *text, J *hosts) {
  char mac[81] = "", *save = NULL;
  bool active = false, registered = false, home = false, iface = false, block = false;
  for (char *line = strtok_r(text, "\r\n", &save); ; line = strtok_r(NULL, "\r\n", &save)) {
    if (line) {
      while (isspace((unsigned char)*line)) line++;
      size_t len = strlen(line);
      while (len && isspace((unsigned char)line[len-1])) line[--len] = 0;
    }
    if (!line || !strcmp(line, "host:")) {
      if (block && active && registered && home && host_mac(mac)) m_flag(hosts, mac, true);
      if (!line) break;
      block = true;
      active = registered = home = iface = false;
      *mac = 0;
    } else if (block) {
      char key[64], value[81], extra;
      if (!strcmp(line, "interface:")) { iface = true; continue; }
      if (sscanf(line, "%63[^:]: %80s %c", key, value, &extra) != 2) { iface = false; continue; }
      if (iface && !strcmp(key,"id")) home = !strcmp(value,"Bridge0");
      if (!strcmp(key,"mac")) snprintf(mac,sizeof(mac),"%s",value);
      if (!strcmp(key,"registered")) registered = !strcmp(value,"yes");
      if (!strcmp(key,"active")) active = !strcmp(value,"yes");
    }
  }
}
int home_clients(struct installation *i, bool remove) {
  J *owned = m_get(i->owner,"home_clients");
  if (remove && !owned) return 0;
  struct home_state s;
  struct buffer inventory = {0};
  J *bindings = json_object_new_object(), *hosts = json_object_new_object();
  int result = -1;
  if (!bindings || !hosts || read_home(i, &s, bindings)) goto done;
  if (remove) {
    if (s.referenced) { m_error(&i->m,"Есть независимые назначения профиля SmartDNS"); goto done; }
  } else {
    if (strcmp(s.engine,"public") || strcmp(s.assignment,HOME_PROFILE) || !s.upstream || s.modified || s.intercept) {
      m_error(&i->m,"Профиль SmartDNS домашней сети не подтверждён"); goto done;
    }
    if (ndm(i,"show ip hotspot",&inventory) || !inventory.data) goto done;
    active_home_hosts(inventory.data, hosts);
    if (!owned) { owned = json_object_new_object(); if (!owned) goto done; m_add(i->owner,"home_clients",owned); }
  }
  if (!json_object_is_type(owned,json_type_object)) goto done;
  J *list = remove ? owned : hosts;
  unsigned changed = 0;
  json_object_object_foreach(list, mac, value) {
    (void)value;
    if (remove ? !m_bool(bindings,mac) : m_get(bindings,mac) != NULL) continue;
    if (!remove) {
      m_flag(owned,mac,true);
      m_flag(i->owner,"home_clients_save_pending",true);
      if (m_json_save(i->owner_path,i->owner)) goto done;
    }
    char cmd[192];
    snprintf(cmd,sizeof(cmd),remove ? "no dns-proxy filter assign host profile %s" :
             "dns-proxy filter assign host profile %s " HOME_PROFILE, mac);
    if (ndm(i,cmd,NULL)) goto done;
    changed++;
  }
  if (!remove && m_bool(i->owner,"home_clients_save_pending")) {
    if (ndm(i,"system configuration save",NULL)) goto done;
    json_object_object_del(i->owner,"home_clients_save_pending");
    if (m_json_save(i->owner_path,i->owner)) goto done;
  }
  if (!remove) printf("Закреплён профиль для новых устройств Home: %u.\n", changed);
  result = 0;
done:
  free(inventory.data); json_object_put(bindings); json_object_put(hosts);
  return result;
}
int home_prepare(struct installation *i, const char *lan) {
  struct buffer info = {0};
  char *save = NULL;
  bool home = false, addr = false, priv = false;
  if (!ndm(i,"show interface Home",&info) && info.data)
    for (char *line=strtok_r(info.data,"\r\n",&save); line; line=strtok_r(NULL,"\r\n",&save)) {
      char key[64], val[128];
      if (sscanf(line," %63[^:]: %127s",key,val)!=2) continue;
      if (!strcmp(key,"id") && !strcmp(val,"Bridge0")) home=true;
      if (!strcmp(key,"address") && !strcmp(val,lan)) addr=true;
      if (!strcmp(key,"security-level") && !strcmp(val,"private")) priv=true;
    }
  free(info.data);
  if (!home || !addr || !priv) return m_error(&i->m,"LAN-адрес не подтверждён для домашнего сегмента Bridge0");
  struct home_state s;
  if (home_state(i,&s)) return -1;
  if (s.exists || s.referenced || (*s.engine && strcmp(s.engine,"public")) ||
      (!*s.engine && (s.foreign || *s.assignment)))
    return m_error(&i->m,"Конфликт с существующей настройкой DNS-профилей Keenetic");
  m_flag(i->owner,"home_profile",true);
  m_flag(i->owner,"home_engine_added",!*s.engine);
  m_text(i->owner,"home_previous_kind",s.kind);
  m_text(i->owner,"home_previous",s.assignment);
  printf("Домашний сегмент Bridge0. Прежний профиль: %s.\n",*s.assignment?s.assignment:"системный");
  return 0;
}
int home_route(struct installation *i, bool install) {
  struct home_state s;
  if (home_state(i,&s)) return -1;
  char cmd[384];
  if (install) {
    snprintf(cmd,sizeof(cmd),"dns-proxy filter profile " HOME_PROFILE " dns53 upstream %s",m_str(i->owner,"target"));
    if (ndm(i,cmd,NULL) || ndm(i,"no dns-proxy filter profile " HOME_PROFILE " intercept enable",NULL) ||
        (!*s.engine && ndm(i,"dns-proxy filter engine public",NULL)) ||
        ndm(i,"dns-proxy filter assign interface profile Bridge0 " HOME_PROFILE,NULL)) return -1;
    if (home_state(i,&s) || strcmp(s.engine,"public") || !s.upstream || s.intercept ||
        strcmp(s.assignment,HOME_PROFILE))
      return m_error(&i->m,"Keenetic не подтвердил назначение домашнего профиля");
  } else {
    const char *previous=m_str(i->owner,"home_previous"), *kind=m_str(i->owner,"home_previous_kind");
    if (s.referenced) return m_error(&i->m,"Профиль SmartDNS назначен дополнительным устройствам или сегментам");
    if (home_clients(i,true)) return -1;
    if (!strcmp(s.assignment,HOME_PROFILE)) {
      if (*previous) {
        if (!safe_interface(previous) || (strcmp(kind,"profile") && strcmp(kind,"preset"))) return -1;
        snprintf(cmd,sizeof(cmd),"dns-proxy filter assign interface %s Bridge0 %s",kind,previous);
      } else snprintf(cmd,sizeof(cmd),"no dns-proxy filter assign interface profile Bridge0");
      if (ndm(i,cmd,NULL)) return -1;
    }
    if (s.exists && !s.modified && ndm(i,"no dns-proxy filter profile " HOME_PROFILE,NULL)) return -1;
    if (m_bool(i->owner,"home_engine_added") && !strcmp(s.engine,"public") &&
        !s.foreign && !s.modified && (!*s.assignment || !strcmp(s.assignment,HOME_PROFILE)) &&
        ndm(i,"no dns-proxy filter engine",NULL)) return -1;
  }
  return ndm(i,"system configuration save",NULL);
}
int register_plain(struct installation *i, bool install) {
  char command[512];
  snprintf(command, sizeof(command), "%sip name-server %s",
           install ? "" : "no ", m_str(i->owner, "target"));
  int command_result = ndm(i, command, NULL);
  if (install && command_result)
    return -1;
  if (registration_present(i) != (install ? 1 : 0))
    return m_error(&i->m, "Не подтверждена регистрация DNS в KeeneticOS");
  return ndm(i, "system configuration save", NULL);
}
