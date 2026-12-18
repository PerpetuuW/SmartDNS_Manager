/* SPDX-License-Identifier: MIT */
#include "install_internal.h"

#include "default_upstreams.h"
int run_command(struct installation *i, const char *path, const char *a,
                       const char *b, const char *c, struct buffer *out) {
  char *args[] = {(char *)path, (char *)a, (char *)b, (char *)c, NULL};
  return m_exec(path, args, out, 45)
             ? m_error(&i->m, "Команда %s не выполнена: %.250s", path,
                       out && out->data ? out->data : "")
             : 0;
}
/* The firmware CLI must load KeeneticOS libraries even when the installer
   was started by an Entware shell. Leave Entware tools' environment intact. */
int remove_tree(const char *path) {
  struct stat st;
  if (lstat(path, &st))
    return errno == ENOENT ? 0 : -1;
  if (!S_ISDIR(st.st_mode))
    return unlink(path);
  DIR *d = opendir(path);
  if (!d)
    return -1;
  struct dirent *entry;
  int result = 0;

  while ((entry = readdir(d))) {
    if (!strcmp(entry->d_name, ".") || !strcmp(entry->d_name, ".."))
      continue;
    char sub[4352];
    if (snprintf(sub, sizeof(sub), "%s/%s", path, entry->d_name) >=
            (int)sizeof(sub) ||
        remove_tree(sub))
      result = -1;
  }
  closedir(d);
  return result ? -1 : rmdir(path);
}
int copy_file(struct installation *i, const char *rel,
                     const char *destination) {
  char source[4352];
  snprintf(source, sizeof(source), "%s/%s", i->package, rel);
  size_t n;
  char *data = m_read(source, 24 << 20, &n);
  if (!data)
    return m_error(&i->m, "Нет файла пакета: %s", rel);
  int r = m_write(destination, data, n);
  free(data);
  if (!r)
    r = chmod(destination, 0755);
  return r ? m_error(&i->m, "Не удалось установить %s", destination) : 0;
}
static int free_port(unsigned port) {
  for (unsigned type = 0; type < 2; type++) {
    int fd = socket(AF_INET, type ? SOCK_STREAM : SOCK_DGRAM, 0);
    if (fd < 0)
      return -1;
    if (type) {
      int yes = 1;
      setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    }
    struct sockaddr_in a = {0};
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    int r = bind(fd, (struct sockaddr *)&a, sizeof(a));
    if (!r && type)
      r = listen(fd, 1);
    close(fd);
    if (r)
      return -1;
  }
  return 0;
}
int validate_files(struct installation *i, bool installed) {
  char path[4352];
  snprintf(path, sizeof(path), "%s/manifest.json", i->package);
  J *files = installed ? m_copy(m_get(i->owner, "files")) : m_json_file(path);
  if (!files || !json_object_is_type(files, json_type_object)) {
    if (files)
      json_object_put(files);
    return m_error(&i->m, "Нет списка контрольных сумм");
  }
  int result = 0;
  if (!installed && (!m_get(files, "bin/smartdns-manager") ||
                     !m_get(files, "services/smartdns-dns") ||
                     !m_get(files, "services/smartdns-manager") ||
                     !m_get(files, "seed/russiafancy.hosts") ||
                     !m_get(files, "platform.txt"))) {
    json_object_put(files);
    return m_error(&i->m, "Неполный установочный пакет");
  }
  if (installed && (!m_get(files, i->bin) || !m_get(files, i->m.init) ||
                    !m_get(files, i->panel))) {
    json_object_put(files);
    return m_error(&i->m, "Неполный журнал владения файлами");
  }
  json_object_object_foreach(files, key, value) {
    if (*key == '/' && !installed) {
      result = -1;
      break;
    }
    if (strstr(key, "..")) {
      result = -1;
      break;
    }
    if (installed)
      snprintf(path, sizeof(path), "%s", key);
    else
      snprintf(path, sizeof(path), "%s/%s", i->package, key);
    struct stat st;
    if (lstat(path, &st) || !S_ISREG(st.st_mode)) {
      result = -1;
      break;
    }
    size_t n;
    char *data = m_read(path, 32 << 20, &n);
    char hash[65];
    if (data)
      m_hash(data, n, hash);
    free(data);
    if (!data || strcmp(hash, json_object_get_string(value))) {
      result = -1;
      break;
    }
  }
  json_object_put(files);
  return result ? m_error(&i->m,
                          "Файлы изменены или контрольные суммы не совпадают")
                : 0;
}
int cleanup(struct installation *i) {
  const char *files[] = {i->m.init, i->panel, i->bin, i->m.conf};
  for (size_t n = 0; n < 4; n++)
    if (unlink(files[n]) && errno != ENOENT)
      return -1;
  if (remove_tree(i->m.dir))
    return -1;
  if (i->keenetic) {
    unlink("/opt/var/log/smartdns-dns.log");
    unlink("/opt/var/log/smartdns-dns.log.previous");
    unlink("/opt/var/log/smartdns-manager.log");
    unlink("/opt/var/run/smartdns-dns.pid");
    unlink("/opt/var/run/smartdns-manager.pid");
  }
  char state[4096];
  snprintf(state, sizeof(state), "%s", i->owner_path);
  char *slash = strrchr(state, '/');
  if (slash)
    *slash = 0;
  return remove_tree(state);
}
static int stop_services(struct installation *i) {
  int r = run_command(i, i->panel, "stop", NULL, NULL, NULL);
  int s = run_command(i, i->m.init, "stop", NULL, NULL, NULL);
  if (!i->keenetic) {
    run_command(i, i->panel, "disable", NULL, NULL, NULL);
    run_command(i, i->m.init, "disable", NULL, NULL, NULL);
  }
  return r || s ? -1 : 0;
}
bool owner_valid(struct installation *i) {
  if (!i->owner || strcmp(m_str(i->owner, "product"), "SmartDNS Manager") ||
      strcmp(m_str(i->owner, "layout"), "c11-clean-v1") ||
      strcmp(m_str(i->owner, "platform"), i->keenetic ? "keenetic" : "openwrt"))
    return false;
  char target[128];
  snprintf(target, sizeof(target), "%s", m_str(i->owner, "target"));
  char *port = strrchr(target, ':');
  if (!port || strcmp(port, ":5354"))
    return false;
  *port = 0;
  uint8_t ip[4];
  return inet_pton(AF_INET, target, ip) == 1 &&
         (i->keenetic ? (ip[0] && ip[0] != 127 && ip[0] < 224)
                      : !strcmp(target, "127.0.0.1"));
}

/* An init stop hook may be asynchronous or have its exit status ignored.
 * Require explicit readback before deleting the installed recovery tools. */
static int clear_isolation(struct installation *i) {
  if (run_command(i, i->m.init, i->keenetic ? "isolation-off" : "isolation",
                  i->keenetic ? NULL : "off", NULL, NULL))
    return m_error(&i->m, "Не удалось подтвердить очистку правил изоляции SmartDNS. Повторите операцию после освобождения файрвола.");
  return 0;
}

static int finish_uninstall(struct installation *i) {
  if (clear_isolation(i) || stop_services(i)) return -1;
  return cleanup(i);
}

static int uninstall_owned(struct installation *i, bool yes) {
  if (!yes) {
    m_error(&i->m, "Для полного удаления укажите --yes");
    return -1;
  }
  if (!owner_valid(i)) {
    m_error(&i->m, "Собственная чистая установка не найдена");
    return -1;
  }
  snprintf(i->m.address, sizeof(i->m.address), "%s",
           m_str(i->owner, "target"));
  char *port = strrchr(i->m.address, ':');
  if (!port) {
    m_error(&i->m, "Повреждён журнал установки");
    return -1;
  }
  if (validate_files(i, true))
    return recover_changed_files(i);
  if (restore_original_dns(i, false))
    return -1;
  if (finish_uninstall(i))
    return -1;
  puts("SmartDNS Manager полностью удалён. Исходные настройки DNS "
       "восстановлены.");
  return 0;
}

static int preflight_install(struct installation *i, const char *lan) {
  const char *occupied[] = {i->bin,   i->m.conf, i->m.init,
                            i->panel, i->m.dir,  i->owner_path};
  for (size_t n = 0; n < 6; n++) {
    struct stat occupied_stat;
    if (!lstat(occupied[n], &occupied_stat)) {
      m_error(&i->m,
              "Место занято: %s. Для установленной версии 0.6.x используйте --update.",
              occupied[n]);
      return -1;
    }
  }
  if (i->keenetic) {
    uint8_t ip[4];
    if (inet_pton(AF_INET, lan, ip) != 1 || !ip[0] || ip[0] == 127 ||
        ip[0] >= 224) {
      m_error(&i->m, "Нужен LAN IPv4 роутера");
      return -1;
    }
    snprintf(i->m.address, sizeof(i->m.address), "%s:5354", lan);
  } else
    snprintf(i->m.address, sizeof(i->m.address), "127.0.0.1:5354");
  if (free_port(5354) || free_port(8092)) {
    m_error(&i->m, "Порт 5354 или 8092 занят");
    return -1;
  }
  if (validate_files(i, false))
    return -1;
  char package_meta[4352];
  snprintf(package_meta, sizeof(package_meta), "%s/platform.txt", i->package);
  size_t pn;
  char *meta = m_read(package_meta, 128, &pn);
  if (!meta || strncmp(meta, i->keenetic ? "keenetic " : "openwrt ",
                       i->keenetic ? 9 : 8)) {
    free(meta);
    m_error(&i->m, "Пакет для другой платформы");
    return -1;
  }
  free(meta);
  /* The package launcher already exercises its ABI; retain an architecture
   * check for direct CLI use. */
  const char *architecture =
#if defined(__aarch64__)
      "arm64";
#elif defined(__arm__)
      "armv7";
#elif defined(__mips__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
      "mipsle";
#elif defined(__mips__)
      "mips";
#else
      "amd64";
#endif
  meta = m_read(package_meta, 128, &pn);
  char package_platform[32], package_arch[32];
  bool arch_ok =
      meta && sscanf(meta, "%31s %31s", package_platform, package_arch) == 2 &&
      !strcmp(package_arch, architecture);
  free(meta);
  if (!arch_ok) {
    m_error(&i->m, "Пакет для другого процессора");
    return -1;
  }
  struct statvfs fs;
  const char *fs_path = i->keenetic ? "/opt" : "/usr/sbin";
  if (statvfs(fs_path, &fs) ||
      (uint64_t)fs.f_bavail * fs.f_frsize < 6ULL << 20) {
    m_error(&i->m, "Нужно не менее 6 МиБ свободного места");
    return -1;
  }
  return 0;
}

static int prepare_owner(struct installation *i, const char *lan, bool home_profile, bool priority) {
  i->owner = json_object_new_object();
  m_text(i->owner, "product", "SmartDNS Manager");
  m_text(i->owner, "layout", "c11-clean-v1");
  m_text(i->owner, "version", SMARTDNS_VERSION);
  m_text(i->owner, "platform", i->keenetic ? "keenetic" : "openwrt");
  m_text(i->owner, "target", i->m.address);
  if (i->keenetic) {
    if (home_profile && home_prepare(i,lan)) return -1;
    if (priority && priority_prepare(i)) return -1;
    if (priority && !independent_dns(i)) {
      m_error(&i->m,"Не подтверждён независимый резервный DNS для локального DoT");
      return -1;
    }
    m_flag(i->owner,"priority",priority);
    m_flag(i->owner, "registration_only", !priority);
    if (registration_present(i) != 0) {
      m_error(
          &i->m,
          "Не удалось подтвердить, что адрес SmartDNS свободен в KeeneticOS");
      return -1;
    }
  }
  char manifest_path[4352];
  snprintf(manifest_path, sizeof(manifest_path), "%s/manifest.json",
           i->package);
  J *manifest = m_json_file(manifest_path),
    *expected_files = json_object_new_object();
  const char *from[] = {"bin/smartdns-manager", "services/smartdns-dns",
                        "services/smartdns-manager"};
  const char *to[] = {i->bin, i->m.init, i->panel};
  for (size_t n = 0; n < 3; n++)
    m_text(expected_files, to[n], m_str(manifest, from[n]));
  if (manifest)
    json_object_put(manifest);
  m_add(i->owner, "files", expected_files);
  if (!i->keenetic) {
    if (capture_dns(i) || verify_original_dns(i))
      return -1;
    const char *recovery[] = {"1.1.1.1:53", "77.88.8.8:53", "8.8.8.8:53"};
    J *checks = json_object_new_object();
    for (unsigned n = 0; n < 3; n++) {
      unsigned transports = recovery_probe(recovery[n]);
      J *entry = json_object_new_object();
      m_flag(entry, "udp", (transports & 1) != 0);
      m_flag(entry, "tcp", (transports & 2) != 0);
      m_add(checks, recovery[n], entry);
    }
    m_add(i->owner, "recovery_transports", checks);
  }
  if (m_json_save(i->owner_path, i->owner))
    return -1;
  return 0;
}

static int install_payload(struct installation *i, bool priority) {
  if (priority && priority_identity(i)) return -1;
  if (copy_file(i, "bin/smartdns-manager", i->bin) ||
      copy_file(i, "services/smartdns-dns", i->m.init) ||
      copy_file(i, "services/smartdns-manager", i->panel))
    return -1;
  char seed[4352];
  snprintf(seed, sizeof(seed), "%s/seed/russiafancy.hosts", i->package);
  char *init_args[] = {i->bin,   "init", "--data", i->m.dir,
                       "--seed", seed,   NULL};
  if (m_exec(i->bin, init_args, NULL, 30))
    return -1;
  char manifest_path[4352];
  snprintf(manifest_path, sizeof(manifest_path), "%s/manifest.json",
           i->package);
  J *manifest = m_json_file(manifest_path);
  if (!manifest)
    return -1;
  {
    json_object_object_foreach(manifest, relative, checksum) {
      (void)checksum;
      if (strcmp(relative, "LICENSE") && strncmp(relative, "licenses/", 9) &&
          strncmp(relative, "certificates/", 13))
        continue;
      char source[4352], destination[4096];
      snprintf(source, sizeof(source), "%s/%s", i->package, relative);
      m_path(&i->m, destination, relative);
      size_t size;
      char *contents = m_read(source, 2 << 20, &size);
      int failed = contents ? m_write(destination, contents, size) : -1;
      free(contents);
      if (failed) {
        json_object_put(manifest);
        return -1;
      }
    }
  }
  json_object_put(manifest);
  return 0;
}

static int initial_config(struct installation *i) {
  struct buffer conf = {0};
  m_printf(&conf,
           "# SmartDNS Manager " SMARTDNS_VERSION
           "\nlisten %s\nhosts %s/active.hosts\ndns_profile "
           "normal\ngateway_local true\ngateway_fallback false\n",
           i->m.address, i->m.dir);
  const char *initial = getenv("SDM_INITIAL_UPSTREAM");
  if (initial && *initial) {
    struct upstream server;
    if (strpbrk(initial, "\r\n\t ") || upstream_init(&server, initial)) {
      free(conf.data);
      m_error(&i->m, "Неверный начальный DNS URL");
      return -1;
    }
    upstream_free(&server);
    m_printf(&conf, "upstream %s\n", initial);
  } else {
    m_printf(&conf, "upstream %s\n", SDM_DEFAULT_UPSTREAM);
    for (size_t n = 0; n < sizeof(sdm_default_fallbacks) / sizeof(*sdm_default_fallbacks); n++)
      m_printf(&conf, "fallback %s\n", sdm_default_fallbacks[n]);
  }
  bootstrap_config(i, &conf);
  m_printf(&conf, "cache_size 4096\nmax_ttl 86400\nlog info\n");
  int saved = m_write(i->m.conf, conf.data, conf.size);
  free(conf.data);
  if (saved)
    return -1;
  return 0;
}

static int record_files(struct installation *i) {
  J *files = json_object_new_object();
  const char *installed[] = {i->bin, i->m.init, i->panel};
  for (unsigned n = 0; n < 3; n++) {
    size_t size;
    char *data = m_read(installed[n], 24 << 20, &size);
    if (!data) {
      json_object_put(files);
      return -1;
    }
    char hash[65];
    m_hash(data, size, hash);
    free(data);
    m_text(files, installed[n], hash);
  }
  m_add(i->owner, "files", files);
  if (m_json_save(i->owner_path, i->owner))
    return -1;
  return 0;
}

static int activate_services(struct installation *i, const char *lan, bool home_profile, bool priority, bool pin_clients) {
  if (clear_isolation(i)) return -1;
  if (!i->keenetic && (run_command(i, i->m.init, "enable", NULL, NULL, NULL) ||
                       run_command(i, i->panel, "enable", NULL, NULL, NULL)))
    return -1;
  if (m_service(&i->m, "start") || m_verify(&i->m, NULL))
    return -1;
  if (home_profile && !resolver_answers(i->m.address)) {
    m_error(&i->m,"Внешний DNS не отвечает через SmartDNS. Профиль домашней сети не изменён. Укажите рабочий сервер через SDM_INITIAL_UPSTREAM.");
    return -1;
  }
  if (!i->keenetic) {
    bool dns_ok = false;
    for (unsigned n = 0; n < 3; n++) {
      if (!plain_probe(i->m.address)) {
        dns_ok = true;
        break;
      }
    }
    if (!dns_ok) {
      m_error(&i->m, "Внешние DNS-серверы не отвечают");
      return -1;
    }
  }
  m_flag(i->owner, "dns_touched", true);
  if (m_json_save(i->owner_path, i->owner) || route_dns(i, true) ||
      (pin_clients && home_clients(i,false)))
    return -1;
  if (priority && !priority_ready()) {
    m_error(&i->m,"Keenetic не подтвердил маршрут через локальный DoT");
    return -1;
  }
  char system[320];
  snprintf(system, sizeof(system), "%s:53", i->keenetic ? lan : "127.0.0.1");
  if (!home_profile && !priority && m_verify(&i->m, system)) {
    if (!i->keenetic) {
      m_error(&i->m, "Системный DNS обходит SmartDNS; установка отменена");
      return -1;
    }
    fprintf(stderr, "SmartDNS зарегистрирован. Штатный DNS пока не подтвердил "
                    "передачу запросов в SmartDNS. Проверьте настройки DoH/DoT "
                    "и других DNS в KeeneticOS.\n");
  }
  if (run_command(i, i->panel, "start", NULL, NULL, NULL))
    return -1;
  m_flag(i->owner, "committed", true);
  if (m_json_save(i->owner_path, i->owner))
    return -1;
  printf("SmartDNS Manager " SMARTDNS_VERSION
         " установлен. Панель: http://%s:8092/\n",
         i->keenetic ? lan : "LAN_IP");
  return 0;
}

int m_install_main(int argc, char **argv) {
  struct installation *i = calloc(1, sizeof(*i));
  if (!i)
    return 1;
  i->lockfd = -1;
  bool removing = argc > 1 && !strcmp(argv[1], "uninstall"), yes = false;
  bool home_profile = false, pin_clients = false, priority = false;
  bool sync_clients = argc > 1 && !strcmp(argv[1],"home-clients");
  bool updating = argc > 1 && !strcmp(argv[1], "update");
  i->keenetic = access("/etc/openwrt_release", F_OK) != 0;
  bool setting = argc > 1 && !strcmp(argv[1],"priority-setting");
  if (setting && (argc!=3 || (strcmp(argv[2],"on") && strcmp(argv[2],"off")))) {
    free(i);
    return 2;
  }
  const char *lan = "", *platform = "";
  snprintf(i->package, sizeof(i->package), ".");
  for (int n = setting ? argc : 2; n < argc; n++) {
    if (!strcmp(argv[n], "--package") && n + 1 < argc)
      snprintf(i->package, sizeof(i->package), "%s", argv[++n]);
    else if (!strcmp(argv[n], "--lan-ip") && n + 1 < argc)
      lan = argv[++n];
    else if (!strcmp(argv[n], "--platform") && n + 1 < argc)
      platform = argv[++n];
    else if (!strcmp(argv[n], "--priority"))
      priority = true;
    else if (!strcmp(argv[n], "--home-profile"))
      home_profile = true;
    else if (!strcmp(argv[n], "--home-clients"))
      pin_clients = true;
    else if (!strcmp(argv[n], "--yes"))
      yes = true;
    else {
      fprintf(stderr, "Неизвестный параметр установщика: %s\n", argv[n]);
      free(i);
      return 2;
    }
  }
  if (*platform) {
    if (!strcmp(platform, "keenetic"))
      i->keenetic = true;
    else if (!strcmp(platform, "openwrt"))
      i->keenetic = false;
    else {
      free(i);
      return 2;
    }
  }
  if ((priority && (home_profile || removing || sync_clients)) ||
      (pin_clients && !home_profile) || (sync_clients && (argc != 2 || !i->keenetic)) ||
      (home_profile && (!i->keenetic || updating || removing))) { free(i); return 2; }
  /* OpenWrt already installs exclusive dnsmasq routing by default. */
  bool wrt_priority_update=priority && !i->keenetic && updating;
  if (!i->keenetic) priority=false;
  snprintf(i->m.dir, sizeof(i->m.dir), "%s",
           i->keenetic ? "/opt/etc/smartdns-manager" : "/etc/smartdns-manager");
  snprintf(i->m.conf, sizeof(i->m.conf), "%s",
           i->keenetic ? "/opt/etc/smartdns.conf" : "/etc/smartdns.conf");
  snprintf(i->m.init, sizeof(i->m.init), "%s",
           i->keenetic ? "/opt/etc/init.d/S56smartdns-dns"
                       : "/etc/init.d/smartdns-dns");
  snprintf(i->panel, sizeof(i->panel), "%s",
           i->keenetic ? "/opt/etc/init.d/S57smartdns-manager"
                       : "/etc/init.d/smartdns-manager");
  snprintf(i->bin, sizeof(i->bin), "%s",
           i->keenetic ? "/opt/sbin/smartdns-manager"
                       : "/usr/sbin/smartdns-manager");
  snprintf(i->owner_path, sizeof(i->owner_path), "%s",
           i->keenetic ? "/opt/var/lib/smartdns-manager-install/owner.json"
                       : "/etc/smartdns-manager-install/owner.json");
  int result = -1;
  bool changed = false;
  if (geteuid() != 0) {
    m_error(&i->m, "Запустите установку от root");
    goto done;
  }
  mkdir(i->keenetic ? "/opt/var/lock" : "/var/lock", 0700);
  i->lockfd = open(i->keenetic ? "/opt/var/lock/smartdns-manager-install.lock"
                               : "/var/lock/smartdns-manager-install.lock",
                   O_RDWR | O_CREAT | O_CLOEXEC, 0600);
  if (i->lockfd < 0 || flock(i->lockfd, LOCK_EX | LOCK_NB)) {
    m_error(&i->m, "Другая операция установки уже выполняется");
    goto done;
  }
  i->lock_held = true;
  if (i->keenetic && access("/opt/etc/init.d/rc.func", F_OK)) {
    m_error(&i->m, "Entware не установлен");
    goto done;
  }
  if (!i->keenetic && (access("/etc/openwrt_release", F_OK) ||
                       access("/etc/init.d/dnsmasq", X_OK))) {
    m_error(&i->m, "Нужен OpenWrt с dnsmasq");
    goto done;
  }
  char journal[4352];
  upgrade_path(i, "owner.json", journal);
  if (setting) {
    if (!access(journal,F_OK)) m_error(&i->m,"Сначала завершите обновление менеджера");
    else {
      i->owner=m_json_file(i->owner_path);
      result=i->keenetic ? set_priority_choice(i,!strcmp(argv[2],"on")) : wrt_set_priority(i,!strcmp(argv[2],"on"));
    }
    goto done;
  }
  bool recovering = !strcmp(argv[1], "recover-upgrade");
  if (!access(journal, F_OK)) {
    i->owner = m_json_file(journal);
    if (!owner_valid(i) || !m_bool(i->owner, "committed") || upgrade_rollback(i, journal)) {
      m_error(&i->m, "Не удалось восстановить предыдущую версию после прерванного обновления");
      goto done;
    }
    if (recovering) {
      result = 0;
      goto done;
    }
    json_object_put(i->owner);
  } else if (recovering) {
    m_error(&i->m, "Журнал прерванного обновления не найден");
    goto done;
  }
  i->owner = m_json_file(i->owner_path);
  if (i->owner && owner_valid(i) && !m_bool(i->owner, "committed")) {
    recover_install(i);
    goto done;
  }
  if (owner_valid(i) && m_bool(i->owner,"auto_priority_pending") && undo_auto_priority(i)) goto done;
  if (owner_valid(i) && m_bool(i->owner,"priority_home_detach_pending") && finish_home_conversion(i)) goto done;
  if (sync_clients) {
    if (!owner_valid(i) || !m_bool(i->owner,"committed") || !m_bool(i->owner,"home_profile"))
      m_error(&i->m,"Требуется установка с домашним профилем");
    else result = home_clients(i,false);
    goto done;
  }
  if (updating) {
    result = upgrade_installation(i, journal);
    if (!result && wrt_priority_update) result=wrt_set_priority(i,true);
    else if (!result && priority) {
      if (m_bool(i->owner,"priority")) result=priority_start(i);
      else if (m_bool(i->owner,"registration_only")) result=enable_priority(i,true);
      else result=m_error(&i->m,"Для перехода требуется установка с сохранённым штатным DNS");
    }
    else if (!result && auto_priority_eligible(i)) result=enable_priority(i,false);
    goto done;
  }
  if (removing) {
    result = uninstall_owned(i, yes);
    goto done;
  }
  /* The persisted owner record is the rollback boundary. The caller retains
   * the install lock and releases the record on every exit. */
  if (preflight_install(i, lan) || prepare_owner(i, lan, home_profile, priority))
    goto done;
  changed = true;
  if (install_payload(i, priority) || initial_config(i) || record_files(i) ||
      activate_services(i, lan, home_profile, priority, pin_clients))
    goto rollback;
  result = 0;
  goto done;
rollback: {
  char failure[512];
  snprintf(failure, sizeof(failure), "%s",
           *i->m.error ? i->m.error : "ошибка запуска");
  bool restored = !m_bool(i->owner, "dns_touched") || !restore_original_dns(i, true);
  if (restored && !stop_services(i))
    cleanup(i);
  m_error(&i->m, "Установка отменена: %s%s", failure,
          restored ? "; исходный DNS восстановлен"
                   : "; восстановите DNS по журналу owner.json");
}
done:
  if (result)
    fprintf(stderr, "SmartDNS Manager: %s\n",
            *i->m.error ? i->m.error : "операция не выполнена");
  if (result && changed && !access(i->owner_path, F_OK))
    fprintf(stderr, "Журнал установки: %s\n", i->owner_path);
  if (i->owner)
    json_object_put(i->owner);
  if (i->lockfd >= 0) {
    close(i->lockfd);
  }
  free(i);
  return result ? 1 : 0;
}
