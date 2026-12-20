/* SPDX-License-Identifier: MIT */
#include "manager.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/pem.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/wait.h>
#include <unistd.h>

#define REPOSITORY "https://github.com/shurshick/SmartDNS_Manager"
#define RELEASE_API "https://api.github.com/repos/shurshick/SmartDNS_Manager/releases/latest"
#define UPDATE_LIMIT (8U << 20)
#define RELEASE_LIMIT (512U << 10)
#define STATE_FILE "manager-update.json"
#define LOCK_FILE "manager-update.lock"
#define REMOVE_CONFIRMATION "УДАЛИТЬ"

/* Keenetic and OpenWrt store the router's POSIX timezone in /etc/TZ.
 * The static musl binary does not read that file automatically. */
static pthread_mutex_t router_clock_lock=PTHREAD_MUTEX_INITIALIZER;
static struct stat clock_zone_stat;
static bool clock_initialized,clock_seen,clock_present,clock_valid;
static char clock_fallback[256];

static bool refresh_router_zone(void) {
  if (!clock_initialized) {
    const char *inherited=getenv("TZ");
    snprintf(clock_fallback,sizeof(clock_fallback),"%s",
             inherited && strlen(inherited)<sizeof(clock_fallback) ? inherited : ":/etc/localtime");
    /* Establish the environment entry before the service starts its threads. */
    if (!inherited && setenv("TZ",clock_fallback,0)) return false;
    clock_initialized=true;
  }
  struct stat st;
  bool present=!stat("/etc/TZ",&st);
  if (!present && errno!=ENOENT && errno!=ENOTDIR) return false;
  if (clock_seen && present==clock_present &&
      (!present || (st.st_dev==clock_zone_stat.st_dev && st.st_ino==clock_zone_stat.st_ino &&
       st.st_size==clock_zone_stat.st_size && st.st_mtim.tv_sec==clock_zone_stat.st_mtim.tv_sec &&
       st.st_mtim.tv_nsec==clock_zone_stat.st_mtim.tv_nsec && st.st_ctim.tv_sec==clock_zone_stat.st_ctim.tv_sec &&
       st.st_ctim.tv_nsec==clock_zone_stat.st_ctim.tv_nsec))) return clock_valid;
  clock_seen=true;
  clock_present=present;
  if (present) clock_zone_stat=st;
  clock_valid=false;
  char *configured=NULL;
  const char *zone=clock_fallback;
  if (present) {
    size_t size=0;
    if (!S_ISREG(st.st_mode) || st.st_size>255) return false;
    configured=m_read("/etc/TZ",255,&size);
    if (!configured) { clock_seen=false; return false; }
    while (size && (configured[size-1]=='\n' || configured[size-1]=='\r')) configured[--size]=0;
    bool valid=size!=0;
    for (size_t i=0;i<size;i++)
      if ((unsigned char)configured[i]<=32 || (unsigned char)configured[i]>=127) valid=false;
    if (!valid) { free(configured); return false; }
    zone=configured;
  }
  if (!setenv("TZ",zone,1)) { tzset(); clock_valid=true; }
  else clock_seen=false;
  free(configured);
  return clock_valid;
}

static bool router_times(time_t now,struct tm *local,time_t last,struct tm *previous) {
  pthread_mutex_lock(&router_clock_lock);
  bool ok=refresh_router_zone() && localtime_r(&now,local) &&
      (!previous || localtime_r(&last,previous));
  pthread_mutex_unlock(&router_clock_lock);
  return ok;
}

void m_router_clock_init(void) {
  struct tm local;
  router_times(time(NULL),&local,0,NULL);
}

extern const unsigned char smartdns_update_public_key[];
extern const size_t smartdns_update_public_key_size;
static void respond(struct response *, int, J *);

struct update_platform {
  const char *name, *arch, *data, *owner, *binary;
};

static struct update_platform platform(void) {
#if defined(__aarch64__)
  const char *arch = "arm64";
#elif defined(__arm__)
  /* ARMv7 is the only 32-bit ARM release target. */
  const char *arch = "armv7";
#elif defined(__mips__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
  const char *arch = "mipsle";
#elif defined(__mips__)
  const char *arch = "mips";
#elif defined(__x86_64__)
  const char *arch = "amd64";
#else
  const char *arch = "";
#endif
  if (!access("/etc/openwrt_release", F_OK))
    return (struct update_platform){"openwrt", arch, "/etc/smartdns-manager",
        "/etc/smartdns-manager-install/owner.json", "/usr/sbin/smartdns-manager"};
  if (!access("/opt/etc/init.d/rc.func", F_OK) &&
      (!strcmp(arch, "arm64") || !strncmp(arch, "mips", 4)))
    return (struct update_platform){"keenetic", arch, "/opt/etc/smartdns-manager",
        "/opt/var/lib/smartdns-manager-install/owner.json", "/opt/sbin/smartdns-manager"};
  return (struct update_platform){0};
}

static bool supported(const struct update_platform *p, const char *data) {
  if (!p->name || !*p->arch || strcmp(data, p->data) || geteuid() ||
      access(p->binary, X_OK))
    return false;
  J *owner = m_json_file(p->owner);
  bool yes = owner && !strcmp(m_str(owner, "product"), "SmartDNS Manager") &&
             !strcmp(m_str(owner, "layout"), "c11-clean-v1") &&
             !strcmp(m_str(owner, "platform"), p->name) && m_bool(owner, "committed");
  if (owner)
    json_object_put(owner);
  return yes;
}

struct version {
  unsigned base[3], test;
};

static bool version_number(const char **cursor, unsigned *out) {
  const char *start = *cursor, *p = start;
  unsigned n = 0;
  while (*p >= '0' && *p <= '9' && p - start < 6)
    n = n * 10 + (unsigned)(*p++ - '0');
  if (p == start || (p - start > 1 && *start == '0')) return false;
  *out = n;
  *cursor = p;
  return true;
}

static bool parse_version(const char *p, struct version *out) {
  for (size_t i = 0; i < 3; i++) {
    if (!version_number(&p, &out->base[i])) return false;
    if (i < 2 && *p++ != '.') return false;
  }
  out->test = 0;
  if (!*p) return true;
  if (strncmp(p, "-test.", 6)) return false;
  p += 6;
  return version_number(&p, &out->test) && out->test && !*p;
}

static bool stable_version(const char *text) {
  struct version v;
  return parse_version(text, &v) && !v.test;
}

static bool newer(const char *version, const char *current) {
  struct version candidate, installed;
  if (!parse_version(version, &candidate) || !parse_version(current, &installed))
    return false;
  for (size_t i = 0; i < 3; i++)
    if (candidate.base[i] != installed.base[i])
      return candidate.base[i] > installed.base[i];
  return installed.test && (!candidate.test || candidate.test > installed.test);
}

/* The SD gzip extra field contains an Ed25519 signature of the SHA-256
 * digest of the original gzip stream, with this field removed. */
static bool signed_package(const char *path) {
  FILE *file = fopen(path, "rb");
  if (!file)
    return false;
  unsigned char header[80], digest[32], block[16384];
  struct stat st;
  const unsigned char extra[] = {68, 0, 'S', 'D', 64, 0};
  bool valid = !fstat(fileno(file), &st) && S_ISREG(st.st_mode) &&
      st.st_size > (off_t)sizeof(header) && st.st_size <= UPDATE_LIMIT &&
      fread(header, 1, sizeof(header), file) == sizeof(header) &&
      header[0] == 0x1f && header[1] == 0x8b && header[2] == 8 &&
      header[3] == 4 && !memcmp(header + 10, extra, sizeof(extra));
  if (!valid) {
    fclose(file);
    return false;
  }
  header[3] = 0;
  EVP_MD_CTX *ctx = EVP_MD_CTX_new();
  valid = ctx && EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) == 1 &&
      EVP_DigestUpdate(ctx, header, 10) == 1;
  size_t total = sizeof(header), size;
  while (valid && (size = fread(block, 1, sizeof(block), file)) != 0) {
    total += size;
    valid = total <= UPDATE_LIMIT && EVP_DigestUpdate(ctx, block, size) == 1;
  }
  unsigned digest_size = 0;
  valid = valid && !ferror(file) && total == (size_t)st.st_size &&
      EVP_DigestFinal_ex(ctx, digest, &digest_size) == 1 && digest_size == sizeof(digest);
  fclose(file);
  BIO *pem = valid ? BIO_new_mem_buf(smartdns_update_public_key,
                                    (int)smartdns_update_public_key_size) : NULL;
  EVP_PKEY *key = pem ? PEM_read_bio_PUBKEY(pem, NULL, NULL, NULL) : NULL;
  valid = key && EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, key) == 1 &&
      EVP_DigestVerify(ctx, header + 16, 64, digest, sizeof(digest)) == 1;
  EVP_PKEY_free(key);
  BIO_free(pem);
  EVP_MD_CTX_free(ctx);
  return valid;
}

static void package_name(const struct update_platform *p, const char *version, char name[128]) {
  snprintf(name, 128, "smartdns-manager-v%s-%s-%s.tar.gz", version, p->name, p->arch);
}

static int curl_to(const char *url, const char *path, bool metadata) {
  char *args[] = {"curl", "-q", "--proto", "=https", "--proto-redir", "=https",
    "-fLsS", "--connect-timeout", "10", "--max-time", metadata ? "20" : "120",
    "--max-filesize", metadata ? "524288" : "8388608", "-A", "SmartDNS-Manager",
    "-o", (char *)path, (char *)url, NULL};
  return m_exec("curl", args, NULL, metadata ? 23 : 123);
}

static J *result(const char *stage, const char *version, const char *message) {
  J *out = json_object_new_object();
  m_text(out, "stage", stage);
  m_text(out, "version", version);
  m_text(out, "message", message);
  return out;
}

static int write_state(const char *data, const char *stage, const char *version,
                       const char *message) {
  char path[4352];
  snprintf(path, sizeof(path), "%s/" STATE_FILE, data);
  J *value = result(stage, version, message);
  m_num(value, "updated_at", time(NULL));
  int saved = m_json_save(path, value);
  json_object_put(value);
  return saved;
}

static int update_lock(const char *data) {
  char path[4352];
  snprintf(path, sizeof(path), "%s/" LOCK_FILE, data);
  return open(path, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
}

static J *update_status(const struct update_platform *p, const char *data) {
  bool enabled = supported(p, data);
  J *out = NULL;
  bool busy = false;
  if (enabled) {
    char path[4352];
    snprintf(path, sizeof(path), "%s/" STATE_FILE, data);
    int lock = update_lock(data);
    if (lock >= 0) {
      busy = flock(lock, LOCK_EX | LOCK_NB) && (errno == EWOULDBLOCK || errno == EAGAIN);
      out = m_json_file(path);
      close(lock);
    }
  }
  if (!out)
    out = result("idle", "", "");
  const char *stage = m_str(out, "stage");
  if (!busy && !strcmp(stage, "removing")) {
    m_text(out, "stage", "failed");
    m_text(out, "message", "Удаление прервано. Проверьте службы роутера.");
  } else if (!busy && (!strcmp(stage, "queued") || !strcmp(stage, "downloading") ||
                !strcmp(stage, "verifying") || !strcmp(stage, "installing"))) {
    m_text(out, "stage", "failed");
    m_text(out, "message", "Обновление прервано. Проверьте текущую версию.");
  }
  time_t now = time(NULL);
  struct tm local;
  char clock[6];
  if (router_times(now,&local,0,NULL) && strftime(clock, sizeof(clock), "%H:%M", &local))
    m_text(out, "router_time", clock);
  m_flag(out, "supported", enabled);
  m_flag(out, "busy", busy);
  m_text(out, "current", SMARTDNS_VERSION);
  if (enabled) {
    char label[32];
    snprintf(label, sizeof(label), "%s / %s", p->name, p->arch);
    m_text(out, "platform", label);
  }
  return out;
}

static J *check_release(const struct update_platform *p) {
  char path[] = "/tmp/smartdns-release.XXXXXX";
  int fd = mkstemp(path);
  if (fd < 0)
    return result("unavailable", "", "Не удалось создать временный файл проверки.");
  close(fd);
  size_t size;
  char *body = curl_to(RELEASE_API, path, true) ? NULL : m_read(path, RELEASE_LIMIT, &size);
  unlink(path);
  J *release = body ? m_json_parse(body) : NULL;
  free(body);
  const char *tag = m_str(release, "tag_name");
  J *out = NULL;
  if (*tag == 'v' && stable_version(tag + 1) && !m_bool(release, "draft") &&
      !m_bool(release, "prerelease")) {
    const char *version = tag + 1;
    if (!newer(version, SMARTDNS_VERSION)) {
      out = result("current", version, "Установлена актуальная версия.");
    } else {
      char name[128];
      package_name(p, version, name);
      J *assets = m_get(release, "assets");
      size_t count = assets && json_object_is_type(assets, json_type_array) ?
          json_object_array_length(assets) : 0;
      for (size_t i = 0; i < count; i++) {
        if (!strcmp(m_str(json_object_array_get_idx(assets, i), "name"), name)) {
          out = result("available", version, "Доступно обновление.");
          break;
        }
      }
      if (!out)
        out = result("unavailable", version, "В выпуске пока нет пакета для этой платформы.");
    }
  }
  if (release)
    json_object_put(release);
  return out ? out : result("unavailable", "", "GitHub недоступен. Можно загрузить пакет вручную.");
}

static void remove_work(const char *path) {
  char *args[] = {"rm", "-rf", "--", (char *)path, NULL};
  m_exec("rm", args, NULL, 15);
}

static int run_update(const struct update_platform *p, const char *work,
                      const char *target) {
  char archive[256], extracted[256], path[512], discovered[40] = "";
  const char *message;
  char recovery_message[512];
  bool keep_work = false, ok = false;
  snprintf(archive, sizeof(archive), "%s/package.tar.gz", work);
  snprintf(extracted, sizeof(extracted), "%s/package", work);
  if (*target) {
    char name[128], url[300];
    package_name(p, target, name);
    snprintf(url, sizeof(url), REPOSITORY "/releases/download/v%s/%s", target, name);
    write_state(p->data, "downloading", target, "Скачивается пакет с GitHub…");
    if (curl_to(url, archive, false)) {
      message = "Не удалось скачать пакет. Попробуйте загрузить архив вручную.";
      goto done;
    }
  }
  write_state(p->data, "verifying", target, "Проверяется подпись пакета…");
  if (!signed_package(archive)) {
    message = "Подпись пакета не подтверждена. Выберите официальный архив формата .tar.gz.";
    goto done;
  }
  char *unpack[] = {"tar", "-xzf", archive, "-C", extracted, NULL};
  if (mkdir(extracted, 0700) || m_exec("tar", unpack, NULL, 30)) {
    message = "Не удалось распаковать пакет. Проверьте свободное место во временном разделе.";
    goto done;
  }
  size_t size;
  snprintf(path, sizeof(path), "%s/platform.txt", extracted);
  char *actual = m_read(path, 64, &size);
  char wanted[64];
  snprintf(wanted, sizeof(wanted), "%s %s\n", p->name, p->arch);
  bool platform_ok = actual && size == strlen(wanted) && !memcmp(actual, wanted, size);
  free(actual);
  if (!platform_ok) {
    message = "Архив предназначен для другой платформы или архитектуры.";
    goto done;
  }
  snprintf(path, sizeof(path), "%s/version.txt", extracted);
  actual = m_read(path, sizeof(discovered) - 1, &size);
  if (actual && size > 1 && actual[size - 1] == '\n' && !memchr(actual, 0, size - 1))
    memcpy(discovered, actual, size - 1);
  free(actual);
  if (!newer(discovered, SMARTDNS_VERSION) || (*target && strcmp(target, discovered))) {
    message = "Версия пакета должна быть новее установленной и совпадать с выбранным выпуском.";
    goto done;
  }
  snprintf(path, sizeof(path), "%s/bin/smartdns-manager", extracted);
  struct buffer output = {0};
  char *version_args[] = {path, "-version", NULL};
  snprintf(wanted, sizeof(wanted), "SmartDNS Manager %s\n", discovered);
  bool executable_ok = !m_exec(path, version_args, &output, 8) &&
       output.data && !strcmp(output.data, wanted);
  free(output.data);
  if (!executable_ok) {
    message = "Исполняемый файл пакета не соответствует версии или архитектуре.";
    goto done;
  }
  if (write_state(p->data, "installing", discovered, "Установка обновления. Панель может временно отключиться.")) {
    message = "Не удалось сохранить статус установки.";
    goto done;
  }
  char *install[] = {path, "update", "--package", extracted, "--platform", (char *)p->name, NULL};
  output = (struct buffer){0};
  ok = !m_exec(path, install, &output, 240);
  message = ok ? "Менеджер обновлён. Настройки и правила сохранены." :
    output.data && strstr(output.data, "Предыдущая версия восстановлена") ?
    "Установка не прошла проверку. Предыдущая версия восстановлена." :
    "Установка не завершена. Проверьте состояние службы или повторите обновление через SSH.";
  free(output.data);
  if (!ok) {
    char journal[512];
    const char *slash = strrchr(p->owner, '/');
    snprintf(journal, sizeof(journal), "%.*s/upgrade/owner.json", (int)(slash - p->owner), p->owner);
    if (!access(journal, F_OK)) {
      char *recover[] = {path, "recover-upgrade", "--platform", (char *)p->name, NULL};
      if (!m_exec(path, recover, NULL, 240))
        message = "Установка прервана. Предыдущая версия восстановлена.";
      else {
        keep_work = true;
        snprintf(recovery_message, sizeof(recovery_message), "Откат не завершён. Проверенный пакет сохранён в %s", work);
        message = recovery_message;
      }
    }
  }
done:
  write_state(p->data, ok ? "done" : "failed", *discovered ? discovered : target, message);
  if (!keep_work) remove_work(work);
  return ok ? 0 : 1;
}

static int removal_result(const struct update_platform *p, int client) {
  char *args[] = {(char *)p->binary, "uninstall", "--yes", "--platform",
                  (char *)p->name, NULL};
  struct buffer output = {0};
  bool removed = !m_exec(args[0], args, &output, 240);
  const char *message = removed ? "SmartDNS Manager удалён." :
    output.data && strstr(output.data, "Не удалось подтвердить очистку правил изоляции") ?
    "Удаление остановлено. Не удалось подтвердить очистку правил изоляции SmartDNS. Повторите удаление позже." :
    output.data && strstr(output.data, "Не удалось восстановить настройки штатного DNS") ?
    "Роутер не принял исходные настройки DNS. SmartDNS и его данные сохранены." :
    "Удаление не завершилось. Проверьте состояние служб через SSH.";
  if (!removed && !access(p->owner, F_OK) && !access(p->data, F_OK))
    write_state(p->data, "failed", "", message);
  struct response response = {0};
  respond(&response, removed ? 200 : 409,
          result(removed ? "removed" : "failed", "", message));
  m_http_reply(client, &response);
  free(response.body.data);
  free(output.data);
  return removed ? 0 : 1;
}

static int inherited_fd(const char *text) {
  char *end;
  long fd = strtol(text, &end, 10);
  return *end || fd < 3 || fd > 65535 ||
      fcntl((int)fd, F_SETFD, FD_CLOEXEC) ? -1 : (int)fd;
}

int m_update_main(int argc, char **argv) {
  if (argc == 3 && !strcmp(argv[1], "verify-update-package"))
    return signed_package(argv[2]) ? 0 : 1;
  struct update_platform p = platform();
  if (argc == 5 && !strcmp(argv[1], "web-uninstall")) {
    int lock = inherited_fd(argv[3]), client = inherited_fd(argv[4]);
    if (lock < 0 || client < 0 || lock == client || !supported(&p, argv[2]))
      return 2;
    return removal_result(&p, client);
  }
  if (argc == 4 && !strcmp(argv[1], "web-update") &&
      inherited_fd(argv[3]) >= 0 && supported(&p, argv[2])) {
    J *release = check_release(&p);
    const char *version = m_str(release, "version");
    const char *stage = m_str(release, "stage");
    int rc;
    char work[] = "/tmp/smartdns-update.XXXXXX";
    struct statvfs space;
    if (strcmp(stage, "available"))
      rc = write_state(p.data, stage, version, m_str(release, "message"));
    else if (statvfs("/tmp", &space) || (uint64_t)space.f_bavail * space.f_frsize < (8U << 20) ||
             !mkdtemp(work))
      rc = write_state(p.data, "failed", version, "Не удалось подготовить /tmp. Нужно 8 МиБ свободного места.");
    else
      rc = run_update(&p, work, version);
    json_object_put(release);
    return rc;
  }
  if (argc != 6 || strcmp(argv[1], "web-update"))
    return 2;
  const char prefix[] = "/tmp/smartdns-update.";
  const char *work = argv[3], *target = argv[4];
  if (strncmp(work, prefix, sizeof(prefix) - 1) ||
      strlen(work) != sizeof(prefix) - 1 + 6 || strchr(work + sizeof(prefix) - 1, '/') ||
      (*target && !stable_version(target)) || inherited_fd(argv[5]) < 0 ||
      !supported(&p, argv[2]))
    return 2;
  return run_update(&p, work, target);
}

static bool read_body(int fd, const char *prefix, size_t received, size_t length, FILE *file) {
  if (received > length || fwrite(prefix, 1, received, file) != received)
    return false;
  uint64_t deadline = dns_now_ms() + 30000;
  while (received < length && !m_manager_stopping() && dns_now_ms() < deadline) {
    char buffer[8192];
    size_t remaining = length - received;
    ssize_t n = recv(fd, buffer, remaining < sizeof(buffer) ? remaining : sizeof(buffer), 0);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0 || fwrite(buffer, 1, (size_t)n, file) != (size_t)n)
      return false;
    received += (size_t)n;
  }
  return received == length;
}

static bool launch(char *const args[], int lock, int client) {
  pid_t child = fork();
  if (child < 0)
    return false;
  if (!child) {
    if (setsid() < 0)
      _exit(1);
    pid_t worker = fork();
    if (worker != 0)
      _exit(worker < 0 ? 1 : 0);
    int null = open("/dev/null", O_RDWR);
    if (null < 0 || fcntl(lock, F_SETFD, 0) < 0 ||
        (client >= 0 && fcntl(client, F_SETFD, 0) < 0))
      _exit(1);
    for (int stream = 0; stream < 3; stream++)
      if (dup2(null, stream) < 0)
        _exit(1);
    if (null > 2)
      close(null);
    execv(args[0], args);
    _exit(127);
  }
  int status;
  pid_t ended;
  do {
    ended = waitpid(child, &status, 0);
  } while (ended < 0 && errno == EINTR);
  return ended == child && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

/* 0: exclusive access, 1: the service holds the lock, -1: other error. */
int m_manager_lock(struct manager *m) {
  char path[4096];
  m_path(m, path, "manager.lock");
  m->lockfd = open(path, O_RDWR | O_CREAT | O_CLOEXEC | O_NOFOLLOW, 0600);
  if (m->lockfd < 0)
    return -1;
  if (!flock(m->lockfd, LOCK_EX | LOCK_NB))
    return 0;
  return errno == EWOULDBLOCK ? 1 : -1;
}

/* Send only the schedule to the running panel, never the entire config. */
static bool send_schedule(const char *listen, J *schedule) {
  const char *colon = strrchr(listen, ':');
  if (!colon || !colon[1] || strspn(colon+1, "0123456789") != strlen(colon+1))
    return false;
  unsigned long port = strtoul(colon+1, NULL, 10);
  if (!port || port > 65535)
    return false;
  char host[INET6_ADDRSTRLEN], url[128];
  bool v6 = *listen == '[';
  size_t len = (size_t)(colon-listen);
  if (v6 && (len < 3 || colon[-1] != ']'))
    return false;
  if (v6) len -= 2;
  if (len >= sizeof(host))
    return false;
  memcpy(host, listen + v6, len);
  host[len] = 0;
  struct in6_addr addr;
  if (!len || !strcmp(host, "0.0.0.0"))
    strcpy(host, "127.0.0.1");
  if (v6 && !strcmp(host, "::"))
    strcpy(host, "::1");
  if (inet_pton(v6 ? AF_INET6 : AF_INET, host, &addr) != 1)
    return false;
  snprintf(url, sizeof(url), v6 ? "http://[%s]:%lu/api/update-schedule" :
           "http://%s:%lu/api/update-schedule", host, port);
  char *args[] = {"curl", "-q", "--noproxy", "*", "--interface", "lo", "-fsS",
                  "--max-time", "10", "-X", "PUT", "-H", "Content-Type: application/json",
                  "--data-binary", (char *)json_object_to_json_string(schedule), url, NULL};
  struct buffer out = {0};
  J *reply = m_exec_stdout("curl", args, &out, 12) || !out.size ? NULL : m_json_parse(out.data);
  bool ok = m_valid_schedule(reply) && m_bool(reply, "enabled") == m_bool(schedule, "enabled") &&
            m_int(reply, "minute") == m_int(schedule, "minute");
  json_object_put(reply);
  free(out.data);
  return ok;
}

int m_schedule_cli(struct manager *m, int argc, char **argv) {
  bool on = argc >= 3 && !strcmp(argv[2], "on");
  bool status = argc == 3 && !strcmp(argv[2], "status");
  if (!status && !(argc == 3 && !strcmp(argv[2], "off")) &&
      !(on && (argc == 3 || argc == 4)))
    return m_error(m, "smartdns-manager auto-update on [HH:MM] | off | status");
  int minute = -1;
  if (argc == 4) {
    const char *t = argv[3];
    if (strlen(t) != 5 || t[2] != ':' || strspn(t, "0123456789") != 2 ||
        strspn(t+3, "0123456789") != 2 || atoi(t) > 23 || atoi(t+3) > 59)
      return m_error(m, "Время проверки должно быть от 00:00 до 23:59");
    minute = atoi(t)*60 + atoi(t+3);
  }
  int running = m_manager_lock(m);
  if (running < 0)
    return m_error(m, "Не удалось открыть каталог менеджера. Проверьте установку и права root.");
  char path[4096];
  m_path(m, path, "config.json");
  m->config = m_json_file(path);
  J *old = m_get(m->config, "manager_update");
  if (m_int(m->config, "schema") != 1 || (old && !m_valid_schedule(old)))
    return m_error(m, "Проверьте config.json");
  if (minute < 0)
    minute = old ? (int)m_int(old, "minute") : 240;
  if (status)
    on = m_bool(old, "enabled");
  else {
    J *schedule = json_object_new_object();
    m_flag(schedule, "enabled", on);
    m_num(schedule, "minute", minute);
    m_add(m->config, "manager_update", schedule);
    if (running) {
      if (!send_schedule(m_str(m->config, "listen"), schedule))
        return m_error(m, "Панель не подтвердила сохранение. Проверьте её адрес и curl.");
    } else if (m_json_save(path, m->config))
      return m_error(m, "Не удалось сохранить расписание");
  }
  printf("Автообновление менеджера %s. Время проверки %02d:%02d по часам роутера.\n",
         on ? "включено" : "выключено", minute/60, minute%60);
  if (!running)
    puts("Панель остановлена. Расписание действует после запуска менеджера.");
  return 0;
}

/* Only start in the selected local minute. The detached updater owns the
 * same lock as manual installation and survives a panel restart. */
void m_update_tick(struct manager *m, time_t now) {
  J *schedule = m_get(m->config, "manager_update");
  struct tm local;
  if (m->stop || !m_bool(schedule, "enabled") || !m_valid_schedule(schedule) ||
      !router_times(now,&local,0,NULL) || local.tm_year < 125 ||
      local.tm_hour * 60 + local.tm_min != m_int(schedule, "minute"))
    return;
  struct update_platform p = platform();
  if (!supported(&p, m->dir))
    return;
  int lock = update_lock(m->dir);
  if (lock < 0)
    return;
  if (!flock(lock, LOCK_EX | LOCK_NB)) {
    char path[4352], descriptor[16];
    snprintf(path, sizeof(path), "%s/" STATE_FILE, m->dir);
    J *state = m_json_file(path);
    time_t last = m_int(state, "updated_at");
    json_object_put(state);
    struct tm prev;
    if (router_times(now,&local,last,&prev) && local.tm_year>=125 &&
        local.tm_hour*60+local.tm_min==m_int(schedule,"minute") &&
        (prev.tm_year != local.tm_year || prev.tm_yday != local.tm_yday ||
         prev.tm_hour != local.tm_hour || prev.tm_min != local.tm_min)) {
      snprintf(descriptor, sizeof(descriptor), "%d", lock);
      char *args[] = {"/proc/self/exe", "web-update", m->dir, descriptor, NULL};
      if (!write_state(m->dir, "queued", "", "Проверка обновлений по расписанию…") &&
          !launch(args, lock, -1))
        write_state(m->dir, "failed", "", "Не удалось запустить автообновление.");
    }
  }
  close(lock);
}

static void respond(struct response *response, int status, J *data) {
  response->status = status;
  response->type = "application/json; charset=utf-8";
  const char *text = json_object_to_json_string_ext(data, JSON_C_TO_STRING_PLAIN);
  m_buffer(&response->body, text, strlen(text));
  json_object_put(data);
}

static void start_removal(const char *data, int client, const char *prefix,
                          size_t received, size_t length, int lock,
                          struct response *response) {
  char answer[sizeof(REMOVE_CONFIRMATION)] = "";
  FILE *stream = fmemopen(answer, sizeof(answer), "w");
  bool confirmed = stream && length == sizeof(answer) - 1 &&
      read_body(client, prefix, received, length, stream);
  if (stream && fclose(stream))
    confirmed = false;
  if (!confirmed || memcmp(answer, REMOVE_CONFIRMATION, sizeof(answer))) {
    respond(response, 400, result("failed", "", "Введите УДАЛИТЬ для подтверждения."));
    return;
  }
  char descriptor[16], socket[16];
  snprintf(descriptor, sizeof(descriptor), "%d", lock);
  snprintf(socket, sizeof(socket), "%d", client);
  char *args[] = {"/proc/self/exe", "web-uninstall", (char *)data, descriptor, socket, NULL};
  if (write_state(data, "removing", "", "Удаление SmartDNS Manager…") ||
      !launch(args, lock, client)) {
    const char *message = "Не удалось запустить удаление.";
    write_state(data, "failed", "", message);
    respond(response, 409, result("failed", "", message));
    return;
  }
  /* The detached worker answers after stopping and removing the panel. */
  response->deferred = true;
}

void m_update_http(struct manager *m, const char *method, const char *target,
                   bool approved, int fd, const char *prefix, size_t received,
                   size_t length, struct response *response) {
  const char *action = target + strlen("/api/manager-update/");
  struct update_platform p = platform();
  if (!strcmp(method, "GET") && !strcmp(action, "status") && !length && !received) {
    respond(response, 200, update_status(&p, m->dir));
    return;
  }
  if (strcmp(method, "POST") || !approved) {
    respond(response, 403, result("failed", "", !strcmp(action, "uninstall") ?
            "Откройте панель по IP-адресу роутера и подтвердите удаление." :
            "Запрос обновления отклонён."));
    return;
  }
  if (!supported(&p, m->dir)) {
    respond(response, 409, result("failed", "", "Действие доступно для установленного менеджера на роутере."));
    return;
  }
  if (!strcmp(action, "check") && !length && !received) {
    respond(response, 200, check_release(&p));
    return;
  }
  bool online = !strcmp(action, "online");
  bool upload = !strcmp(action, "upload");
  bool removing = !strcmp(action, "uninstall");
  if (!removing && ((!online && !upload) || !length ||
      length > (online ? 24U : UPDATE_LIMIT) || received > length)) {
    respond(response, 400, result("failed", "", "Неверная версия или размер файла. Допустимо до 8 МиБ."));
    return;
  }
  int lock = update_lock(m->dir);
  if (lock < 0 || flock(lock, LOCK_EX | LOCK_NB)) {
    if (lock >= 0)
      close(lock);
    respond(response, 409, result("failed", "", "Уже выполняется обновление или удаление."));
    return;
  }
  if (removing) {
    start_removal(m->dir, fd, prefix, received, length, lock, response);
    close(lock);
    return;
  }
  char work[] = "/tmp/smartdns-update.XXXXXX";
  char version[32] = "";
  bool created = false;
  const char *error = NULL;
  struct statvfs space;
  if (statvfs("/tmp", &space) || (uint64_t)space.f_bavail * space.f_frsize < (8U << 20)) {
    error = "Для обновления нужно не менее 8 МиБ свободного места в /tmp.";
  } else if (!(created = mkdtemp(work) != NULL)) {
    error = "Не удалось подготовить временную папку.";
  } else {
    char path[128];
    snprintf(path, sizeof(path), "%s/%s", work, online ? "version" : "package.tar.gz");
    FILE *file = fopen(path, "wb");
    bool received_all = file && read_body(fd, prefix, received, length, file);
    if (file && fclose(file))
      received_all = false;
    if (!received_all) {
      error = "Передача прервана. Загрузите файл ещё раз.";
    } else if (online) {
      size_t size;
      char *text = m_read(path, sizeof(version) - 1, &size);
      if (!text || size != length || memchr(text, 0, size) || !stable_version(text) || !newer(text, SMARTDNS_VERSION))
        error = "Указана неверная или уже установленная версия.";
      else
        memcpy(version, text, size);
      free(text);
    }
  }
  char descriptor[16];
  snprintf(descriptor, sizeof(descriptor), "%d", lock);
  char *args[] = {"/proc/self/exe", "web-update", m->dir, work, version, descriptor, NULL};
  if (!error && (write_state(m->dir, "queued", version, "Обновление подготовлено…") ||
                 !launch(args, lock, -1))) {
    error = "Не удалось запустить обновление.";
    write_state(m->dir, "failed", version, error);
  }
  if (error && created)
    remove_work(work);
  close(lock);
  respond(response, error ? 400 : 200,
          result(error ? "failed" : "queued", version, error ? error : "Обновление подготовлено…"));
}
