/* SPDX-License-Identifier: MIT */
#include "manager.h"
#include "priority.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <netdb.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>
#include "puff.h"
extern const unsigned char *m_asset(const char *, size_t *, size_t *, const char **);
extern const unsigned char smartdns_builtin_hosts[];
extern const size_t smartdns_builtin_hosts_size;
static struct manager *active_manager;
/* Writers and scheduled operations remain serialized. Snapshot reads also
 * exclude transactions that change the files, but may run during AI/catalog probes. */
static pthread_mutex_t operations_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t snapshot_lock = PTHREAD_MUTEX_INITIALIZER;
bool m_manager_stopping(void) { return active_manager && active_manager->stop; }
static void manager_signal(int signal) {
  (void)signal;
  if (active_manager)
    active_manager->stop = true;
}
struct http_pool {
  struct manager *manager;
  int sockets[32];
  size_t used;
  bool stop;
  pthread_mutex_t lock, body_lock;
  pthread_cond_t ready;
};
static int socket_send(int fd, const char *data, size_t n) {
  while (n) {
    ssize_t k = send(fd, data, n, MSG_NOSIGNAL);
    if (k < 0 && errno == EINTR)
      continue;
    if (k <= 0)
      return -1;
    data += k;
    n -= (size_t)k;
  }
  return 0;
}
static void send_reply(int fd, const struct response *response, FILE *file) {
  struct buffer output = {0};
  m_printf(&output,
           "HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: "
           "%zu\r\nConnection: close\r\nX-Content-Type-Options: "
           "nosniff\r\nCache-Control: no-store\r\n",
           response->status, response->status == 200 ? "OK" :
           response->status == 403 ? "Forbidden" :
           response->status == 404 ? "Not Found" :
           response->status == 503 ? "Service Unavailable" :
           response->status == 415 ? "Unsupported Media Type" : "Bad Request",
           response->type ? response->type : "application/octet-stream",
           response->body.size);
  if (response->static_asset) m_buffer(&output, "Vary: Accept-Encoding\r\n", 23);
  if (response->gzip_asset) m_buffer(&output, "Content-Encoding: gzip\r\n", 24);
  if (response->filename)
    m_printf(&output, "Content-Disposition: attachment; filename=%s\r\n",
             response->filename);
  m_buffer(&output, "\r\n", 2);
  if (!socket_send(fd, output.data, output.size)) {
    if (file) {
      char chunk[8192];
      size_t n;
      while (!m_manager_stopping() && (n = fread(chunk, 1, sizeof(chunk), file)) &&
             !socket_send(fd, chunk, n)) {}
    } else {
      socket_send(fd, response->gzip_asset ? (const char *)response->gzip_asset : response->body.data,
                  response->body.size);
    }
  }
  free(output.data);
}
void m_http_reply(int fd, const struct response *response) {
  send_reply(fd, response, NULL);
}
/* Only the address reached by this connection may serve the management API. */
static bool router_authority(int fd, const char *host, size_t size, bool allow_localhost) {
  struct sockaddr_storage address;
  socklen_t len = sizeof(address);
  char ip[INET6_ADDRSTRLEN + IF_NAMESIZE + 1], port[sizeof("65535")];
  char authority[sizeof(ip) + sizeof(port) + 3];
  if (getsockname(fd, (struct sockaddr *)&address, &len))
    return false;
  if (address.ss_family == AF_INET6) {
    const struct sockaddr_in6 *v6 = (const struct sockaddr_in6 *)&address;
    if (IN6_IS_ADDR_V4MAPPED(&v6->sin6_addr)) {
      struct sockaddr_in v4 = {.sin_family = AF_INET, .sin_port = v6->sin6_port};
      memcpy(&v4.sin_addr, &v6->sin6_addr.s6_addr[12], sizeof(v4.sin_addr));
      memcpy(&address, &v4, sizeof(v4));
      len = sizeof(v4);
    }
  }
  if (getnameinfo((struct sockaddr *)&address, len, ip, sizeof(ip), port,
                  sizeof(port), NI_NUMERICHOST | NI_NUMERICSERV))
    return false;
  const char *separator = strcmp(port, "80") ? ":" : "";
  const char *suffix = *separator ? port : "";
  int n = snprintf(authority, sizeof(authority),
                   address.ss_family == AF_INET6 ? "[%s]%s%s" : "%s%s%s",
                   ip, separator, suffix);
  if (n > 0 && (size_t)n < sizeof(authority) && size == (size_t)n &&
      !strncasecmp(host, authority, size))
    return true;
  if (!allow_localhost || (strcmp(ip, "127.0.0.1") && strcmp(ip, "::1")))
    return false;
  n = snprintf(authority, sizeof(authority), "localhost%s%s", separator, suffix);
  return n > 0 && (size_t)n < sizeof(authority) && size == (size_t)n &&
      !strncasecmp(host, authority, size);
}
static bool panel_origin(const char *origin, size_t size, const char *host, size_t host_size,
                         const char *scheme) {
  size_t prefix = strlen(scheme);
  return size == prefix + host_size && !memcmp(origin, scheme, prefix) &&
      !strncasecmp(origin + prefix, host, host_size);
}
static bool reverse_proxy_enabled(struct manager *m) {
  pthread_mutex_lock(&m->lock);
  J *value = m_get(m->config, "reverse_proxy");
  bool enabled = json_object_is_type(value, json_type_boolean) && json_object_get_boolean(value);
  pthread_mutex_unlock(&m->lock);
  return enabled;
}
static bool json_content_type(const char *value, const char *end) {
  if (memchr(value, ',', (size_t)(end - value))) return false;
  const char *parameter = memchr(value, ';', (size_t)(end - value));
  if (parameter) end = parameter;
  while (end > value && (end[-1] == ' ' || end[-1] == '\t')) end--;
  const char type[] = "application/json";
  return (size_t)(end - value) == sizeof(type) - 1 &&
      !strncasecmp(value, type, sizeof(type) - 1);
}
static void api_reject(struct response *response, int status, const char *error) {
  response->status = status;
  response->type = "application/json";
  m_printf(&response->body, "{\"error\":\"%s\"}", error);
}
static bool accepts_gzip(const char *value, const char *end) {
  while (value < end) {
    const char *next = memchr(value, ',', (size_t)(end - value));
    if (!next) next = end;
    while (value < next && (*value == ' ' || *value == '\t')) value++;
    const char *token = value;
    while (token < next && *token != ';' && *token != ' ' && *token != '\t') token++;
    if (token - value == 4 && !strncasecmp(value, "gzip", 4)) {
      while (token < next && (*token == ' ' || *token == '\t')) token++;
      if (token == next) return true;
      if (*token++ != ';') return false;
      while (token < next && (*token == ' ' || *token == '\t')) token++;
      if (next - token < 3 || (token[0] != 'q' && token[0] != 'Q') || token[1] != '=')
        return false;
      if (token[2] == '1') return true;
      if (token[2] == '0' && next - token > 4 && token[3] == '.')
        for (const char *q = token + 4; q < next && *q >= '0' && *q <= '9'; q++)
          if (*q != '0') return true;
      return false;
    }
    value = next < end ? next + 1 : end;
  }
  return false;
}

static int load_asset(struct response *response, const char *name, bool gzip) {
  size_t size = 0, plain = 0;
  const char *type = NULL;
  const unsigned char *asset = m_asset(name, &size, &plain, &type);
  if (!asset || size < 18) return -1;
  if (gzip) {
    response->static_asset = true;
    response->type = type;
    response->gzip_asset = asset;
    response->body.size = size;
    return 0;
  }
  unsigned char *decoded = malloc(plain);
  if (!decoded) return -1;
  unsigned long output_size = plain, compressed_size = size - 18;
  /* The embedded gzip header is generated without optional fields.
     puff initializes its shared tables on first use. */
  static pthread_mutex_t inflate_lock = PTHREAD_MUTEX_INITIALIZER;
  pthread_mutex_lock(&inflate_lock);
  int result = puff(decoded, &output_size, asset + 10, &compressed_size);
  pthread_mutex_unlock(&inflate_lock);
  if (result || output_size != plain || compressed_size != size - 18) {
    free(decoded);
    return -1;
  }
  response->static_asset = true;
  response->type = type;
  response->body = (struct buffer){(char *)decoded, plain, plain};
  return 0;
}

static ssize_t read_request(struct manager *m, int fd, char *out, size_t size,
                            uint64_t deadline) {
  uint64_t idle = dns_now_ms() + 5000;
  if (deadline > idle) deadline = idle;
  while (!m->stop) {
    uint64_t now = dns_now_ms();
    if (now >= deadline) break;
    struct pollfd socket = {fd, POLLIN, 0};
    int wait = deadline - now > 200 ? 200 : (int)(deadline - now);
    int ready = poll(&socket, 1, wait);
    if (!ready || (ready < 0 && errno == EINTR)) continue;
    if (ready < 0) break;
    ssize_t n = recv(fd, out, size, MSG_DONTWAIT);
    if (n >= 0) return n;
    if (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK) break;
  }
  return 0;
}

static void serve_client(struct http_pool *pool, int fd) {
  char headers[16384];
  size_t used = 0, header_size = 0;
  struct timeval timeout = {5, 0};
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
  timeout.tv_sec = 15;
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
  bool body_locked = false;
  char *body = NULL;
  struct response response = {.status = 200,
                              .type = "text/plain; charset=utf-8"};
  const uint64_t read_deadline = dns_now_ms() + 30000;
  while (used + 1 < sizeof(headers)) {
    ssize_t n = read_request(pool->manager, fd, headers + used, sizeof(headers) - used - 1, read_deadline);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0)
      goto done;
    used += (size_t)n;
    headers[used] = 0;
    char *end = strstr(headers, "\r\n\r\n");
    if (end) {
      header_size = (size_t)(end - headers) + 4;
      break;
    }
  }
  if (!header_size)
    goto done;
  char method[8], target[2048], version[16];
  if (sscanf(headers, "%7s %2047s %15s", method, target, version) != 3 ||
      target[0] != '/' ||
      (strcmp(version, "HTTP/1.1") && strcmp(version, "HTTP/1.0")))
    goto done;
  size_t content_length = 0;
  const char *host = NULL, *origin = NULL;
  size_t host_size = 0, origin_size = 0;
  bool length_seen = false, host_duplicate = false;
  bool origin_duplicate = false, type_seen = false, json_type = false;
  bool update_header = false, fetch_site = true, gzip = false;
  for (char *line = strstr(headers, "\r\n");
       line && line < headers + header_size - 2;) {
    line += 2;
    char *end = strstr(line, "\r\n");
    if (!end)
      goto done;
    if (!strncasecmp(line, "Transfer-Encoding:", 18))
      goto done;
    if (!strncasecmp(line, "Host:", 5)) {
      host_duplicate = host != NULL;
      host = line + 5;
      while (*host == ' ' || *host == '\t')
        host++;
      host_size = (size_t)(end - host);
    }
    if (!strncasecmp(line, "Origin:", 7)) {
      origin_duplicate = origin != NULL;
      origin = line + 7;
      while (*origin == ' ' || *origin == '\t') origin++;
      origin_size = (size_t)(end - origin);
    }
    if (!strncasecmp(line, "Content-Type:", 13)) {
      const char *value = line + 13;
      while (*value == ' ' || *value == '\t') value++;
      json_type = !type_seen && json_content_type(value, end);
      type_seen = true;
    }
    if (!strncasecmp(line, "X-SmartDNS-Update:", 18)) {
      const char *value = line + 18;
      while (*value == ' ' || *value == '\t')
        value++;
      update_header = end - value == 1 && *value == '1';
    }
    if (!strncasecmp(line, "Sec-Fetch-Site:", 15)) {
      const char *value = line + 15;
      while (*value == ' ' || *value == '\t')
        value++;
      fetch_site = fetch_site &&
          ((end - value == 11 && !memcmp(value, "same-origin", 11)) ||
           (end - value == 4 && !memcmp(value, "none", 4)));
    }
    if (!strncasecmp(line, "Accept-Encoding:", 16))
      gzip |= accepts_gzip(line + 16, end);
    if (!strncasecmp(line, "Content-Length:", 15)) {
      if (length_seen)
        goto done;
      length_seen = true;
      char *last;
      unsigned long length = strtoul(line + 15, &last, 10);
      while (*last == ' ' || *last == '\t')
        last++;
      if (last != end || length > 20 << 20)
        goto done;
      content_length = (size_t)length;
    }
    line = end;
  }
  bool api = !strncmp(target, "/api/", 5);
  bool update = !strncmp(target, "/api/manager-update/", 20);
  bool numeric_only = !strcmp(target, "/api/manager-update/uninstall");
  if (api) {
    if (!host_size || host_duplicate || !fetch_site || origin_duplicate) {
      api_reject(&response, 403, "Запрос к панели отклонён");
      goto reply;
    }
    bool http_origin = !origin || panel_origin(origin, origin_size, host, host_size, "http://");
    bool direct = http_origin && router_authority(fd, host, host_size, !numeric_only);
    if (!direct && (numeric_only ||
        (!http_origin && !panel_origin(origin, origin_size, host, host_size, "https://")) ||
        !reverse_proxy_enabled(pool->manager))) {
      api_reject(&response, 403, "Откройте панель по IP-адресу роутера и повторите запрос");
      goto reply;
    }
  }
  if (api && pool->manager->recovery_read_only && strcmp(method, "GET")) {
    api_reject(&response, 503, "Не удалось прочитать transaction.json. Доступен только просмотр.");
    goto reply;
  }
  if (update) {
    bool approved = update_header;
    m_update_http(pool->manager, method, target, approved, fd,
                  headers + header_size, used - header_size, content_length, &response);
    goto reply;
  }
  if (api && strcmp(method, "GET") && !json_type) {
    api_reject(&response, 415, "Ожидается Content-Type: application/json");
    goto reply;
  }
  if (strcmp(method, "GET")) {
    pthread_mutex_lock(&pool->body_lock);
    body_locked = true;
  } else if (content_length)
    goto done;
  body = malloc(content_length + 1);
  if (!body)
    goto done;
  size_t received = used - header_size;
  if (received > content_length)
    goto done;
  memcpy(body, headers + header_size, received);
  while (received < content_length) {
    ssize_t n = read_request(pool->manager, fd, body + received, content_length - received, read_deadline);
    if (n < 0 && errno == EINTR)
      continue;
    if (n <= 0)
      goto done;
    received += (size_t)n;
  }
  if (memchr(body, 0, content_length))
    goto done;
  body[content_length] = 0;
  if (!strcmp(method, "GET") && !strncmp(target, "/api/export?", 12)) {
    char kind[32], id[64];
    m_query_parameter(target, "kind", kind, sizeof(kind));
    if (!strcmp(kind, "backup")) {
      m_query_parameter(target, "id", id, sizeof(id));
      if (!*id || strlen(id) > 40 || strspn(id, "0123456789") != strlen(id)) {
        api_reject(&response, 400, "Неверный ID копии");
        goto reply;
      }
      char name[96], path[4096];
      snprintf(name, sizeof(name), "backups/%s.json", id);
      m_path(pool->manager, path, name);
      int backup = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC | O_NOFOLLOW);
      struct stat st;
      FILE *file = NULL;
      if (backup < 0 || fstat(backup, &st) || !S_ISREG(st.st_mode) || !(file = fdopen(backup, "rb"))) {
        if (backup >= 0) close(backup);
        api_reject(&response, 404, "Файл копии не найден");
        goto reply;
      }
      response.type = "application/octet-stream";
      response.filename = "smartdns-backup.json";
      response.body.size = (size_t)st.st_size;
      send_reply(fd, &response, file);
      fclose(file);
      goto done;
    }
  }
  if (api) {
    size_t route_len = strcspn(target, "?");
    bool read_only = !strcmp(method, "GET");
    bool fast_read = read_only &&
        ((route_len == strlen("/api/runtime") && !strncmp(target, "/api/runtime", route_len)) ||
         (route_len == strlen("/api/journal-page") && !strncmp(target, "/api/journal-page", route_len)) ||
         (route_len == strlen("/api/config") && !strncmp(target, "/api/config", route_len)));
    if (!read_only) pthread_mutex_lock(&operations_lock);
    if (!fast_read) pthread_mutex_lock(&snapshot_lock);
    pthread_mutex_lock(&pool->manager->lock);
    m_route(pool->manager, method, target, body, &response);
    pthread_mutex_unlock(&pool->manager->lock);
    if (!fast_read) pthread_mutex_unlock(&snapshot_lock);
    if (!read_only) pthread_mutex_unlock(&operations_lock);
  } else if (!strcmp(method, "GET")) {
    char path[2048];
    snprintf(path, sizeof(path), "%s", target);
    char *query = strchr(path, '?');
    if (query)
      *query = 0;
    const char *name = !strcmp(path, "/") ? "index.html" : path + 1;
    if (load_asset(&response, name, gzip)) {
      response.status = 404;
      m_buffer(&response.body, "Not found", 9);
    }
  } else {
    response.status = 405;
    m_buffer(&response.body, "Method not allowed", 18);
  }
reply:
  if (!response.deferred)
    m_http_reply(fd, &response);
done:
  free(body);
  free(response.body.data);
  close(fd);
  if (body_locked)
    pthread_mutex_unlock(&pool->body_lock);
}
static void *http_worker(void *context) {
  struct http_pool *pool = context;
  for (;;) {
    pthread_mutex_lock(&pool->lock);
    while (!pool->used && !pool->stop)
      pthread_cond_wait(&pool->ready, &pool->lock);
    if (pool->stop) {
      pthread_mutex_unlock(&pool->lock);
      break;
    }
    int fd = pool->sockets[0];
    memmove(pool->sockets, pool->sockets + 1, (--pool->used) * sizeof(int));
    pthread_mutex_unlock(&pool->lock);
    serve_client(pool, fd);
  }
  return NULL;
}
static void *scheduler(void *context) {
  struct manager *m = context;
  uint64_t next = 0, ai_next = 0, catalog_next = dns_now_ms() + 15000;
  uint64_t isolation_next = 0, update_next = 0;
  while (!m->stop) {
    pthread_mutex_lock(&operations_lock);
    if (dns_now_ms() >= update_next) {
      update_next = dns_now_ms() + 10000;
      pthread_mutex_lock(&m->lock);
      m_update_tick(m, time(NULL));
      pthread_mutex_unlock(&m->lock);
    }
    if (dns_now_ms() >= isolation_next) {
      isolation_next = dns_now_ms() + 30000;
      const char *wanted=isolation_file(m);
      if (wanted && !access(wanted,F_OK)) {
        bool wrt=!strcmp(m->platform,"OpenWrt");
        char *args[] = {m->init, wrt?"isolation":"isolation-sync", wrt?"sync":NULL, NULL};
        m_exec(m->init, args, NULL, 12);
      }
    }
    if (dns_now_ms() >= next) {
      next = dns_now_ms() + 60000;
      pthread_mutex_lock(&snapshot_lock);
      pthread_mutex_lock(&m->lock);
      if (m_bool(m->config, "auto_update")) {
        J *sources = json_object_get(m_get(m->config, "sources"));
        bool updated = false;
        for (size_t i = 0; i < json_object_array_length(sources) && !m->stop;
             i++) {
          J *source = json_object_array_get_idx(sources, i),
            *st = m_get(m_get(m->state, "sources"), m_str(source, "id"));
          if (m_bool(source, "enabled") &&
              m_next_source_check(m->config, source, st) <= time(NULL)) {
            m_update(m, false, m_str(source, "id"), false);
            updated = true;
          }
        }
        if (updated && m_bool(m->config, "auto_apply") && !m->stop) {
          m_update(m, false, "@commit", true);
        }
        json_object_put(sources);
      }
      pthread_mutex_unlock(&m->lock);
      pthread_mutex_unlock(&snapshot_lock);
    }
    if (!m->stop && dns_now_ms() >= catalog_next) {
      m_dns_catalog_tick(m);
      catalog_next = dns_now_ms() + 60000;
    }
    if (!m->stop && dns_now_ms() >= ai_next) {
      m_ai_tick(m);
      ai_next = dns_now_ms() + 5000;
    }
    pthread_mutex_unlock(&operations_lock);
    struct timespec wait = {0, 200000000};
    nanosleep(&wait, NULL);
  }
  return NULL;
}
static int http_listen(const char *address_text) {
  char host[256], port[16];
  const char *begin = address_text, *end;
  if (*begin == '[') {
    begin++;
    end = strchr(begin, ']');
    if (!end || end[1] != ':')
      return -1;
    snprintf(port, sizeof(port), "%s", end + 2);
  } else {
    end = strrchr(begin, ':');
    if (!end)
      return -1;
    snprintf(port, sizeof(port), "%s", end + 1);
  }
  size_t n = (size_t)(end - begin);
  if (n >= sizeof(host))
    return -1;
  memcpy(host, begin, n);
  host[n] = 0;
  struct addrinfo hints = {0}, *addresses = NULL;
  hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV | AI_PASSIVE;
  hints.ai_socktype = SOCK_STREAM;
  if (getaddrinfo(*host ? host : NULL, port, &hints, &addresses))
    return -1;
  int fd = socket(addresses->ai_family, SOCK_STREAM, 0);
  if (fd >= 0) {
    fcntl(fd, F_SETFD, FD_CLOEXEC);
    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    if (bind(fd, addresses->ai_addr, addresses->ai_addrlen) || listen(fd, 32)) {
      close(fd);
      fd = -1;
    }
  }
  freeaddrinfo(addresses);
  return fd;
}
static J *empty_state(void) {
  J *state = json_object_new_object();
  m_add(state, "sources", json_object_new_object());
  m_add(state, "history", json_object_new_array());
  m_add(state, "diagnostics", json_object_new_object());
  m_add(state, "selections", json_object_new_object());
  m_text(state, "applied", "0001-01-01T00:00:00Z");
  m_text(state, "selection_checked", "0001-01-01T00:00:00Z");
  m_text(state, "last_error", "");
  m_text(state, "pending", "");
  return state;
}
static int serve(struct manager *m) {
  int recovery = m_recover(m);
  if (recovery) {
    if (recovery != M_RECOVERY_UNREADABLE) return -1;
    m->recovery_read_only = true;
    fprintf(stderr, "SmartDNS Manager: %s\n", m->error);
  }
  int fd = http_listen(*m->listen ? m->listen : m_str(m->config, "listen"));
  if (fd < 0)
    return m_error(m, "Не удалось открыть порт панели");
  active_manager = m;
  struct sigaction sa = {0};
  sa.sa_handler = manager_signal;
  sigemptyset(&sa.sa_mask);
  sigaction(SIGTERM, &sa, NULL);
  sigaction(SIGINT, &sa, NULL);
  signal(SIGPIPE, SIG_IGN);
  struct http_pool pool = {0};
  pool.manager = m;
  pthread_mutex_init(&pool.lock, NULL);
  pthread_mutex_init(&pool.body_lock, NULL);
  pthread_cond_init(&pool.ready, NULL);
  pthread_t workers[4], timer;
  size_t started = 0;
  pthread_attr_t attr;
  pthread_attr_init(&attr);
  pthread_attr_setstacksize(&attr, 512 * 1024);
  for (size_t i = 0; i < 4; i++) {
    if (pthread_create(&workers[i], &attr, http_worker, &pool))
      break;
    started++;
  }
  bool scheduler_started =
      started == 4 && !m->recovery_read_only && !pthread_create(&timer, &attr, scheduler, m);
  pthread_attr_destroy(&attr);
  if (started != 4 || (!scheduler_started && !m->recovery_read_only))
    m->stop = true;
  while (!m->stop) {
    struct pollfd pollfd = {fd, POLLIN, 0};
    if (poll(&pollfd, 1, 200) <= 0)
      continue;
    int client = accept(fd, NULL, NULL);
    if (client < 0) {
      if (errno == EMFILE || errno == ENFILE || errno == ENOBUFS || errno == ENOMEM)
        poll(NULL, 0, 200);
      continue;
    }
    fcntl(client, F_SETFD, FD_CLOEXEC);
    pthread_mutex_lock(&pool.lock);
    if (pool.used < 32) {
      pool.sockets[pool.used++] = client;
      pthread_cond_signal(&pool.ready);
    } else
      close(client);
    pthread_mutex_unlock(&pool.lock);
  }
  close(fd);
  pthread_mutex_lock(&pool.lock);
  pool.stop = true;
  for (size_t i = 0; i < pool.used; i++)
    close(pool.sockets[i]);
  pool.used = 0;
  pthread_cond_broadcast(&pool.ready);
  pthread_mutex_unlock(&pool.lock);
  for (size_t i = 0; i < started; i++)
    pthread_join(workers[i], NULL);
  if (scheduler_started)
    pthread_join(timer, NULL);
  pthread_mutex_destroy(&pool.lock);
  pthread_mutex_destroy(&pool.body_lock);
  pthread_cond_destroy(&pool.ready);
  active_manager = NULL;
  return started == 4 && (scheduler_started || m->recovery_read_only) ? 0 : -1;
}
int manager_main(int argc, char **argv) {
  const char *mode = argc > 1 ? argv[1] : "serve";
  if (!strcmp(mode, "openwrt-isolation-lock"))
    return flock(9, LOCK_EX | LOCK_NB) != 0;
  if (!strcmp(mode,"openwrt-watch") || !strcmp(mode,"openwrt-release"))
    return m_openwrt_guard(!strcmp(mode,"openwrt-release"));
  if (!strcmp(mode,"priority-watch") || !strcmp(mode,"priority-release")) return m_priority_main(mode);
  if (!strcmp(mode, "dns-catalog-probe"))
    return m_dns_catalog_probe_main(argc, argv);
  if (!strcmp(mode, "dns-catalog-refresh"))
    return m_dns_catalog_main(argc, argv);
  if (!strcmp(mode, "ai-dns-scan"))
    return m_ai_scan_main(argc, argv);
  if (!strcmp(mode, "web-update") || !strcmp(mode, "web-uninstall") ||
      !strcmp(mode, "verify-update-package"))
    return m_update_main(argc, argv);
  if (!strcmp(mode, "install") || !strcmp(mode, "uninstall") ||
      !strcmp(mode, "update") || !strcmp(mode, "recover-upgrade") || !strcmp(mode, "home-clients") || !strcmp(mode,"priority-setting"))
    return m_install_main(argc, argv);
  if (!strcmp(mode,"serve")) m_router_clock_init();
  struct manager *m = calloc(1, sizeof(*m));
  if (!m)
    return 1;
  m->started = dns_now_ms();
  m->lockfd = -1;
  bool openwrt = access("/etc/openwrt_release", F_OK) == 0;
  snprintf(m->dir, sizeof(m->dir), "%s",
           openwrt ? "/etc/smartdns-manager" : "/opt/etc/smartdns-manager");
  snprintf(m->conf, sizeof(m->conf), "%s",
           openwrt ? "/etc/smartdns.conf" : "/opt/etc/smartdns.conf");
  snprintf(m->init, sizeof(m->init), "%s",
           openwrt ? "/etc/init.d/smartdns-dns"
                   : "/opt/etc/init.d/S56smartdns-dns");
  snprintf(m->platform, sizeof(m->platform), "%s",
           openwrt ? "OpenWrt" : "Keenetic / Netcraze");
  int result = -1;
  if (!strcmp(mode, "auto-update")) {
    result = m_schedule_cli(m, argc, argv);
    goto done;
  }
  const char *seed = NULL, *domain = "example.com", *address = NULL,
             *source_id = "", *task_request = NULL;
  bool force_source = false, apply_source = false;
  for (int i = 2; i < argc; i++) {
    if (!strcmp(argv[i], "--request") && i + 1 < argc)
      task_request = argv[++i];
    else if (!strcmp(argv[i], "--source") && i + 1 < argc)
      source_id = argv[++i];
    else if (!strcmp(argv[i], "--force") && i + 1 < argc)
      force_source = !strcmp(argv[++i], "1");
    else if (!strcmp(argv[i], "--apply") && i + 1 < argc)
      apply_source = !strcmp(argv[++i], "1");
    else if (!strcmp(argv[i], "--data") && i + 1 < argc)
      snprintf(m->dir, sizeof(m->dir), "%s", argv[++i]);
    else if (!strcmp(argv[i], "--dns-config") && i + 1 < argc)
      snprintf(m->conf, sizeof(m->conf), "%s", argv[++i]);
    else if (!strcmp(argv[i], "--dns-init") && i + 1 < argc)
      snprintf(m->init, sizeof(m->init), "%s", argv[++i]);
    else if (!strcmp(argv[i], "--listen") && i + 1 < argc)
      snprintf(m->listen, sizeof(m->listen), "%s", argv[++i]);
    else if (!strcmp(argv[i], "--seed") && i + 1 < argc)
      seed = argv[++i];
    else if (!strcmp(argv[i], "--address") && i + 1 < argc)
      address = argv[++i];
    else if (argv[i][0] != '-')
      domain = argv[i];
    else {
      m_error(m, "Неизвестный параметр: %s", argv[i]);
      goto done;
    }
  }
  /* Serialize startup with offline auto-update edits before reading config. */
  if (!strcmp(mode, "serve")) {
    int locked = m_manager_lock(m);
    if (locked) {
      m_error(m, locked > 0 ? "Менеджер уже запущен" : "Не удалось открыть блокировку менеджера");
      goto done;
    }
  }
  char path[4096];
  m_path(m, path, "config.json");
  m->config = m_json_file(path);
  if (!m->config) {
    if (access(path, F_OK) == 0) {
      m_error(m, "Повреждён config.json");
      goto done;
    }
    m->config = m_default();
  }
  if (m_validate(m, m->config))
    goto done;
  m_path(m, path, "state.json");
  m->state = m_json_file(path);
  if (!m->state) {
    if (access(path, F_OK) == 0) {
      m_error(m, "Повреждён state.json");
      goto done;
    }
    m->state = empty_state();
  }
  if (!m_prepare_state(m->state)) {
    m_error(m, "Повреждена структура state.json");
    goto done;
  }
  pthread_mutex_init(&m->lock, NULL);
  if (!strcmp(mode, "init")) {
    m_path(m, path, "active.hosts");
    if (access(path, F_OK) == 0) {
      m_error(m, "Данные уже существуют; требуется чистая установка");
      goto done;
    }
    size_t n = smartdns_builtin_hosts_size;
    char *data = seed ? m_read(seed, 8 << 20, &n) : NULL;
    if (seed && !data) {
      m_error(m, "Начальный HOSTS не найден");
      goto done;
    }
    if (*m->listen)
      m_text(m->config, "listen", m->listen);
    result = m_seed(m, data ? data : (const char *)smartdns_builtin_hosts, n);
    free(data);
    goto done;
  }
  J *p = m_profile(m);
  if (!p)
    goto done;
  json_object_put(p);
  if (address)
    snprintf(m->address, sizeof(m->address), "%s", address);
  if (!strcmp(mode, "verify")) {
    result = m_verify(m, address);
    goto done;
  }
  if (!strcmp(mode, "dns-query")) {
    J *answer = m_dns_result(m->address, domain, 1);
    J *ips = m_get(answer, "ips");
    if (!strcmp(m_str(answer, "rcode"), "NOERROR") && ips &&
        json_object_array_length(ips)) {
      for (size_t i = 0; i < json_object_array_length(ips); i++)
        printf("%s%s", i ? " " : "",
               json_object_get_string(json_object_array_get_idx(ips, i)));
      puts("");
      result = 0;
    } else
      m_error(m, "DNS не вернул A-запись");
    json_object_put(answer);
    goto done;
  }
  if (!strcmp(mode, "rpc-task")) {
    result = task_request ? m_run_task(m, task_request) : -1;
    transport_cleanup();
    goto done;
  }
  if (!strcmp(mode, "sync-hosts")) {
    if (transport_init(NULL)) {
      m_error(m, "Не удалось загрузить TLS-сертификаты");
      goto done;
    }
    result = m_update(m, force_source, source_id, apply_source);
    FILE *usage = fopen("/proc/self/status", "r");
    if (usage) {
      char line[256];
      unsigned long long peak;
      while (fgets(line, sizeof(line), usage))
        if (sscanf(line, "VmHWM: %llu", &peak) == 1)
          m_num(m->state, "last_update_peak_kib", (int64_t)peak);
      fclose(usage);
      m_save(m);
    }
    transport_cleanup();
    goto done;
  }
  if (strcmp(mode, "serve")) {
    m_error(m, "Режимы: serve, init, verify, dns-query, install, uninstall");
    goto done;
  }
  m->resident = true;
  m_pack_state(m);
  result = serve(m);
  transport_cleanup();
done:
  if (result)
    fprintf(stderr, "SmartDNS Manager: %s\n",
            *m->error ? m->error : "операция не выполнена");
  if (m->lockfd >= 0)
    close(m->lockfd);
  if (m->config)
    json_object_put(m->config);
  if (m->state)
    json_object_put(m->state);
  free(m->packed_state);
  free(m);
  return result ? 1 : 0;
}
