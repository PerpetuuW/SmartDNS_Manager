/* SPDX-License-Identifier: MIT */
#include "manager.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <openssl/err.h>
#include <openssl/sslerr.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
static int connect_addr(const struct sockaddr *a, socklen_t n, int type,
                        uint64_t deadline, const char *probe_ip) {
  int fd = socket(a->sa_family, type, 0);
  if (fd < 0)
    return -1;
  if (probe_ip && dns_mark_upstream(fd,probe_ip,NULL)) {
    close(fd);
    return -1;
  }
  fcntl(fd, F_SETFD, FD_CLOEXEC);
  fcntl(fd, F_SETFL, O_NONBLOCK);
  if (connect(fd, a, n) && errno != EINPROGRESS) {
    close(fd);
    return -1;
  }
  if (dns_wait(fd, POLLOUT, deadline)) {
    close(fd);
    return -1;
  }
  int error = 0;
  socklen_t size = sizeof(error);
  if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) || error) {
    close(fd);
    return -1;
  }
  return fd;
}
static int io(int fd, SSL *ssl, void *data, size_t size, bool writing,
              uint64_t end) {
  char *p = data;
  while (size) {
    int n;
    if (ssl) {
      ERR_clear_error();
      n = writing ? SSL_write(ssl, p, (int)size) : SSL_read(ssl, p, (int)size);
      if (n <= 0) {
        int e = SSL_get_error(ssl, n);
        if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE)
          return -1;
        if (dns_wait(fd, e == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT, end))
          return -1;
        continue;
      }
    } else {
      ssize_t got =
          writing ? send(fd, p, size, MSG_NOSIGNAL) : recv(fd, p, size, 0);
      if (got < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
        if (dns_wait(fd, writing ? POLLOUT : POLLIN, end))
          return -1;
        continue;
      }
      if (got < 0 && errno == EINTR)
        continue;
      if (got <= 0)
        return -1;
      n = (int)got;
    }
    p += n;
    size -= (size_t)n;
  }
  return 0;
}
static int read_some(int fd, SSL *ssl, char *data, size_t size, uint64_t end) {
  for (;;) {
    int n;
    if (ssl) {
      ERR_clear_error();
      n = SSL_read(ssl, data, (int)size);
      if (n > 0)
        return n;
      int e = SSL_get_error(ssl, n);
      if (e == SSL_ERROR_ZERO_RETURN)
        return 0;
      if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE)
        return -1;
      if (dns_wait(fd, e == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT, end))
        return -1;
    } else {
      ssize_t got = recv(fd, data, size, 0);
      if (got >= 0)
        return (int)got;
      if (errno == EINTR)
        continue;
      if (errno != EAGAIN && errno != EWOULDBLOCK)
        return -1;
      if (dns_wait(fd, POLLIN, end))
        return -1;
    }
  }
}
static const char *header_value(char *headers, const char *key, char *out,
                                size_t cap) {
  *out = 0;
  size_t n = strlen(key);
  for (char *line = strstr(headers, "\r\n"); line;
       line = strstr(line, "\r\n")) {
    line += 2;
    if (!*line || !strncmp(line, "\r\n", 2))
      break;
    if (!strncasecmp(line, key, n) && line[n] == ':') {
      const char *start = line + n + 1;
      while (*start == ' ' || *start == '\t')
        start++;
      const char *end = strstr(start, "\r\n");
      if (!end)
        return out;
      size_t size = (size_t)(end - start);
      if (size >= cap)
        size = cap - 1;
      memcpy(out, start, size);
      out[size] = 0;
      return out;
    }
  }
  return out;
}
enum receive_mode { HTTP_FULL, HTTP_HEADERS, HTTP_PREFIX };
static int http_receive(int fd, SSL *ssl, uint64_t end, struct buffer *body,
                        J **meta, int *code, size_t limit, enum receive_mode mode) {
  struct buffer raw = {0};
  char block[8192];
  size_t offset = 0, content = SIZE_MAX;
  size_t chunk_pos = 0, decoded = 0;
  bool chunked = false, chunks_complete = false;
  J *headers = json_object_new_object();
  int result = -1;
  for (;;) {
    int n = read_some(fd, ssl, block, sizeof(block), end);
    if (n < 0)
      goto done;
    if (!n)
      break;
    size_t wire_limit = limit == (8U << 20) ? (9U << 20) : limit + 32768 + (mode == HTTP_PREFIX ? sizeof(block) : 0);
    if (raw.size + (size_t)n > wire_limit || m_buffer(&raw, block, (size_t)n))
      goto done;
    if (!offset) {
      char *separator = strstr(raw.data, "\r\n\r\n");
      if (!separator) {
        if (raw.size > 32768)
          goto done;
        continue;
      }
      offset = (size_t)(separator - raw.data) + 4;
      chunk_pos = offset;
      if (offset > 32768)
        goto done;
      if (sscanf(raw.data, "HTTP/%*u.%*u %d", code) != 1)
        goto done;
      if (*code == 204)
        content = 0;
      char value[2048];
      header_value(raw.data, "Content-Length", value, sizeof(value));
      if (*value) {
        char *last;
        unsigned long parsed = strtoul(value, &last, 10);
        if (*last || (mode == HTTP_FULL && parsed > limit))
          goto done;
        content = parsed;
      }
      header_value(raw.data, "Transfer-Encoding", value, sizeof(value));
      chunked = !strcasecmp(value, "chunked");
      header_value(raw.data, "Content-Encoding", value, sizeof(value));
      if (*value && strcasecmp(value, "identity"))
        goto done;
      header_value(raw.data, "ETag", value, sizeof(value));
      m_text(headers, "etag", value);
      header_value(raw.data, "Last-Modified", value, sizeof(value));
      m_text(headers, "last_modified", value);
      header_value(raw.data, "Location", value, sizeof(value));
      m_text(headers, "location", value);
      header_value(raw.data, "cf-mitigated", value, sizeof(value));
      if (*value)
        m_text(headers, "cf_mitigated", value);
      if (mode == HTTP_HEADERS || *code == 304 || (*code >= 300 && *code < 400)) {
        result = 0;
        goto done;
      }
    }
    if (!chunked && mode == HTTP_PREFIX && raw.size - offset >= limit &&
        (content == SIZE_MAX || content >= limit)) {
      content = limit;
      break;
    }
    if (!chunked && content != SIZE_MAX && raw.size - offset >= content)
      break;
    if (chunked) {
      for (;;) {
        char *start = raw.data + chunk_pos;
        char *line = strstr(start, "\r\n");
        if (!line)
          break;
        char *last;
        unsigned long size = strtoul(start, &last, 16);
        if (!isxdigit((unsigned char)*start) || last > line || (mode != HTTP_PREFIX && size > limit - decoded))
          goto done;
        if (last != line && *last != ';')
          goto done;
        size_t pos = (size_t)(line - raw.data) + 2;
        if (!size) {
          /* A trailer section, even an empty one, ends with a blank line. */
          chunks_complete = !strncmp(raw.data + pos, "\r\n", 2) ||
                            strstr(raw.data + pos, "\r\n\r\n") != NULL;
          break;
        }
        if (mode == HTTP_PREFIX && size >= limit - decoded &&
            raw.size - pos >= limit - decoded) {
          memmove(raw.data + decoded, raw.data + pos, limit - decoded);
          decoded = limit;
          chunks_complete = true;
          break;
        }
        if (size > raw.size - pos || raw.size - pos - size < 2)
          break;
        if (memcmp(raw.data + pos + size, "\r\n", 2))
          goto done;
        memmove(raw.data + decoded, raw.data + pos, size);
        decoded += size;
        chunk_pos = pos + size + 2;
      }
      if (chunks_complete)
        break;
    }
  }
  if (!offset || (chunked && !chunks_complete))
    goto done;
  {
    size_t n = chunked ? decoded : raw.size - offset;
    if (!chunked && content != SIZE_MAX) {
      if (n < content)
        goto done;
      n = content;
    }
    if (n > limit || body->size > limit - n)
      goto done;
    if (!body->data) {
      if (!chunked) memmove(raw.data, raw.data + offset, n);
      raw.data[n] = 0;
      raw.size = n;
      *body = raw;
      raw.data = NULL;
    } else if (m_buffer(body, raw.data + (chunked ? 0 : offset), n))
      goto done;
  }
  result = 0;
done:
  free(raw.data);
  if (meta && result == 0)
    *meta = headers;
  else
    json_object_put(headers);
  return result;
}
static SSL *tls_open(struct manager *m, const char *host, const char *port,
                     const char *pinned, bool allow, int *fd, uint64_t end,
                     bool *connected, unsigned connect_limit_ms, int *probe_error) {
  if (connected)
    *connected = false;
  struct addrinfo hints = {0}, *addresses = NULL;
  hints.ai_socktype = SOCK_STREAM;
  if (getaddrinfo(pinned && *pinned ? pinned : host, port, &hints,
                  &addresses)) {
    m_error(m, "Не удалось разрешить имя HTTPS-сервера");
    return NULL;
  }
  if (!allow)
    for (struct addrinfo *a = addresses; a; a = a->ai_next) {
      char ip[INET6_ADDRSTRLEN];
      getnameinfo(a->ai_addr, a->ai_addrlen, ip, sizeof(ip), NULL, 0,
                  NI_NUMERICHOST);
      if (!m_public(ip)) {
        freeaddrinfo(addresses);
        m_error(m, "Источник разрешился в специальный IP");
        return NULL;
      }
    }
  *fd = -1;
  /* Preserve resolver preference, but try the other family after one failure. */
  struct addrinfo *next[2] = {addresses, addresses};
  int family[2] = {addresses->ai_family,
                   addresses->ai_family == AF_INET6 ? AF_INET : AF_INET6};
  for (unsigned turn = 0; next[0] || next[1]; turn ^= 1) {
    struct addrinfo *a = next[turn];
    while (a && a->ai_family != family[turn])
      a = a->ai_next;
    next[turn] = a ? a->ai_next : NULL;
    if (!a) continue;
    uint64_t now = dns_now_ms();
    if (now >= end) break;
    uint64_t attempt = connect_limit_ms ? now + connect_limit_ms : end;
    if (attempt > end)
      attempt = end;
    *fd = connect_addr(a->ai_addr, a->ai_addrlen, SOCK_STREAM, attempt, probe_error ? pinned : NULL);
    if (*fd >= 0)
      break;
  }
  freeaddrinfo(addresses);
  if (*fd < 0) {
    if (probe_error) *probe_error=PROBE_TCP;
    m_error(m, "HTTPS-соединение недоступно");
    return NULL;
  }
  if (connected)
    *connected = true;
  ERR_clear_error();
  SSL *ssl = SSL_new(transport_tls_context());
  if (!ssl) {
    char detail[512];
    struct tls_failure f=tls_failure_capture(NULL,"SSL_new",SSL_ERROR_SSL,0,0);
    m_error(m,"%s",tls_failure_text(&f,detail,sizeof(detail)));
    close(*fd);
    *fd = -1;
    return NULL;
  }
  uint8_t numeric[16];
  bool ip = inet_pton(AF_INET, host, numeric)==1 || inet_pton(AF_INET6, host, numeric)==1;
  static const unsigned char http11[]={8,'h','t','t','p','/','1','.','1'};
  if ((probe_error && SSL_set_alpn_protos(ssl,http11,sizeof(http11))) ||
      !SSL_set_fd(ssl,*fd) || !SSL_set_tlsext_host_name(ssl,host) ||
      !(ip ? X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl),host) : SSL_set1_host(ssl,host))) {
    struct tls_failure f=tls_failure_capture(ssl,"TLS setup",SSL_ERROR_SSL,0,0);
    char detail[512];
    m_error(m,"%s",tls_failure_text(&f,detail,sizeof(detail)));
    SSL_free(ssl);
    close(*fd);
    *fd=-1;
    return NULL;
  }
  for (;;) {
    ERR_clear_error();
    errno=0;
    int n = SSL_connect(ssl);
    if (n == 1)
      return ssl;
    int saved_errno=errno;
    int e = SSL_get_error(ssl, n);
    if (e != SSL_ERROR_WANT_READ && e != SSL_ERROR_WANT_WRITE) {
      struct tls_failure f=tls_failure_capture(ssl,"SSL_connect",e,saved_errno,0);
      if (probe_error) {
        if (SSL_get_verify_result(ssl)!=X509_V_OK) *probe_error=PROBE_CERT;
        else if ((e==SSL_ERROR_SYSCALL && (!saved_errno || saved_errno==ECONNRESET || saved_errno==EPIPE || saved_errno==ETIMEDOUT)) ||
                 (ERR_GET_LIB(f.code)==ERR_LIB_SSL && ERR_GET_REASON(f.code)==SSL_R_UNEXPECTED_EOF_WHILE_READING))
          *probe_error=PROBE_TLS_RETRY;
      }
      char detail[512];
      m_error(m,"%s",tls_failure_text(&f,detail,sizeof(detail)));
      break;
    }
    if (dns_wait(*fd, e == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT, end)) {
      if (probe_error) *probe_error=PROBE_TLS_RETRY;
      m_error(m,"%s",dns_now_ms()>=end ? "Тайм-аут TLS" : "Соединение прервано при проверке TLS");
      break;
    }
  }
  SSL_free(ssl);
  close(*fd);
  *fd = -1;
  return NULL;
}
int m_source_url(const char *url, struct upstream *u) {
  if (strncmp(url, "https://", 8) || strchr(url, '@') || strchr(url, '#') ||
      strpbrk(url, "\r\n\t "))
    return -1;
  const char *part = strpbrk(url + 8, "/?");
  struct buffer normalized = {0};
  if (!part)
    m_printf(&normalized, "%s/", url);
  else if (*part == '?') {
    m_buffer(&normalized, url, (size_t)(part - url));
    m_printf(&normalized, "/%s", part);
  }
  int result = upstream_init(u, normalized.data ? normalized.data : url);
  free(normalized.data);
  if (!result && strcmp(u->port, "443")) {
    upstream_free(u);
    result = -1;
  }
  return result;
}
static int https_request(struct manager *m, const char *url, const char *pinned,
                         bool allow, J *previous, bool force,
                         struct buffer *body, J **metadata, int *status,
                         unsigned redirects, uint64_t end, size_t limit) {
  if (redirects > 4 || strncmp(url, "https://", 8) || strchr(url, '@') ||
      strchr(url, '#') || strpbrk(url, "\r\n\t "))
    return m_error(m, "Нужен корректный HTTPS URL");
  struct upstream u;
  if (m_source_url(url, &u))
    return m_error(m, "Неверный HTTPS URL");
  if (strcmp(u.port, "443")) {
    upstream_free(&u);
    return m_error(m, "Для источника разрешён порт 443");
  }
  int fd = -1;
  SSL *ssl = tls_open(m, u.host, u.port, pinned, allow, &fd, end, NULL, 2500, NULL);
  if (!ssl) {
    upstream_free(&u);
    return -1;
  }
  struct buffer request = {0};
  char authority[512];
  snprintf(authority, sizeof(authority), strchr(u.host, ':') ? "[%s]" : "%s",
           u.host);
  m_printf(&request,
           "GET %s HTTP/1.1\r\nHost: %s\r\nUser-Agent: "
           "SmartDNS-Manager/" SMARTDNS_VERSION
           "\r\nAccept-Encoding: identity\r\nConnection: close\r\n",
           u.path, authority);
  if (!force && previous) {
    const char *etag = m_str(previous, "etag"),
               *modified = m_str(previous, "last_modified");
    if (*etag && !strpbrk(etag, "\r\n"))
      m_printf(&request, "If-None-Match: %s\r\n", etag);
    if (*modified && !strpbrk(modified, "\r\n"))
      m_printf(&request, "If-Modified-Since: %s\r\n", modified);
  }
  m_buffer(&request, "\r\n", 2);
  J *meta = NULL;
  int result = io(fd, ssl, request.data, request.size, true, end) ||
               http_receive(fd, ssl, end, body, &meta, status, limit, HTTP_FULL);
  free(request.data);
  SSL_free(ssl);
  close(fd);
  if (!result && *status >= 300 && *status < 400 && *status != 304) {
    const char *location = m_str(meta, "location");
    char next[4096];
    if (*location == '/')
      snprintf(next, sizeof(next), "https://%s%s", u.host, location);
    else
      snprintf(next, sizeof(next), "%s", location);
    json_object_put(meta);
    free(body->data);
    memset(body, 0, sizeof(*body));
    upstream_free(&u);
    return https_request(m, next, pinned, allow, previous, force, body,
                         metadata, status, redirects + 1, end, limit);
  }
  upstream_free(&u);
  if (result) {
    if (meta)
      json_object_put(meta);
    return m_error(m, "Ошибка или слишком большой ответ HTTPS");
  }
  if (metadata)
    *metadata = meta;
  else
    json_object_put(meta);
  return 0;
}
int m_https(struct manager *m, const char *url, const char *pinned, bool allow,
            struct buffer *body, int *status) {
  return https_request(m, url, pinned, allow, NULL, true, body, NULL, status,
                       0, dns_now_ms() + 30000, 8U << 20);
}
int m_https_probe(struct manager *m, const char *url, const char *ip,
                  uint64_t end, struct buffer *body, int *status,
                  bool *challenge, size_t prefix_limit,const char *form) {
  struct upstream server;
  if (m_source_url(url, &server))
    return -1;
  int fd = -1;
  int failure=-1;
  SSL *ssl = tls_open(m, server.host, server.port, ip, false, &fd, end, NULL, 0, &failure);
  if (!ssl) {
    upstream_free(&server);
    return failure;
  }
  struct buffer request = {0};
  J *meta = NULL;
  int failed = m_printf(&request, "%s %s HTTP/1.1\r\nHost: %s\r\n"
                                  "User-Agent: SmartDNS-Manager/" SMARTDNS_VERSION "\r\n"
                                  "Accept-Encoding: identity\r\nConnection: close\r\n",
                        form ? "POST" : body ? "GET" : "HEAD", server.path, server.host) ||
               (form && m_printf(&request,"Content-Type: application/x-www-form-urlencoded;charset=UTF-8\r\n"
                                           "Content-Length: %zu\r\n",strlen(form))) ||
               m_buffer(&request,"\r\n",2) ||
               (form && m_buffer(&request,form,strlen(form))) ||
               io(fd, ssl, request.data, request.size, true, end) ||
               http_receive(fd, ssl, end, body, challenge ? &meta : NULL, status,
                            prefix_limit ? prefix_limit : 64U << 10,
                            !body ? HTTP_HEADERS : prefix_limit ? HTTP_PREFIX : HTTP_FULL);
  if (!failed && body && *status >= 300 && *status < 400) {
    const char *location = m_str(meta, "location");
    failed = m_buffer(body, location, strlen(location));
  }
  if (challenge)
    *challenge = meta && !strcasecmp(m_str(meta, "cf_mitigated"), "challenge");
  if (meta)
    json_object_put(meta);
  free(request.data);
  SSL_free(ssl);
  close(fd);
  upstream_free(&server);
  return failed ? PROBE_HTTP : 0;
}
int m_fetch_dns_list(struct manager *m, const char *url, J *previous, bool force,
                     struct buffer *body, J **metadata, int *status) {
  return https_request(m, url, NULL, false, previous, force, body, metadata,
                       status, 0, dns_now_ms() + 6000, 48U << 10);
}
static bool html_response(const char *text, size_t size) {
  if (size >= 3 && !memcmp(text, "\xef\xbb\xbf", 3)) text += 3;
  while (isspace((unsigned char)*text)) text++;
  if (!strncasecmp(text, "<!doctype", 9) && isspace((unsigned char)text[9])) {
    text += 9;
    while (isspace((unsigned char)*text)) text++;
  } else {
    if (*text++ != '<') return false;
  }
  return !strncasecmp(text, "html", 4) &&
      (isspace((unsigned char)text[4]) || text[4] == '>' || text[4] == '/');
}
int m_fetch(struct manager *m, const char *url, J *previous, bool force,
            struct buffer *body, J **metadata) {
  int code = 0;
  if (https_request(m, url, NULL, false, previous, force, body, metadata, &code,
                    0, dns_now_ms() + 30000, 8U << 20))
    return -1;
  if (code == 304) {
    if (force)
      return m_error(m, "Источник вернул 304 на запрос полного файла");
    json_object_put(*metadata);
    *metadata = m_copy(previous);
    m_flag(*metadata, "unchanged", true);
    return 0;
  }
  if (code != 200)
    return m_error(m, "HTTPS: %d", code);
  if (!body->size || memchr(body->data, 0, body->size) ||
      html_response(body->data, body->size))
    return m_error(m, "Получен пустой файл или HTML вместо HOSTS");
  char hash[65];
  m_hash(body->data, body->size, hash);
  m_text(*metadata, "sha256", hash);
  m_flag(*metadata, "unchanged", !strcmp(hash, m_str(previous, "sha256")));
  return 0;
}
int m_ipc_raw(struct manager *m, const char *method, const char *target,
              J *payload, struct buffer *response) {
  struct sockaddr_un a = {0};
  a.sun_family = AF_UNIX;
  if (strlen(m->conf) + 5 >= sizeof(a.sun_path)) {
    m_error(m, "Слишком длинный путь конфигурации DNS");
    return -1;
  }
  memcpy(a.sun_path, m->conf, strlen(m->conf));
  memcpy(a.sun_path + strlen(m->conf), ".sock", 6);
  int fd = connect_addr((struct sockaddr *)&a, sizeof(a), SOCK_STREAM,
                        dns_now_ms() + 1000, NULL);
  if (fd < 0) {
    m_error(m, "DNS-служба недоступна");
    return -1;
  }
  const char *body =
      payload ? json_object_to_json_string_ext(payload, JSON_C_TO_STRING_PLAIN)
              : "";
  struct buffer request = {0};
  m_printf(
      &request,
      "%s %s HTTP/1.1\r\nHost: localhost\r\nContent-Type: "
      "application/json\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
      method, target, strlen(body), body);
  uint64_t end = dns_now_ms() + 12000;
  int code = 0;
  size_t limit=!strcmp(target,"/journal") && !strcmp(method,"GET") ? (64U << 20)-32768 : 8U << 20;
  int error = io(fd, NULL, request.data, request.size, true, end) ||
              http_receive(fd, NULL, end, response, NULL, &code, limit, HTTP_FULL);
  close(fd);
  free(request.data);
  if (error || code != 200 || !response->data) {
    J *v = !error && response->data ? json_tokener_parse(response->data) : NULL;
    if (v) {
      m_error(m, "%s",
              *m_str(v, "error") ? m_str(v, "error") : "Ошибка DNS-службы");
      json_object_put(v);
    } else
      m_error(m, "Ответ DNS-службы не получен");
    free(response->data);
    memset(response, 0, sizeof(*response));
    return -1;
  }
  return 0;
}
J *m_ipc(struct manager *m, const char *method, const char *target,
         J *payload) {
  struct buffer response = {0};
  if (m_ipc_raw(m, method, target, payload, &response))
    return NULL;
  J *v = json_tokener_parse(response.data);
  free(response.data);
  if (!v)
    m_error(m, "Неверный ответ DNS-службы");
  return v;
}
static int dns_endpoint(const char *address, struct addrinfo **result,
                        int type) {
  char host[256], port[16];
  const char *start = address, *end;
  if (*start == '[') {
    start++;
    end = strchr(start, ']');
    if (!end || end[1] != ':')
      return -1;
    snprintf(port, sizeof(port), "%s", end + 2);
  } else {
    end = strrchr(start, ':');
    if (!end)
      return -1;
    snprintf(port, sizeof(port), "%s", end + 1);
  }
  size_t n = (size_t)(end - start);
  if (n >= sizeof(host))
    return -1;
  memcpy(host, start, n);
  host[n] = 0;
  struct addrinfo hints = {0};
  hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
  hints.ai_socktype = type;
  return getaddrinfo(host, port, &hints, result);
}
int m_dns(const char *address, const char *domain, uint16_t type, bool tcp,
          uint8_t *answer, size_t *length) {
  uint8_t query[512];
  size_t n = dns_make_question(query, domain, type, (uint16_t)dns_now_ms());
  if (!n)
    return -1;
  if (!tcp)
    return bootstrap_exchange_udp(address, query, n, answer, length);
  struct addrinfo *a = NULL;
  if (dns_endpoint(address, &a, SOCK_STREAM))
    return -1;
  uint64_t end = dns_now_ms() + 1500;
  int fd = connect_addr(a->ai_addr, a->ai_addrlen, SOCK_STREAM, end, NULL);
  freeaddrinfo(a);
  if (fd < 0)
    return -1;
  uint8_t header[2];
  dns_put16(header, (uint16_t)n);
  int result = io(fd, NULL, header, 2, true, end) ||
               io(fd, NULL, query, n, true, end) ||
               io(fd, NULL, header, 2, false, end);
  if (!result) {
    *length = dns_u16(header);
    result = *length < 12 || io(fd, NULL, answer, *length, false, end) ||
             dns_validate(answer, *length) || dns_u16(answer) != dns_u16(query);
    struct dns_question expected, actual;
    if (!result)
      result = dns_question(query, n, &expected) ||
               dns_question(answer, *length, &actual) ||
               strcmp(expected.name, actual.name) ||
               expected.type != actual.type ||
               expected.class_id != actual.class_id;
  }
  close(fd);
  return result ? -1 : 0;
}
J *m_dns_result(const char *address, const char *domain, uint16_t type) {
  J *v = json_object_new_object(), *ips = json_object_new_array();
  const char *name = type == 1    ? "A"
                     : type == 28 ? "AAAA"
                     : type == 65 ? "HTTPS"
                                  : "SVCB";
  m_text(v, "type", name);
  m_add(v, "ips", ips);
  uint8_t *wire = malloc(DNS_MAX_PACKET);
  size_t n = 0;
  if (!wire || m_dns(address, domain, type, false, wire, &n)) {
    m_text(v, "error", "DNS не ответил");
    free(wire);
    return v;
  }
  const char *codes[] = {"NOERROR",  "FORMERR", "SERVFAIL",
                         "NXDOMAIN", "NOTIMP",  "REFUSED"};
  unsigned code = dns_u16(wire + 2) & 15;
  m_text(v, "rcode", code < 6 ? codes[code] : "ERROR");
  m_text(v, "error", "");
  struct dns_question q;
  if (!dns_question(wire, n, &q)) {
    size_t pos = q.end;
    for (unsigned i = 0; i < dns_u16(wire + 6); i++) {
      char host[DNS_MAX_NAME];
      if (dns_name(wire, n, &pos, host) || pos + 10 > n)
        break;
      unsigned t = dns_u16(wire + pos), len = dns_u16(wire + pos + 8);
      pos += 10;
      if (pos + len > n)
        break;
      if ((t == 1 && len == 4) || (t == 28 && len == 16)) {
        char ip[INET6_ADDRSTRLEN];
        inet_ntop(t == 1 ? AF_INET : AF_INET6, wire + pos, ip, sizeof(ip));
        json_object_array_add(ips, json_object_new_string(ip));
      }
      pos += len;
    }
  }
  free(wire);
  return v;
}
bool m_running(struct manager *m) {
  J *v = m_ipc(m, "GET", "/ping", NULL);
  if (v) {
    json_object_put(v);
    return true;
  }
  return false;
}
int m_verify(struct manager *m, const char *override) {
  char path[4096];
  m_path(m, path, "active.hosts");
  struct host_table table = {0};
  char error[256];
  if (hosts_load(path, &table, error, sizeof(error)))
    return m_error(m, "Неверный активный HOSTS");
  char marker[DNS_MAX_NAME] = "";
  for (size_t i = 0; i < table.count; i++)
    if (dns_service_marker(table.rows[i].name)) {
      snprintf(marker, sizeof(marker), "check-%llu.%s",
               (unsigned long long)dns_now_ms(), table.rows[i].name);
      break;
    }
  hosts_free(&table);
  if (!*marker)
    return m_error(m, "Нет маркера снимка HOSTS");
  uint8_t *answer = malloc(DNS_MAX_PACKET);
  if (!answer)
    return -1;
  uint64_t end = dns_now_ms() + 7000;
  const char *status[2];
  do {
    bool success = true;
    for (unsigned tcp = 0; tcp < 2; tcp++) {
      size_t n = 0;
      if (m_dns(override ? override : m->address, marker, 1, tcp != 0, answer,
                &n)) {
        status[tcp] = "нет корректного ответа";
        success = false;
      } else if (n < 12 || (dns_u16(answer + 2) & 15) ||
                 dns_u16(answer + 6) != 1 || memcmp(answer + n - 4, "\1\0\0\1", 4)) {
        status[tcp] = "другой DNS-ответ";
        success = false;
      } else
        status[tcp] = "подтверждён";
    }
    if (success) {
      free(answer);
      return 0;
    }
    struct timespec delay = {0, 100000000};
    nanosleep(&delay, NULL);
  } while (dns_now_ms() < end);
  free(answer);
  return m_error(m, "Не подтверждён активный HOSTS на %s. UDP — %s. TCP — %s.",
                 override ? override : m->address, status[0], status[1]);
}
int m_reload(struct manager *m) {
  J *v = m_ipc(m, "POST", "/reload", NULL);
  if (v) {
    json_object_put(v);
    return m_verify(m, NULL);
  }
  return -1;
}
int m_service(struct manager *m, const char *action) {
  if (strcmp(action, "start") && strcmp(action, "stop") &&
      strcmp(action, "restart"))
    return m_error(m, "Недопустимое действие службы");
  char *args[] = {m->init, (char *)action, NULL};
  struct buffer out = {0};
  int r = m_exec(m->init, args, &out, 30);
  if (r)
    m_error(m, "Служба DNS: %.350s", out.data ? out.data : "ошибка запуска");
  free(out.data);
  return r;
}
const char *m_ip_service_path(const char *domain) {
  return !strcmp(domain, "www.gstatic.com") || !strcmp(domain, "cp.cloudflare.com")
             ? "/generate_204" : NULL;
}

J *m_check_ip(struct manager *m, const char *domain, const char *ip) {
  return m_check_ip_until(m, domain, ip, dns_now_ms() + 5000);
}
J *m_check_ip_until(struct manager *m, const char *domain, const char *ip, uint64_t deadline) {
  J *r = json_object_new_object();
  m_text(r, "ip", ip);
  m_text(r, "status", "Неизвестно");
  json_timestamp(r, "time", time(NULL));
  uint64_t start = dns_now_ms();
  if (deadline > start + 5000) deadline = start + 5000;
  m_flag(r, "tcp", false);
  m_flag(r, "tls", false);
  m_flag(r, "service", false);
  m_text(r, "error", "");
  int fd = -1;
  bool connected = false;
  SSL *ssl = tls_open(m, domain, "443", ip, m_bool(m->config, "allow_special"),
                      &fd, deadline, &connected, 2500, NULL);
  m_flag(r, "tcp", connected);
  if (!ssl) {
    m_text(r, "status",
           connected ? "Ошибка TLS или сертификата" : "Соединение недоступно");
    m_text(r, "error", m->error);
  } else {
    m_flag(r, "tcp", true);
    m_flag(r, "tls", true);
    m_text(r, "status", "DNS работает, сервис не проверен");
    X509 *cert = SSL_get1_peer_certificate(ssl);
    if (cert) {
      char issuer[256] = "", expires[32] = "";
      struct tm expiry = {0};
      X509_NAME_get_text_by_NID(X509_get_issuer_name(cert), NID_commonName,
                                issuer, sizeof(issuer));
      if (ASN1_TIME_to_tm(X509_get0_notAfter(cert), &expiry))
        strftime(expires, sizeof(expires), "%Y-%m-%d", &expiry);
      struct buffer info = {0};
      m_printf(&info, "%s; до %s", issuer, expires);
      m_text(r, "certificate", info.data);
      free(info.data);
      X509_free(cert);
    }
    const char *path = m_ip_service_path(domain);
    if (path) {
      struct buffer request = {0}, body = {0};
      m_printf(&request,
               "GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", path,
               domain);
      int code = 0;
      if (!io(fd, ssl, request.data, request.size, true, deadline) &&
          !http_receive(fd, ssl, deadline, &body, NULL, &code, 8U << 20, HTTP_FULL)) {
        m_num(r, "http", code);
        if (code == 204) {
          m_flag(r, "service", true);
          m_text(r, "status", "Работает");
        }
      }
      free(request.data);
      free(body.data);
    }
    SSL_free(ssl);
    close(fd);
  }
  m_num(r, "milliseconds", dns_now_ms() - start);
  return r;
}
