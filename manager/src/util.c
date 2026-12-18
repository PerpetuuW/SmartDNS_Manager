/* SPDX-License-Identifier: MIT */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "manager.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <openssl/evp.h>
#include <poll.h>
#include <signal.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#include <wchar.h>
#include <wctype.h>
J *m_get(J *o, const char *key) {
  J *v = NULL;
  if (o && key && json_object_is_type(o, json_type_object))
    json_object_object_get_ex(o, key, &v);
  return v;
}
const char *m_str(J *o, const char *k) {
  J *v = m_get(o, k);
  return v && json_object_is_type(v, json_type_string)
             ? json_object_get_string(v)
             : "";
}
int64_t m_int(J *o, const char *k) {
  return json_object_get_int64(m_get(o, k));
}
bool m_bool(J *o, const char *k) {
  return json_object_get_boolean(m_get(o, k));
}
J *m_copy(J *o) {
  J *v = NULL;
  if (o && json_object_deep_copy(o, &v, NULL))
    return NULL;
  return v;
}
void m_add(J *o, const char *k, J *v) { json_object_object_add(o, k, v); }
void m_text(J *o, const char *k, const char *s) {
  m_add(o, k, json_object_new_string(s ? s : ""));
}
void m_num(J *o, const char *k, int64_t n) {
  m_add(o, k, json_object_new_int64(n));
}
void m_flag(J *o, const char *k, bool b) {
  m_add(o, k, json_object_new_boolean(b));
}
int m_error(struct manager *m, const char *format, ...) {
  va_list args;
  va_start(args, format);
  vsnprintf(m->error, sizeof(m->error), format, args);
  va_end(args);
  return -1;
}
void m_hash(const void *data, size_t size, char out[65]) {
  unsigned char digest[32];
  unsigned n = 0;
  EVP_Digest(data, size, digest, &n, EVP_sha256(), NULL);
  for (unsigned i = 0; i < 32; i++)
    snprintf(out + 2 * i, 3, "%02x", digest[i]);
}
static int reserve_append(struct buffer *b, size_t n) {
  const size_t limit = 64U << 20;
  if (n > limit || b->size > limit - n) return -1;
  size_t need = b->size + n + 1;
  if (need <= b->capacity) return 0;
  size_t cap = b->capacity + b->capacity / 2 + 256;
  if (cap < need) cap = need;
  if (cap > limit + 1) cap = limit + 1;
  char *data = realloc(b->data, cap);
  if (!data) return -1;
  b->data = data;
  b->capacity = cap;
  return 0;
}
int m_buffer(struct buffer *b, const void *data, size_t n) {
  if (reserve_append(b, n)) return -1;
  if (n) memcpy(b->data + b->size, data, n);
  b->size += n;
  b->data[b->size] = 0;
  return 0;
}
int m_printf(struct buffer *b, const char *format, ...) {
  va_list a, c;
  va_start(a, format);
  va_copy(c, a);
  int n = vsnprintf(NULL, 0, format, c);
  va_end(c);
  if (n < 0 || reserve_append(b, (size_t)n)) {
    va_end(a);
    return -1;
  }
  int written = vsnprintf(b->data + b->size, (size_t)n + 1, format, a);
  va_end(a);
  if (written != n) {
    b->data[b->size] = 0;
    return -1;
  }
  b->size += (size_t)n;
  return 0;
}
char *m_read(const char *path, size_t limit, size_t *length) {
  FILE *f = fopen(path, "rbe");
  if (!f)
    return NULL;
  struct buffer b = {0};
  char block[8192];
  size_t n;
  while ((n = fread(block, 1, sizeof(block), f)))
    if (b.size + n > limit || m_buffer(&b, block, n)) {
      free(b.data);
      fclose(f);
      return NULL;
    }
  if (ferror(f)) {
    free(b.data);
    fclose(f);
    return NULL;
  }
  fclose(f);
  if (!b.data)
    b.data = calloc(1, 1);
  if (length)
    *length = b.size;
  return b.data;
}
static int parents(const char *path) {
  char p[4096];
  if (strlen(path) >= sizeof(p))
    return -1;
  strcpy(p, path);
  for (char *c = p + 1; *c; c++)
    if (*c == '/') {
      *c = 0;
      if (mkdir(p, 0700) && errno != EEXIST)
        return -1;
      *c = '/';
    }
  return 0;
}
static int atomic_open(const char *path, char tmp[4128]) {
  if (strlen(path) >= 4096 || parents(path))
    return -1;
  if (snprintf(tmp, 4128, "%s.new.XXXXXX", path) >= (int)4128)
    return -1;
  int fd = mkostemp(tmp, O_CLOEXEC);
  if (fd < 0)
    return -1;
  fchmod(fd, 0600);
  return fd;
}
static int atomic_finish(int fd, const char *tmp, const char *path, int r) {
  if (!r && fsync(fd))
    r = -1;
  if (close(fd))
    r = -1;
  if (!r && rename(tmp, path))
    r = -1;
  if (r)
    unlink(tmp);
  else {
    char dir[4096];
    strcpy(dir, path);
    char *slash = strrchr(dir, '/');
    if (slash) {
      *slash = 0;
      int d = open(*dir ? dir : "/", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
      if (d >= 0) {
        fsync(d);
        close(d);
      }
    }
  }
  return r;
}
int m_write(const char *path, const void *data, size_t n) {
  char tmp[4128];
  int fd = atomic_open(path, tmp);
  if (fd < 0) return -1;
  const char *p = data;
  size_t left = n;
  int r = 0;
  while (left) {
    ssize_t k = write(fd, p, left);
    if (k < 0 && errno == EINTR)
      continue;
    if (k <= 0) {
      r = -1;
      break;
    }
    p += k;
    left -= (size_t)k;
  }
  return atomic_finish(fd, tmp, path, r);
}
/* Persist only JSON that the same binary can read back during recovery. */
#define MANAGER_JSON_LIMIT (32U << 20)
/* Local rollback and backup files may contain several individually valid HOSTS blobs. */
#define SNAPSHOT_LIMIT (128U << 20)
static bool snapshot_path(const char *path) {
  const char *base = strrchr(path, '/');
  base = base ? base + 1 : path;
  if (!strcmp(base, "transaction.json")) return true;
  size_t digits = strspn(base, "0123456789");
  return digits && !strcmp(base + digits, ".json") && base - path >= 8 &&
         !memcmp(base - 8, "backups/", 8);
}
static int snapshot_bytes(FILE *file, const char *s, size_t size, size_t *left) {
  if (size > *left || fwrite(s, 1, size, file) != size) return -1;
  *left -= size;
  return 0;
}
static int snapshot_value(FILE *file, J *v, size_t *left) {
  if (json_object_is_type(v, json_type_object)) {
    if (snapshot_bytes(file, "{", 1, left)) return -1;
    bool first = true;
    json_object_object_foreach(v, key, value) {
      J *name = json_object_new_string(key);
      if (!name) return -1;
      int failed = (!first && snapshot_bytes(file, ",", 1, left)) ||
                   snapshot_value(file, name, left);
      json_object_put(name);
      if (failed || snapshot_bytes(file, ":", 1, left) || snapshot_value(file, value, left))
        return -1;
      first = false;
    }
    return snapshot_bytes(file, "}", 1, left);
  }
  /* Base64 needs no JSON escapes. Write the existing string without another copy. */
  if (json_object_is_type(v, json_type_string) && json_object_get_string_len(v) >= 65536) {
    const char *text = json_object_get_string(v);
    size_t size = (size_t)json_object_get_string_len(v);
    if (strspn(text, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=") == size)
      return snapshot_bytes(file, "\"", 1, left) || snapshot_bytes(file, text, size, left) ||
             snapshot_bytes(file, "\"", 1, left);
  }
  size_t size = 0;
  const char *json = json_object_to_json_string_length(v, JSON_C_TO_STRING_PLAIN, &size);
  return json ? snapshot_bytes(file, json, size, left) : -1;
}
static int save_snapshot_file(const char *path, J *v) {
  char tmp[4128];
  int fd = atomic_open(path, tmp);
  if (fd < 0) return -1;
  int copy = fcntl(fd, F_DUPFD_CLOEXEC, 3);
  FILE *file = copy < 0 ? NULL : fdopen(copy, "w");
  size_t left = SNAPSHOT_LIMIT;
  int failed = !file || snapshot_value(file, v, &left);
  if (file) {
    if (fclose(file)) failed = 1;
  } else if (copy >= 0) close(copy);
  return atomic_finish(fd, tmp, path, failed ? -1 : 0);
}
int m_json_save(const char *p, J *v) {
  if (snapshot_path(p)) return save_snapshot_file(p, v);
  size_t size = 0;
  const char *s = json_object_to_json_string_length(v, JSON_C_TO_STRING_PRETTY, &size);
  return s && size <= MANAGER_JSON_LIMIT ? m_write(p, s, size) : -1;
}
J *m_json_parse(const char *s) {
  struct json_tokener *t = json_tokener_new();
  if (!t)
    return NULL;
  json_tokener_set_flags(t, JSON_TOKENER_STRICT | JSON_TOKENER_VALIDATE_UTF8);
  J *v = json_tokener_parse_ex(t, s, (int)strlen(s) + 1);
  if (json_tokener_get_error(t) != json_tokener_success) {
    if (v)
      json_object_put(v);
    v = NULL;
  }
  json_tokener_free(t);
  return v;
}
static J *read_snapshot_file(const char *path) {
  FILE *file = fopen(path, "rbe");
  if (!file) return NULL;
  struct stat st;
  struct json_tokener *parser = NULL;
  J *value = NULL;
  if (fstat(fileno(file), &st) || !S_ISREG(st.st_mode) || st.st_size > SNAPSHOT_LIMIT ||
      !(parser = json_tokener_new())) goto done;
  json_tokener_set_flags(parser, JSON_TOKENER_STRICT | JSON_TOKENER_VALIDATE_UTF8);
  enum { BLOCK = 8192 };
  char chunk[BLOCK + 3];
  size_t n, total = 0;
  while ((n = fread(chunk, 1, BLOCK, file))) {
    /* json-c validates UTF-8 per call. Keep a split code point in one call. */
    if (n == BLOCK && (unsigned char)chunk[n - 1] >= 0x80) {
      size_t lead = n - 1;
      while (lead > n - 4 && ((unsigned char)chunk[lead] & 0xc0) == 0x80) lead--;
      unsigned byte = (unsigned char)chunk[lead];
      unsigned width = byte >= 0xf0 ? 4 : byte >= 0xe0 ? 3 : byte >= 0xc0 ? 2 : 1;
      size_t have = n - lead;
      if (width > have) n += fread(chunk + n, 1, width - have, file);
    }
    total += n;
    if (total > SNAPSHOT_LIMIT || memchr(chunk, 0, n)) goto invalid;
    if (value) {
      for (size_t i = 0; i < n; i++)
        if (!strchr(" \t\n\r", chunk[i])) goto invalid;
      continue;
    }
    value = json_tokener_parse_ex(parser, chunk, (int)n);
    enum json_tokener_error error = json_tokener_get_error(parser);
    if (error == json_tokener_success && !json_object_is_type(value, json_type_object)) goto invalid;
    if (error != json_tokener_continue && error != json_tokener_success) goto invalid;
  }
  if (!ferror(file) && json_object_is_type(value, json_type_object)) goto done;
invalid:
  json_object_put(value);
  value = NULL;
done:
  if (parser) json_tokener_free(parser);
  fclose(file);
  return value;
}
J *m_json_file(const char *p) {
  if (snapshot_path(p)) return read_snapshot_file(p);
  size_t n;
  char *s = m_read(p, MANAGER_JSON_LIMIT, &n);
  if (!s || memchr(s, 0, n)) {
    free(s);
    return NULL;
  }
  J *v = m_json_parse(s);
  free(s);
  return v;
}
void m_path(struct manager *m, char out[4096], const char *name) {
  size_t a = strlen(m->dir), b = strlen(name);
  if (a + b + 2 > 4096) {
    *out = 0;
    return;
  }
  memcpy(out, m->dir, a);
  out[a] = '/';
  memcpy(out + a + 1, name, b + 1);
}
static int add_reference(J *object, const char *key, J *value) {
  json_object_get(value);
  int error = json_object_object_add(object, key, value);
  if (error) json_object_put(value);
  return error;
}
bool m_prepare_state(J *state) {
  if (!json_object_is_type(state, json_type_object))
    return false;
  const char *fields[] = {"sources", "diagnostics", "selections", "history"};
  for (size_t i = 0; i < sizeof(fields) / sizeof(*fields); i++) {
    bool array = !strcmp(fields[i], "history");
    J *value = NULL;
    if (json_object_object_get_ex(state, fields[i], &value) && value) {
      if (!json_object_is_type(value, array ? json_type_array : json_type_object))
        return false;
    } else {
      value = array ? json_object_new_array() : json_object_new_object();
      if (!value || json_object_object_add(state, fields[i], value)) {
        json_object_put(value);
        return false;
      }
    }
  }
  return true;
}

/* The scheduler needs source state, but diagnostic results and HOSTS history
   are only consumed by detailed requests or a transaction. Keep their exact
   JSON in the resident process without retaining thousands of JSON objects. */
void m_pack_state(struct manager *m) {
  if (!m->resident || m->packed_state)
    return;
  J *history = m_get(m->state, "history"), *diagnostics = m_get(m->state, "diagnostics");
  if (!json_object_is_type(history, json_type_array) ||
      !json_object_is_type(diagnostics, json_type_object) ||
      (!json_object_array_length(history) && !json_object_object_length(diagnostics)))
    return;
  J *cold = json_object_new_object();
  if (!cold) return;
  if (!add_reference(cold, "history", history) &&
      !add_reference(cold, "diagnostics", diagnostics)) {
    const char *json = json_object_to_json_string_ext(cold, JSON_C_TO_STRING_PLAIN);
    if (json && (m->packed_state = strdup(json))) {
      json_object_object_del(m->state, "history");
      json_object_object_del(m->state, "diagnostics");
    }
  }
  json_object_put(cold);
}
void m_replace_state(struct manager *m, J *state) {
  free(m->packed_state);
  m->packed_state = NULL;
  json_object_put(m->state);
  m->state = state;
  m_pack_state(m);
}
J *m_state_snapshot(struct manager *m) {
  if (!m->packed_state)
    return json_object_get(m->state);
  J *state = m_json_parse(m->packed_state);
  if (state) {
    json_object_object_foreach(m->state, key, value) {
      if (add_reference(state, key, value)) {
        json_object_put(state);
        return NULL;
      }
    }
  }
  return state;
}
int m_save(struct manager *m) {
  char p[4096];
  m_path(m, p, "state.json");
  J *state = m_state_snapshot(m);
  int failed = !state || m_json_save(p, state);
  json_object_put(state);
  return failed ? m_error(m, "Не удалось сохранить состояние")
                                  : 0;
}
bool m_id(const char *s) {
  size_t n = strlen(s);
  if (!n || n > 48 || !isalnum((unsigned char)*s) || isupper((unsigned char)*s))
    return false;
  for (; *s; s++)
    if (!(*s >= 'a' && *s <= 'z') && !isdigit((unsigned char)*s) && *s != '_' &&
        *s != '-')
      return false;
  return true;
}
static int utf8_codepoint(const char **p, uint32_t *value) {
  const unsigned char *s = (const unsigned char *)*p;
  unsigned n;
  uint32_t v;
  if (*s < 128) {
    *value = *s;
    (*p)++;
    return 0;
  }
  if (*s >= 0xc2 && *s <= 0xdf) {
    n = 2;
    v = *s & 31;
  } else if (*s >= 0xe0 && *s <= 0xef) {
    n = 3;
    v = *s & 15;
  } else if (*s >= 0xf0 && *s <= 0xf4) {
    n = 4;
    v = *s & 7;
  } else
    return -1;
  for (unsigned i = 1; i < n; i++) {
    if (!s[i] || (s[i] & 0xc0) != 0x80)
      return -1;
    v = v * 64 + (s[i] & 63);
  }
  if ((n == 3 && v < 0x800) || (n == 4 && v < 0x10000) || v > 0x10ffff ||
      (v >= 0xd800 && v <= 0xdfff))
    return -1;
  *p += n;
  *value = v;
  return 0;
}
int m_lower_utf8(const char *input, char *out, size_t cap) {
  size_t pos = 0;
  while (*input) {
    uint32_t cp;
    if (utf8_codepoint(&input, &cp))
      return -1;
    cp = (uint32_t)towlower((wint_t)cp);
    char bytes[4];
    size_t n;
    if (cp < 128) {
      bytes[0] = (char)cp;
      n = 1;
    } else if (cp < 2048) {
      bytes[0] = (char)(0xc0 | (cp >> 6));
      bytes[1] = (char)(0x80 | (cp & 63));
      n = 2;
    } else if (cp < 65536) {
      bytes[0] = (char)(0xe0 | (cp >> 12));
      bytes[1] = (char)(0x80 | ((cp >> 6) & 63));
      bytes[2] = (char)(0x80 | (cp & 63));
      n = 3;
    } else {
      bytes[0] = (char)(0xf0 | (cp >> 18));
      bytes[1] = (char)(0x80 | ((cp >> 12) & 63));
      bytes[2] = (char)(0x80 | ((cp >> 6) & 63));
      bytes[3] = (char)(0x80 | (cp & 63));
      n = 4;
    }
    if (pos + n >= cap)
      return -1;
    memcpy(out + pos, bytes, n);
    pos += n;
  }
  out[pos] = 0;
  return 0;
}
static unsigned adapt_bias(uint64_t delta, unsigned points, bool first) {
  delta = first ? delta / 700 : delta / 2;
  delta += delta / points;
  unsigned k = 0;
  while (delta > 455) {
    delta /= 35;
    k += 36;
  }
  return k + (unsigned)(36 * delta / (delta + 38));
}
static int idn_label(const uint32_t *cp, size_t count, char out[64]) {
  size_t used = 0, basic = 0;
  bool extended = false;
  for (size_t i = 0; i < count; i++)
    if (cp[i] >= 128)
      extended = true;
  if (extended) {
    memcpy(out, "xn--", 4);
    used = 4;
  }
  for (size_t i = 0; i < count; i++)
    if (cp[i] < 128) {
      if (used >= 63)
        return -1;
      out[used++] = (char)cp[i];
      basic++;
    }
  if (!extended) {
    out[used] = 0;
    return (int)used;
  }
  if (basic) {
    if (used >= 63)
      return -1;
    out[used++] = '-';
  }
  uint64_t delta = 0;
  uint32_t n = 128;
  unsigned bias = 72;
  size_t handled = basic;
  while (handled < count) {
    uint32_t next = UINT32_MAX;
    for (size_t i = 0; i < count; i++)
      if (cp[i] >= n && cp[i] < next)
        next = cp[i];
    delta += (uint64_t)(next - n) * (handled + 1);
    if (delta > UINT32_MAX)
      return -1;
    n = next;
    for (size_t i = 0; i < count; i++) {
      if (cp[i] < n && ++delta > UINT32_MAX)
        return -1;
      if (cp[i] != n)
        continue;
      uint64_t q = delta;
      for (unsigned k = 36;; k += 36) {
        unsigned t = k <= bias ? 1 : k >= bias + 26 ? 26 : k - bias;
        if (q < t)
          break;
        unsigned digit = t + (unsigned)((q - t) % (36 - t));
        if (used >= 63)
          return -1;
        out[used++] = (char)(digit < 26 ? 'a' + digit : '0' + digit - 26);
        q = (q - t) / (36 - t);
      }
      if (used >= 63)
        return -1;
      out[used++] = (char)(q < 26 ? 'a' + q : '0' + q - 26);
      bias = adapt_bias(delta, (unsigned)handled + 1, handled == basic);
      delta = 0;
      handled++;
    }
    delta++;
    n++;
  }
  out[used] = 0;
  return (int)used;
}
static bool normalize_domain(char *s, bool allow_zone_mask) {
  size_t length = strlen(s);
  if (!length || length > 253)
    return false;
  if (s[length - 1] == '.')
    s[--length] = 0;
  const char *input = s;
  char output[256];
  size_t used = 0;
  bool wild = !strncmp(input, "*.", 2);
  if (wild) {
    memcpy(output, "*.", 2);
    used = 2;
    input += 2;
  }
  unsigned labels = 0;
  while (*input) {
    uint32_t cp[128];
    size_t count = 0;
    while (*input) {
      uint32_t c;
      if (utf8_codepoint(&input, &c))
        return false;
      if (c == '.' || c == 0x3002 || c == 0xff0e || c == 0xff61)
        break;
      if (c >= 0xff01 && c <= 0xff5e)
        c -= 0xfee0;
      c = (uint32_t)towlower((wint_t)c);
      if (count == 128)
        return false;
      if (c < 128) {
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-'))
          return false;
      } else if (!iswalnum((wint_t)c) && !(c >= 0x300 && c <= 0x36f))
        return false;
      cp[count++] = c;
    }
    if (!count || cp[0] == '-' || cp[count - 1] == '-')
      return false;
    char label[64];
    int n = idn_label(cp, count, label);
    if (n < 1 || used + (size_t)n + 1 >= sizeof(output))
      return false;
    if (labels++)
      output[used++] = '.';
    memcpy(output + used, label, (size_t)n);
    used += (size_t)n;
  }
  if (labels < (wild && allow_zone_mask ? 1U : 2U) || used > 253)
    return false;
  output[used] = 0;
  uint8_t ip[16];
  if (inet_pton(AF_INET, output + (wild ? 2 : 0), ip) == 1 ||
      inet_pton(AF_INET6, output + (wild ? 2 : 0), ip) == 1)
    return false;
  strcpy(s, output);
  return true;
}
bool m_domain(char *s) { return normalize_domain(s, false); }
bool m_group_domain(char *s) {
  size_t n = strlen(s);
  if (!n || n > 253) return false;
  if (s[n-1] == '*') {
    /* Match wire-format fragments. Punycode only works on complete labels. */
    size_t first = *s == '*', label = 0;
    for (size_t i = first; i < n-1; ++i) {
      char c = s[i];
      if (c == '.') {
        if (!label || s[i-1] == '-') return false;
        label = 0;
      } else if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || (label && c == '-')) {
        if (++label > 63) return false;
      } else return false;
    }
    return label && s[n-2] != '-';
  }
  if (*s == '*' && s[1] != '.')
    return !strchr(s+1,'*') && normalize_domain(s+1,false) && strlen(s) <= 253;
  return normalize_domain(s, true);
}
bool m_public(const char *s) { return dns_public_address(s); }
bool m_contains(J *a, const char *s) {
  if (!a || !s || !json_object_is_type(a, json_type_array))
    return false;
  for (size_t i = 0; i < json_object_array_length(a); i++)
    if (json_object_is_type(json_object_array_get_idx(a, i),
                            json_type_string) &&
        !strcmp(json_object_get_string(json_object_array_get_idx(a, i)), s))
      return true;
  return false;
}
static int key_cmp(const void *a, const void *b) {
  return strcmp(*(const char *const *)a, *(const char *const *)b);
}
char **m_keys(J *o, size_t *n) {
  *n = o ? json_object_object_length(o) : 0;
  char **keys = calloc(*n ? *n : 1, sizeof(*keys));
  if (!keys || !o)
    return keys;
  size_t i = 0;
  {
    json_object_object_foreach(o, k, v) {
      (void)v;
      keys[i++] = (char *)k;
    }
  }
  qsort(keys, *n, sizeof(*keys), key_cmp);
  return keys;
}
static int exec_capture(const char *path, char *const argv[], char *const envp[],
                        struct buffer *out, unsigned seconds, bool merge_errors) {
  int pipefd[2];
  if (pipe2(pipefd, O_CLOEXEC))
    return -1;
  pid_t pid = fork();
  if (pid < 0) {
    close(pipefd[0]);
    close(pipefd[1]);
    return -1;
  }
  if (!pid) {
    prctl(PR_SET_PDEATHSIG, SIGTERM);
    setpgid(0, 0);
    dup2(pipefd[1], 1);
    if (merge_errors) dup2(pipefd[1], 2);
    close(pipefd[0]);
    close(pipefd[1]);
    if (envp) execve(path, argv, envp);
    else execvp(path, argv);
    _exit(127);
  }
  close(pipefd[1]);
  setpgid(pid, pid);
  fcntl(pipefd[0], F_SETFL, O_NONBLOCK);
  uint64_t end = dns_now_ms() + (uint64_t)seconds * 1000;
  int status = 0;
  bool exited = false;
  char bytes[4096];
  bool incomplete = false;
  while (!exited && dns_now_ms() < end && !m_manager_stopping()) {
    ssize_t n;
    while ((n = read(pipefd[0], bytes, sizeof(bytes))) > 0)
      if (out && !incomplete &&
          (out->size + (size_t)n > (32U << 20) || m_buffer(out, bytes, (size_t)n)))
        incomplete = true;
    pid_t done = waitpid(pid, &status, WNOHANG);
    if (done == pid)
      exited = true;
    else if (done < 0 && errno != EINTR)
      break;
    else {
      struct pollfd p = {pipefd[0], POLLIN, 0};
      poll(&p, 1, 25);
    }
  }
  if (!exited) {
    kill(-pid, SIGKILL);
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {
    }
    status = -1;
  }
  ssize_t n;
  while ((n = read(pipefd[0], bytes, sizeof(bytes))) > 0)
    if (out && !incomplete &&
        (out->size + (size_t)n > (32U << 20) || m_buffer(out, bytes, (size_t)n)))
      incomplete = true;
  close(pipefd[0]);
  return !incomplete && status >= 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
}
int m_exec_env(const char *path, char *const argv[], char *const envp[],
               struct buffer *out, unsigned seconds) {
  return exec_capture(path, argv, envp, out, seconds, true);
}
/* Structured output must never include diagnostics. Inherit the service log. */
int m_exec_stdout(const char *path, char *const argv[], struct buffer *out, unsigned seconds) {
  return exec_capture(path, argv, NULL, out, seconds, false);
}
int m_exec(const char *path, char *const argv[], struct buffer *out, unsigned seconds) {
  return m_exec_env(path, argv, NULL, out, seconds);
}
void m_query_parameter(const char *url, const char *key, char *out,
                       size_t cap) {
  *out = 0;
  const char *p = strchr(url, '?');
  if (!p)
    return;
  size_t k = strlen(key);
  p++;
  while (*p) {
    const char *end = strchr(p, '&');
    if (!end)
      end = p + strlen(p);
    if ((size_t)(end - p) > k && p[k] == '=' && !strncmp(p, key, k)) {
      p += k + 1;
      size_t n = 0;
      while (p < end && n + 1 < cap) {
        char c = *p++;
        if (c == '%' && end - p >= 2) {
          char hex[3] = {p[0], p[1], 0}, *last;
          long v = strtol(hex, &last, 16);
          if (!*last) {
            c = (char)v;
            p += 2;
          }
        }
        out[n++] = c == '+' ? ' ' : c;
      }
      out[n] = 0;
      return;
    }
    p = *end ? end + 1 : end;
  }
}
