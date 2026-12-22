/* SPDX-License-Identifier: MIT */
#include <assert.h>
#define m_check_ip_until fixture_check_ip_until
#include "../../manager/src/api.c"
#undef m_check_ip_until

static unsigned round_number, calls[4];

J *fixture_check_ip_until(struct manager *m, const char *domain, const char *ip,
                          uint64_t deadline) {
  (void)m;
  assert(deadline > dns_now_ms());
  J *check = json_object_new_object();
  m_flag(check, "tls", true);
  if (!strcmp(domain, "cp.cloudflare.com")) {
    calls[0]++;
    return check;
  }
  assert(!strcmp(domain, "www.gstatic.com"));
  assert(strlen(ip) == 7 && !strncmp(ip, "1.1.1.", 6));
  unsigned index = (unsigned)(ip[6] - '0');
  assert(index >= 1 && index <= 3);
  unsigned attempt = ++calls[index];
  bool service = round_number < 2 &&
      (index == 1 ? attempt == 1 : index == 2 ? round_number == 0 : true);
  m_flag(check, "service", service);
  m_num(check, "milliseconds", index * 10);
  return check;
}

static void add_source(struct manager *m, const char *id, int priority,
                       const char *data) {
  char hash[65], rel[96], path[4096], url[96];
  m_hash(data, strlen(data), hash);
  snprintf(rel, sizeof(rel), "cache/%s.hosts", hash);
  m_path(m, path, rel);
  assert(!m_write(path, data, strlen(data)));
  snprintf(url, sizeof(url), "local:%s", id);
  J *source = json_object_new_object(), *state = json_object_new_object();
  m_text(source, "id", id);
  m_text(source, "url", url);
  m_num(source, "priority", priority);
  m_flag(source, "enabled", true);
  json_object_array_add(m_get(m->config, "sources"), source);
  m_text(state, "url", url);
  m_text(state, "sha256", hash);
  m_add(m_get(m->state, "sources"), id, state);
}

static void expect_preview(struct manager *m, size_t count, const char *chosen) {
  struct preview p;
  assert(!m_preview(m, &p));
  J *ips = m_get(p.entries, "www.gstatic.com");
  assert(json_object_array_length(ips) == count);
  if (chosen) assert(m_contains(ips, chosen));
  assert(!m_contains(ips, "9.9.9.9"));
  assert(json_object_array_length(m_get(p.entries, "unknown.test")) == 2);
  m_preview_free(&p);
}

int main(void) {
  struct manager m = {0};
  strcpy(m.dir, "/tmp/sdm-hosts-selection-XXXXXX");
  assert(mkdtemp(m.dir));
  m.config = m_json_parse("{\"sources\":[],\"manual\":{\"unknown.test\":[\"2.2.2.2\",\"3.3.3.3\"],"
      "\"cp.cloudflare.com\":[\"2.2.2.2\",\"3.3.3.3\"]},\"pinned\":{},\"selected\":{},\"groups\":[],"
      "\"rule_groups\":{},\"exclusions\":[],\"disabled\":[],\"auto_select_ip\":true}");
  m.state = json_object_new_object();
  assert(m_prepare_state(m.state));
  const char *primary = "1.1.1.1 www.gstatic.com\n1.1.1.2 www.gstatic.com\n1.1.1.3 www.gstatic.com\n";
  const char *secondary = "9.9.9.9 www.gstatic.com\n";
  add_source(&m, "primary", 0, primary);
  add_source(&m, "secondary", 10, secondary);
  m_text(m_get(m.state, "selections"), "www.gstatic.com", "1.1.1.1");
  expect_preview(&m, 3, NULL); /* Legacy unverified selection is ignored. */
  assert(!m_select_ips(&m));
  assert(calls[0] == 2 && calls[1] == 2 && calls[2] == 2 && calls[3] == 2);
  assert(!m_get(m_get(m.state, "selections"), "unknown.test"));
  assert(!m_get(m_get(m.state, "selections"), "cp.cloudflare.com"));
  expect_preview(&m, 1, "1.1.1.2");
  round_number = 1;
  memset(calls, 0, sizeof(calls));
  m_text(m_get(m.config, "pinned"), "cp.cloudflare.com", "2.2.2.2");
  assert(!m_select_ips(&m));
  assert(calls[0] == 0 && calls[1] == 2 && calls[2] == 1 && calls[3] == 2);
  expect_preview(&m, 1, "1.1.1.3");
  round_number = 2;
  memset(calls, 0, sizeof(calls));
  assert(!m_select_ips(&m));
  assert(calls[1] == 1 && calls[2] == 1 && calls[3] == 1);
  expect_preview(&m, 3, NULL);
  m_text(m_get(m.config, "pinned"), "www.gstatic.com", "1.1.1.1");
  memset(calls, 0, sizeof(calls));
  assert(!m_select_ips(&m));
  assert(!calls[0] && !calls[1] && !calls[2] && !calls[3]);
  expect_preview(&m, 1, "1.1.1.1");
  char path[4096], hash[65], rel[96];
  for (unsigned i = 0; i < 2; i++) {
    const char *data = i ? secondary : primary;
    m_hash(data, strlen(data), hash);
    snprintf(rel, sizeof(rel), "cache/%s.hosts", hash);
    m_path(&m, path, rel);
    assert(!unlink(path));
  }
  m_path(&m, path, "state.json");
  assert(!unlink(path));
  m_path(&m, path, "cache");
  assert(!rmdir(path) && !rmdir(m.dir));
  json_object_put(m.config);
  json_object_put(m.state);
  return 0;
}
