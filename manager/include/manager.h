/* SPDX-License-Identifier: MIT */
#ifndef SMARTDNS_MANAGER_H
#define SMARTDNS_MANAGER_H
#include "core.h"
#include "telemetry.h"
#include "transport.h"
#include <pthread.h>
#include <stdatomic.h>
#include <sys/types.h>

typedef struct json_object J;
J *m_keenetic_dns_snapshot(const char *);
bool m_recovery_answer(const uint8_t *, size_t);
struct ifaddrs;
J *m_recovery_endpoints(const char *,const struct ifaddrs *);
struct buffer {
  char *data;
  size_t size, capacity;
};
struct manager {
  char dir[4096], conf[4096], init[4096], address[320], platform[64],
      listen[320];
  J *config, *state;
  char *packed_state;
  pthread_mutex_t lock;
  _Atomic bool stop;
  uint64_t started;
  int lockfd;
  bool resident, recovery_read_only;
  char error[512];
  ino_t applied_hosts_inode;
  bool applied_hosts_mode;
  struct timespec applied_hosts_ctime;
  ino_t view_inode, ai_snapshot_inode;
  off_t view_size;
  time_t view_time;
  int64_t domains, wildcards, ips;
  unsigned ai_checking;
  struct dns_ai_profiles ai_applied;
  uint64_t ai_checked_ms[DNS_AI_PROFILE_COUNT];
  bool ai_polled;
  char marker[DNS_MAX_NAME];
};
struct preview {
  J *entries, *owners, *conflicts, *assignments, *groups, *exclusions, *diff;
  struct buffer hosts;
  char hash[65];
  struct dns_ai_profiles ai_profiles;
};
struct response {
  int status;
  bool deferred, static_asset;
  const unsigned char *gzip_asset;
  const char *type, *filename;
  struct buffer body;
  char mime[128], attachment[128];
};
void m_http_reply(int, const struct response *);
J *m_get(J *, const char *);
const char *m_str(J *, const char *);
int64_t m_int(J *, const char *);
bool m_bool(J *, const char *);
J *m_copy(J *);
void m_add(J *, const char *, J *);
void m_text(J *, const char *, const char *);
void m_num(J *, const char *, int64_t);
void m_flag(J *, const char *, bool);
int m_error(struct manager *, const char *, ...);
void m_hash(const void *, size_t, char[65]);
int m_buffer(struct buffer *, const void *, size_t);
int m_printf(struct buffer *, const char *, ...);
char *m_read(const char *, size_t, size_t *);
int m_write(const char *, const void *, size_t);
int m_json_save(const char *, J *);
J *m_json_file(const char *);
J *m_json_parse(const char *);
void m_path(struct manager *, char[4096], const char *);
int m_save(struct manager *);
void m_replace_state(struct manager *, J *);
bool m_prepare_state(J *);
void m_pack_state(struct manager *);
J *m_state_snapshot(struct manager *);
bool m_id(const char *);
bool m_domain(char *);
bool m_group_domain(char *);
int m_lower_utf8(const char *, char *, size_t);
bool m_public(const char *);
bool m_contains(J *, const char *);
char **m_keys(J *, size_t *);
int m_exec_env(const char *, char *const[], char *const[], struct buffer *, unsigned);
int m_exec(const char *, char *const[], struct buffer *, unsigned);
int m_exec_stdout(const char *, char *const[], struct buffer *, unsigned);
void m_query_parameter(const char *, const char *, char *, size_t);
J *m_resources(void);
J *m_router_resources(void);
J *m_default(void);
void m_journal_preferences(J *, J *);
J *m_named_profile(J *config, const char *id);
int m_validate(struct manager *, J *);
int m_interval_minutes(J *settings);
J *m_ai_domains(void);
J *m_ai_group_profiles(J *);
bool m_ai_url(const char *);
bool m_ai_route(const char *, unsigned);
int64_t m_ai_standby_until(J *, unsigned, time_t);
int64_t m_ai_spare_until(J *, const char *, unsigned, time_t);
bool m_ai_service_failed(J *row);
int m_ai_transport(const char *);
J *m_ai_catalog_status(struct manager *, bool);
J *m_dns_subscription_status(struct manager *, const char *, bool);
void m_dns_catalog_tick(struct manager *);
int m_dns_catalog_main(int, char **);
int m_dns_catalog_probe_main(int, char **);
J *m_ai_status(struct manager *);
int m_ai_apply_ready(struct manager *, struct dns_ai_profiles);
void m_ai_tick(struct manager *);
int m_ai_scan_main(int, char **);
time_t m_next_source_check(J *config, J *source, J *state);
J *m_parse_hosts(struct manager *, const char *, size_t, bool, const char *,
                 J **);
J *m_manual_import(struct manager *, const char *, size_t, J **);
const char *m_matching_rule(J *, const char *);
int m_record_list(struct manager *, struct preview *);
int m_preview(struct manager *, struct preview *);
int m_preview_candidates(struct manager *, struct preview *);
void m_preview_free(struct preview *);
J *m_preview_json(struct preview *);
J *m_compare(J *, J *);
int m_seed(struct manager *, const char *, size_t);
int m_update(struct manager *, bool, const char *, bool);
int m_apply(struct manager *, struct preview *, const char *);
bool m_rule_config_changed(J *active,J *desired,bool copy_changes);
J *m_snapshot(struct manager *);
int m_backup(struct manager *, J *);
J *m_backups(struct manager *);
int m_restore(struct manager *, J *, bool);
enum { M_RECOVERY_UNREADABLE = -2 };
int m_recover(struct manager *);
void m_event(struct manager *, const char *, const char *, const char *, J *);
J *m_ipc(struct manager *, const char *, const char *, J *);
int m_ipc_raw(struct manager *, const char *, const char *, J *,
              struct buffer *);
J *m_profile(struct manager *);
int m_set_profile(struct manager *, J *);
int m_service(struct manager *, const char *);
int m_reload(struct manager *);
int m_verify(struct manager *, const char *);
bool m_running(struct manager *);
int m_dns(const char *, const char *, uint16_t, bool, uint8_t *, size_t *);
J *m_dns_result(const char *, const char *, uint16_t);
int m_fetch_dns_list(struct manager *, const char *, J *, bool, struct buffer *, J **, int *);
int m_fetch(struct manager *, const char *, J *, bool, struct buffer *, J **);
int m_source_url(const char *, struct upstream *);
int m_https(struct manager *, const char *, const char *, bool, struct buffer *,
            int *);
enum probe_failure_kind { PROBE_TCP=-2, PROBE_TLS_RETRY=-3, PROBE_CERT=-4, PROBE_HTTP=-5 };
int m_https_probe(struct manager *, const char *, const char *, uint64_t,
                  struct buffer *, int *, bool *, size_t,const char *form);
J *m_check_ip(struct manager *, const char *, const char *);
const char *m_ip_service_path(const char *);
J *m_check_ip_until(struct manager *, const char *, const char *, uint64_t);
J *m_diagnose(struct manager *, const char *, const char *);
int m_select_ips(struct manager *);
void m_route(struct manager *, const char *, const char *, const char *,
             struct response *);
int m_remote_task(struct manager *, const char *, const char *, const char *,
                  struct response *);
int m_run_task(struct manager *, const char *);
int manager_main(int, char **);
bool m_manager_stopping(void);
int m_openwrt_guard(bool release);
int m_install_main(int, char **);
int m_update_main(int, char **);
int m_manager_lock(struct manager *);
int m_schedule_cli(struct manager *, int, char **);
void m_update_tick(struct manager *, time_t);
void m_router_clock_init(void);
bool m_valid_schedule(J *);
void m_update_http(struct manager *, const char *, const char *, bool, int,
                   const char *, size_t, size_t, struct response *);
#endif
