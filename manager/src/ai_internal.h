/* SPDX-License-Identifier: MIT */
#ifndef SDM_AI_INTERNAL_H
#define SDM_AI_INTERNAL_H

#include "manager.h"
#define AI_CATALOG_URL "https://raw.githubusercontent.com/shurshick/SmartDNS_Manager/main/manager/dns-ai/providers.json"
#define AI_STATE "active.hosts.dns-ai.json"
#define AI_CATALOG "dns-ai-catalog.json"
#define AI_MAX_PROVIDERS 32
#define AI_MAX_ENDPOINTS 8
#define AI_PUBLIC_CANDIDATES 128
#define AI_MAX_CANDIDATES (AI_PUBLIC_CANDIDATES + 32)
void catalog_add_manual(J *, J *);
#define AI_CATALOG_LIMIT (48U << 10)
#define AI_PROBE_MS 3500U
#define AI_GROK_PROBE_MS 6000U
#define AI_CLAUDE_GEMINI_PROBE_MS 10000U
#define AI_SCAN_SECONDS 120U
#define AI_HEALTH_SECONDS 300
#define AI_RETRY_SECONDS 15
#define AI_SEARCH_SECONDS 45
#define AI_REFILL_SECONDS 15
#define AI_ALTERNATIVE_SECONDS 1800
#define AI_RECENT_SUCCESS_SECONDS 7200
enum evidence { AI_FAILED, AI_UNKNOWN, AI_CF_CHALLENGE, AI_CONFIRMED, AI_BLOCKED, AI_CLAUDE_BROWSER };
enum check_kind { AI_TRACE, AI_CLAUDE_TRACE, AI_GOOGLE_API, AI_GROK_APP, AI_CHATGPT_WEB, AI_CLAUDE_WEB, AI_GEMINI_WEB, AI_GROK_WEB, AI_OPENROUTER_API, AI_OPENROUTER_WEB, AI_GEMINI_LOCATION };
struct ai_candidate { const char *id, *name, *url; };
enum aaaa_quality { AAAA_UNKNOWN, AAAA_POOR, AAAA_GOOD };
/* Only repeated transient failures are shared within one scan. */
struct ai_scan {
  struct failed_target {
    char ip[INET6_ADDRSTRLEN];
    enum check_kind kind;
    int error;
  } failed[32];
  unsigned count;
};
struct ai_probe {
  struct ai_scan *scan;
  char targets[AI_OPENROUTER_WEB+1][4][INET6_ADDRSTRLEN];
  unsigned challenged[AI_OPENROUTER_WEB+1];
  unsigned tcp_ok, https_tls_ok, http_ok, retries, shared_failures;
  char tls_error[512];
  uint64_t latency, first_exchange_ms, connect_ms;
  unsigned reused;
  bool inconclusive, unverified_target, https_retry, https_hard, primary;
  char https_detail[512];
  unsigned dns_ok, errors, timeouts, tls_ok, transport_errors;
  enum evidence services[DNS_AI_SERVICE_COUNT];
  enum aaaa_quality gemini_api, gemini_web;
  char gemini_region[64];
};
/* Full telemetry is capped at eight endpoints. Keep just a verdict and a
 * retry time per eligible catalog entry so eviction cannot erase a sweep. */
struct ai_sweep {
  char key[65], verdict[AI_MAX_CANDIDATES + 1];
  int64_t until[AI_MAX_CANDIDATES];
  size_t count;
};

extern const char *const ai_transports[];
const char *ai_service_id(unsigned index);

/* ai_catalog.c */
unsigned endpoint_transport(const char *url);
J *read_small(struct manager *m, const char *name);
J *catalog_load(struct manager *m, bool refresh, bool force);
size_t catalog_candidates(J *catalog, struct ai_candidate list[AI_MAX_CANDIDATES]);

/* ai_probe.c */
enum aaaa_quality gemini_quality(const struct ai_probe *probe);
bool gemini_region_supported(const char *country);
unsigned candidate_budget(unsigned profile);
bool candidate_score(struct manager *m, const char *url, unsigned profile,
                            const struct bootstrap_servers *boot, uint8_t *wire,
                            struct ai_probe *probe, const struct dns_question *sample,
                            bool current, struct ai_scan *scan);

/* ai_history.c */
char probe_failure(const struct ai_probe *probe);
uint64_t save_probe(J *history, const char *url, const struct ai_probe *probe,
                           unsigned profile, bool ok, time_t now);
bool recent_success(J *probe, time_t now);
void sweep_load(struct ai_sweep *s, J *previous, J *catalog, size_t count);
void sweep_record(struct ai_sweep *s, size_t index, const struct ai_probe *probe, J *row);
void sweep_save(const struct ai_sweep *s, J *result);
J *last_proof(J *probe);
enum reserve_kind { INDEPENDENT_PROVIDER, SHARED_PROVIDER, DUPLICATE_URL };
enum reserve_kind reserve_kind(struct ai_candidate candidate,struct ai_candidate primary,
                               const struct ai_candidate **pool,size_t used);
size_t standbys(const struct ai_candidate *list, size_t count,
                       struct ai_candidate selected, J *history, unsigned profile,
                       time_t now, const struct ai_candidate *out[AI_STANDBYS]);

#endif
