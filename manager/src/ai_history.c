/* SPDX-License-Identifier: MIT */
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include "ai_internal.h"

char probe_failure(const struct ai_probe *probe) {
  for (unsigned i = 0; i < DNS_AI_SERVICE_COUNT; i++)
    if (probe->services[i] == AI_BLOCKED) return 'r';
  if (probe->inconclusive) return 'u';
  return probe->timeouts ? 't' : 'f';
}

static int64_t proof_until(J *, unsigned, time_t);

/* A challenge can preserve a proof only for the exact set of already
 * verified service addresses. An unknown region is never new evidence. */
static bool challenged_proof(J *previous,const struct ai_probe *probe,unsigned profile) {
  if (!probe->inconclusive || probe->unverified_target || probe->errors || !probe->dns_ok ||
      !probe->https_tls_ok || probe->first_exchange_ms>AI_EXCHANGE_MS) return false;
  J *proof=last_proof(previous), *targets=m_get(proof,"targets");
  if (!json_object_is_type(targets,json_type_object)) return false;
  for (unsigned i=0;i<DNS_AI_SERVICE_COUNT;i++) {
    if (!(dns_ai_services(profile)&(1U<<i))) continue;
    if (strcmp(m_str(m_get(proof,"services"),ai_service_id(i)),"confirmed") ||
        (probe->services[i]!=AI_CONFIRMED && probe->services[i]!=AI_UNKNOWN &&
         probe->services[i]!=AI_CF_CHALLENGE)) return false;
  }
  unsigned count=0;
  bool challenge=false;
  for (unsigned k=0;k<=AI_OPENROUTER_WEB;k++) {
    challenge|=probe->challenged[k]!=0;
    for (unsigned j=0;j<4;j++) {
      const char *ip=probe->targets[k][j];
      if (!*ip) continue;
      char key[INET6_ADDRSTRLEN+12];
      snprintf(key,sizeof(key),"%u/%s",k,ip);
      if (!m_bool(targets,key)) return false;
      count++;
    }
  }
  return challenge && count==(unsigned)json_object_object_length(targets);
}

uint64_t save_probe(J *history, const char *url, const struct ai_probe *probe,
                           unsigned profile, bool ok, time_t now) {
  static const char *const evidence[] = {"failed", "unknown", "cloudflare_challenge", "confirmed", "blocked", "browser_check"};
  J *previous = m_get(history, url), *row = json_object_new_object();
  unsigned consecutive = ok ? 0 : (unsigned)m_int(previous, "consecutive") + 1U;
  if (consecutive > 6) consecutive = 6;
  int64_t successes = m_int(previous, "successes"), failures = m_int(previous, "failures");
  if (successes + failures >= 32) { successes /= 2; failures /= 2; }
  successes += ok;
  failures += !ok;
  uint64_t latency = probe->dns_ok ? probe->latency / probe->dns_ok : 0;
  /* Last twelve checks, oldest first. A recovered retry costs less than an outage. */
  const char *old=m_str(previous,"recent_checks");
  size_t n=strlen(old);
  if (strspn(old,"0124")!=n) { old=""; n=0; }
  char recent[13];
  snprintf(recent,sizeof(recent),"%.11s%c",old+(n>11 ? n-11 : 0),
           ok ? (probe->retries ? '1' : '0') :
           (probe->https_hard || probe_failure(probe)=='r') ? '4' : '2');
  unsigned penalty=0;
  for (size_t i=0;recent[i];i++) penalty+=(unsigned)(recent[i]-'0');
  penalty=penalty*100U/(4U*(unsigned)strlen(recent));
  m_text(row,"recent_checks",recent);
  m_num(row,"stability",100-(int)penalty);
  m_num(row,"https_retries",probe->retries);
  m_num(row,"shared_failures",probe->shared_failures);
  m_num(row,"tcp_ok",probe->tcp_ok);
  m_num(row,"https_tls_ok",probe->https_tls_ok);
  m_num(row,"http_ok",probe->http_ok);
  J *targets=json_object_new_object();
  for (unsigned k=0;k<=AI_OPENROUTER_WEB;k++) {
    for (unsigned j=0;j<4;j++) {
      const char *ip=probe->targets[k][j];
      if (!*ip || (probe->challenged[k]&(1U<<j))) continue;
      char key[INET6_ADDRSTRLEN+12];
      snprintf(key,sizeof(key),"%u/%s",k,ip);
      m_flag(targets,key,true);
    }
  }
  m_add(row,"targets",targets);
  m_num(row, "successes", successes);
  m_num(row, "failures", failures);
  m_num(row, "consecutive", consecutive);
  unsigned backoff = consecutive >= 4 ? 1800U : consecutive >= 2 ? 300U : 60U;
  if (!ok && probe_failure(probe) == 'r') backoff = 1920U;
  m_num(row, "until", ok ? 0 : now + backoff);
  m_num(row, "at", now);
  m_num(row, "latency_ms", (int64_t)latency);
  m_num(row, "first_exchange_ms", (int64_t)probe->first_exchange_ms);
  m_num(row, "connect_ms", (int64_t)probe->connect_ms);
  m_num(row, "reused", probe->reused);
  m_num(row, "dns_replies", probe->dns_ok);
  m_num(row, "errors", probe->errors);
  m_num(row, "timeouts", probe->timeouts);
  /* Keep the original proof through transient service checks, up to its original expiry. */
  bool timeout=probe->timeouts && !probe->dns_ok && probe->errors==probe->timeouts &&
               probe->transport_errors==probe->errors;
  bool challenged=!ok && !probe->primary && !probe->https_hard && challenged_proof(previous,probe,profile);
  bool keep=!probe->primary && !ok && !probe->https_hard && probe_failure(probe)!='r' &&
            proof_until(previous,profile,now)>now && (challenged ||
            ((consecutive==1 || probe->https_retry) && !probe->inconclusive && (timeout || probe->https_retry)));
  if (keep) m_add(row,"prior_proof",json_object_get(last_proof(previous)));
  if (!ok) {
    const char *reason=probe_failure(probe)=='r' ? "region" : keep && challenged ? "anti_abuse" : probe->inconclusive ? "unknown" :
        probe->https_hard ? "https_failure" : probe->https_retry ? "https_transient" :
        probe->timeouts ? "timeout" : "failed";
    m_text(row,"failure_reason",reason);
    if (*probe->tls_error) m_text(row,"tls_error",probe->tls_error);
    if (*probe->https_detail) m_text(row,"https_detail",probe->https_detail);
    const char *detail=*probe->https_detail ? probe->https_detail : probe->tls_error;
    if (*detail && (strcmp(m_str(previous,"https_detail"),probe->https_detail) ||
                    strcmp(m_str(previous,"tls_error"),probe->tls_error) ||
                    (!!m_get(previous,"prior_proof")!=keep))) {
      struct upstream server;
      if (!upstream_init(&server,url)) {
        fprintf(stderr,"SmartDNS DNS-AI probe profile=%u host=%s port=%s at=%lld reason=%s retained=%d: %s\n",
                profile,server.host,server.port,(long long)time(NULL),reason,keep,detail);
        upstream_free(&server);
      }
    }
  }
  if (dns_ai_services(profile) & DNS_AI_GEMINI) {
    static const char *const quality[] = {"unknown", "poor", "good"};
    m_text(row, "gemini_aaaa", quality[gemini_quality(probe)]);
    if (*probe->gemini_region) m_text(row,"gemini_region",probe->gemini_region);
  }
  m_flag(row, "encrypted_dns_ok", probe->dns_ok != 0);
  m_flag(row, "service_tls_ok", probe->https_tls_ok || probe->tls_ok);
  J *proof = json_object_new_object();
  for (unsigned i = 0; i < DNS_AI_SERVICE_COUNT; i++)
    if (dns_ai_services(profile) & (1U << i)) m_text(proof, ai_service_id(i), evidence[probe->services[i]]);
  m_add(row, "services", proof);
  if (!previous && json_object_object_length(history) >= 8) {
    const char *oldest = NULL;
    int64_t timestamp = INT64_MAX;
    /* Failed catalog probes must not push recent standbys out of the
     * bounded history. Within each class remove the oldest record first. */
    bool keep=false;
    json_object_object_foreach(history, key, value) {
      bool confirmed=proof_until(value,profile,now)>now;
      int64_t at=m_int(value,"at");
      if (!oldest || (keep && !confirmed) || (keep==confirmed && at<timestamp)) {
        timestamp=at;
        oldest=key;
        keep=confirmed;
      }
    }
    if (oldest) json_object_object_del(history, oldest);
  }
  m_add(history, url, row);
  return latency + probe->first_exchange_ms / 2U + probe->connect_ms / 4U + probe->errors * 100U +
         (probe->dns_ok - probe->reused) * 2U +
         penalty*5U;
}

static bool fresh_probe(J *probe, time_t now) {
  int64_t at = m_int(probe, "at");
  return m_int(probe, "successes") > 0 && !m_int(probe, "consecutive") && !m_bool(probe,"displaced") &&
         at > 0 && at <= now && now - at <= AI_RECENT_SUCCESS_SECONDS;
}


bool recent_success(J *probe, time_t now) {
  return fresh_probe(probe,now) &&
      strcmp(m_str(m_get(probe,"services"),"claude"),"browser_check");
}

void sweep_load(struct ai_sweep *s, J *previous, J *catalog, size_t count) {
  const char *providers = json_object_to_json_string_ext(m_get(catalog, "providers"), JSON_C_TO_STRING_PLAIN);
  m_hash(providers ? providers : "", providers ? strlen(providers) : 0, s->key);
  s->count = count;
  memset(s->verdict, '-', count);
  J *old = m_get(previous, "sweep");
  const char *marks = m_str(old, "verdict");
  J *until = m_get(old, "until");
  if (strcmp(s->key, m_str(old, "key")) || strlen(marks) != count ||
      strspn(marks, "-rtuf") != count || !json_object_is_type(until, json_type_array) ||
      json_object_array_length(until) != count) return;
  memcpy(s->verdict, marks, count);
  for (size_t i = 0; i < count; i++)
    s->until[i] = json_object_get_int64(json_object_array_get_idx(until, i));
}

void sweep_record(struct ai_sweep *s, size_t index, const struct ai_probe *probe, J *row) {
  if (index >= s->count) return;
  s->verdict[index] = probe_failure(probe);
  s->until[index] = m_int(row, "until");
}

void sweep_save(const struct ai_sweep *s, J *result) {
  J *saved = json_object_new_object(), *until = json_object_new_array();
  for (size_t i = 0; i < s->count; i++)
    json_object_array_add(until, json_object_new_int64(s->until[i]));
  m_text(saved, "key", s->key);
  m_text(saved, "verdict", s->verdict);
  m_add(saved, "until", until);
  m_add(result, "sweep", saved);
  J *summary = json_object_new_object();
  const char *keys[] = {"region", "timeout", "unknown", "failed"};
  const char marks[] = "rtuf";
  for (size_t i = 0; i < sizeof(marks) - 1; i++) {
    unsigned n = 0;
    for (size_t j = 0; j < s->count; j++) n += s->verdict[j] == marks[i];
    m_num(summary, keys[i], n);
  }
  m_num(summary, "total", s->count);
  m_flag(summary, "complete", !strchr(s->verdict, '-'));
  m_add(result, "search", summary);
}

J *last_proof(J *probe) {
  J *prior=m_get(probe,"prior_proof");
  return prior ? prior : probe;
}

static int64_t proof_until(J *proof, unsigned profile, time_t now) {
  proof=last_proof(proof);
  if (m_int(proof,"first_exchange_ms")>AI_EXCHANGE_MS ||
      !fresh_probe(proof, now) || !m_bool(proof, "encrypted_dns_ok") ||
      !m_bool(proof, "service_tls_ok") || m_int(proof, "until") > now) return 0;
  if ((dns_ai_services(profile)&DNS_AI_GEMINI) &&
      !gemini_region_supported(m_str(proof,"gemini_region"))) return 0;
  for (unsigned i=0; i<DNS_AI_SERVICE_COUNT; i++) {
    if (!(dns_ai_services(profile) & (1U<<i))) continue;
    const char *status=m_str(m_get(proof,"services"),ai_service_id(i));
    if (strcmp(status,"confirmed") &&
        !(i==1 && !strcmp(status,"browser_check"))) return 0;
  }
  return m_int(proof,"at") + AI_RECENT_SUCCESS_SECONDS;
}

int64_t m_ai_spare_until(J *row, const char *url, unsigned profile, time_t now) {
  if (!*url || !strcmp(url, m_str(row,"url")) || !m_ai_route(url, profile)) return 0;
  return proof_until(m_get(m_get(row,"history"),url),profile,now);
}

int64_t m_ai_standby_until(J *row, unsigned profile, time_t now) {
  return m_ai_spare_until(row,m_str(row,"standby_url"),profile,now);
}

enum reserve_kind reserve_kind(struct ai_candidate candidate,struct ai_candidate primary,
                               const struct ai_candidate **pool,size_t used) {
  if (!strcmp(candidate.url,primary.url)) return DUPLICATE_URL;
  bool shared=!strcmp(candidate.id,primary.id);
  for (size_t i=0;i<used;i++) {
    if (!strcmp(candidate.url,pool[i]->url)) return DUPLICATE_URL;
    if (!strcmp(candidate.id,pool[i]->id)) shared=true;
  }
  return shared ? SHARED_PROVIDER : INDEPENDENT_PROVIDER;
}

static bool overlaps(J *left,J *right) {
  J *a=m_get(last_proof(left),"targets"), *b=m_get(last_proof(right),"targets");
  if (!json_object_is_type(a,json_type_object) || !json_object_is_type(b,json_type_object)) return false;
  json_object_object_foreach(a,key,value) {
    if (json_object_get_boolean(value) && m_bool(b,key)) return true;
  }
  return false;
}

size_t standbys(const struct ai_candidate *list, size_t count,
                       struct ai_candidate selected, J *history, unsigned profile,
                       time_t now, const struct ai_candidate *out[AI_STANDBYS]) {
  size_t used=0;
  while (used<AI_STANDBYS) {
    int64_t best=now;
    unsigned best_rank=2000;
    const struct ai_candidate *pick=NULL;
    for (size_t i=0;i<count;i++) {
      enum reserve_kind kind=reserve_kind(list[i],selected,out,used);
      if (kind==DUPLICATE_URL) continue;
      J *record=m_get(history,list[i].url);
      unsigned rank=(m_get(record,"prior_proof")!=NULL) +
          2U*(!strcmp(m_str(m_get(last_proof(record),"services"),"claude"),"browser_check"));
      int64_t until=proof_until(record,profile,now);
      if (until<=now) continue;
      bool shared=overlaps(record,m_get(history,selected.url));
      for (size_t k=0;k<used && !shared;k++) shared=overlaps(record,m_get(history,out[k]->url));
      int64_t quality=m_int(record,"stability");
      unsigned loss=m_get(record,"stability") && quality>=0 && quality<=100 ? 100U-(unsigned)quality : 0;
      /* Provider diversity first, then proof class, independent destination next, then 0..100 loss. */
      rank=((kind*4U+rank)*2U+shared)*101U+loss;
      if (rank<best_rank || (rank==best_rank && until>best)) {
        best=until;pick=&list[i];best_rank=rank;
      }
    }
    if (!pick) break;
    out[used++]=pick;
  }
  return used;
}
