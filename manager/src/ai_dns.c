/* SPDX-License-Identifier: MIT */
#include <signal.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>
#include "ai_internal.h"

static const struct { const char *suffix; unsigned service; } domains[] = {
    {"chatgpt.com", 1}, {"openai.com", 1}, {"oaistatic.com", 1}, {"oaiusercontent.com", 1},
    {"oaistatsig.com", 1}, {"cdn.openaimerge.com", 1}, {"chat.com", 1},
    {"claude.ai", 2}, {"claude.com", 2}, {"anthropic.com", 2}, {"claudeusercontent.com", 2},
    {"claude.app", 2}, {"claudemcpcontent.com", 2},
    {"gemini.google.com", 4}, {"gemini.google", 4}, {"bard.google.com", 4},
    {"aistudio.google.com", 4}, {"ai.studio", 4}, {"ai.google.dev", 4},
    {"makersuite.google.com", 4}, {"generativeai.google", 4}, {"generativelanguage.googleapis.com", 4},
    {"geminiweb-pa.clients.google.com", 4}, {"geminiweb-pa.clients6.google.com", 4},
    {"alkalicore-pa.clients6.google.com", 4}, {"webchannel-alkalimakersuite-pa.clients6.google.com", 4},
    {"jnn-pa.googleapis.com", 4}, {"geller-pa.googleapis.com", 4},
    {"robinfrontend-pa.googleapis.com", 4}, {"proactivebackend-pa.googleapis.com", 4},
    {"alkalimakersuite-pa.clients6.google.com", 4}, {"gemini.gstatic.com", 4},
    {"cloudaicompanion.googleapis.com", 4}, {"cloudcode-pa.googleapis.com", 4},
    {"antigravity.google", 4}, {"antigravity.google.com", 4}, {"antigravity-unleash.goog", 4},
    {"antigravity-pa.googleapis.com", 4}, {"antigravity.googleapis.com", 4},
    {"aicode.googleapis.com", 4}, {"aida.googleapis.com", 4}, {"daily-cloudcode-pa.googleapis.com", 4},
    {"antigravity-cli-auto-updater-974169037036.us-central1.run.app", 4},
    {"antigravity-hub-auto-updater-974169037036.us-central1.run.app", 4},
    {"businessaicode.googleapis.com", 4}, {"businessaicode.mtls.googleapis.com", 4},
    {"businessaicode.us.rep.googleapis.com", 4}, {"businessaicode.eu.rep.googleapis.com", 4},
    {"aiplatform.googleapis.com", 4}, {"aiplatform.mtls.googleapis.com", 4},
    {"aiplatform.us.rep.googleapis.com", 4}, {"aiplatform.eu.rep.googleapis.com", 4},
    {"discoveryengine.googleapis.com", 4}, {"discoveryengine.mtls.googleapis.com", 4},
    {"us-discoveryengine.googleapis.com", 4}, {"us-discoveryengine.mtls.googleapis.com", 4},
    {"eu-discoveryengine.googleapis.com", 4}, {"eu-discoveryengine.mtls.googleapis.com", 4},
    {"openrouter.ai", DNS_AI_OPENROUTER}, {"grok.com", DNS_AI_GROK}, {"grokusercontent.com", DNS_AI_GROK},
    {"accounts.x.ai", DNS_AI_GROK}, {"accounts.spacexsi.com", DNS_AI_GROK},
    {"api.x.ai", DNS_AI_GROK}, {"app-media.x.ai", DNS_AI_GROK}, {"media.x.ai", DNS_AI_GROK},
  };
J *m_ai_domains(void) {
  J *result=json_object_new_array();
  for(size_t i=0;i<sizeof(domains)/sizeof(*domains);i++)
    json_object_array_add(result,json_object_new_string(domains[i].suffix));
  return result;
}
static unsigned domain_profile(const char *domain) {
  if (*domain=='*' && domain[1]!='.') domain++;
  size_t n = strlen(domain);
  for (size_t i = 0; i < sizeof(domains) / sizeof(*domains); i++) {
    size_t suffix = strlen(domains[i].suffix);
    if (n >= suffix && (n == suffix || domain[n - suffix - 1] == '.') &&
        !strcmp(domain + n - suffix, domains[i].suffix))
      return domains[i].service;
  }
  return 0;
}

J *m_ai_group_profiles(J *config) {
  J *result = NULL, *groups = m_get(config, "groups");
  for (size_t i = 0; i < json_object_array_length(groups); i++) {
    J *group = json_object_array_get_idx(groups, i);
    if (!m_bool(group, "ai_dns"))
      continue;
    if (!result)
      result = json_object_new_object();
    m_num(result, m_str(group, "id"), 0);
  }
  if (!result)
    return NULL;
  J *assignments = m_get(config, "rule_groups");
  json_object_object_foreach(assignments, domain, group) {
    J *profile = m_get(result, json_object_get_string(group));
    if (profile) {
      unsigned old = (unsigned)json_object_get_int(profile);
      if (old != DNS_AI_SERVICE_MASK)
        json_object_set_int(profile, (int)(old | domain_profile(domain)));
    }
  }
  for (size_t i = 0; i < json_object_array_length(groups); i++) {
    J *group = json_object_array_get_idx(groups, i);
    J *profile = m_get(result, m_str(group, "id"));
    int code = m_ai_transport(m_str(group, "ai_transport"));
    unsigned services = profile ? (unsigned)json_object_get_int(profile) : 0U;
    if (services)
      json_object_set_int(profile, (int)dns_ai_profile_id(services, code > 0 ? (unsigned)code : 0U));
  }
  return result;
}

bool m_ai_service_failed(J *row) {
  if (m_bool(row, "confirmed_failure")) return true;
  return !strcmp(m_str(row, "phase"), "unavailable") &&
         !strcmp(m_str(row, "reason"), "no_confirmed_endpoint") &&
         m_int(row, "failures") > 0;
}

bool m_ai_route(const char *url, unsigned profile) {
  return profile < DNS_AI_PROFILE_COUNT && dns_ai_services(profile) && m_ai_url(url) &&
         (!dns_ai_transport(profile) || endpoint_transport(url) == dns_ai_transport(profile));
}

static bool read_question(J *row, const char *name_key, const char *type_key, struct dns_question *q) {
  const char *name = m_str(row, name_key);
  int64_t type = m_int(row, type_key);
  if (!*name || strlen(name) >= sizeof(q->name) || type <= 0 || type > UINT16_MAX) return false;
  memcpy(q->name, name, strlen(name) + 1);
  q->type = (uint16_t)type;
  return true;
}

enum scan_mode { ROUTINE, REFILL, EARLY_REFILL, DEGRADED, SLOW_TRANSPORT };

/* Two bytes per catalog address, separate from the eight detailed probes.
 * A past win affects order only. It never authorizes an unverified route. */
struct reserve_round {
  const char *lost;
  int64_t retry_at;
  char marks[AI_MAX_CANDIDATES+1], wins[AI_MAX_CANDIDATES+1];
};

static void reserve_load(struct reserve_round *round, J *previous, const char *key,
                         const struct ai_candidate *list, size_t count) {
  J *failure=m_get(previous,"reserve_failure");
  round->lost=m_str(failure,"url");
  round->retry_at=m_int(failure,"retry_at");
  J *old=m_get(previous,"reserve_scan");
  const char *marks=m_str(old,"marks"), *wins=m_str(old,"wins");
  bool match=!strcmp(m_str(old,"key"),key) && strlen(marks)==count && strlen(wins)==count &&
      strspn(marks,"-srtuf")==count && strspn(wins,"012")==count;
  for (size_t i=0;i<count;i++) {
    J *record=m_get(m_get(previous,"history"),list[i].url);
    round->marks[i]=match ? marks[i] : '-';
    round->wins[i]=match ? wins[i] : m_int(record,"successes")>0 ? '1' : '0';
  }
}

/* Probe order can favor quick coverage. Within a tier prefer earlier successes,
 * then follow the rotating cursor. Never probe an address twice in a round. */
static size_t reserve_pick(struct reserve_round *round,const struct ai_candidate *list,
    size_t count,size_t cursor,struct ai_candidate primary,J *history,time_t now,
    const struct ai_candidate **pool,size_t available,bool prefer_shared) {
  size_t best=count;
  unsigned best_rank=24;
  for (size_t n=0;n<count;n++) {
    size_t i=(cursor+n)%count;
    if (round->marks[i]!='-') continue;
    enum reserve_kind kind=reserve_kind(list[i],primary,pool,available);
    if (kind==DUPLICATE_URL || (kind==SHARED_PROVIDER && available==AI_STANDBYS)) continue;
    int64_t until=m_int(m_get(history,list[i].url),"until");
    bool lost=round->lost && !strcmp(round->lost,list[i].url);
    if (lost && !m_get(history,list[i].url)) until=round->retry_at;
    if (until>now && until<=now+1920) continue;
    if (!prefer_shared && kind==INDEPENDENT_PROVIDER && !available && lost && round->wins[i]=='2') return i;
    unsigned rank=round->wins[i]=='2' ? 0 : round->wins[i]=='1' ? 1 : 2;
    for (size_t j=0;j<count;j++)
      if (round->marks[j]!='-' && !strcmp(list[i].id,list[j].id)) { rank+=3; break; }
    /* A different transport of the active provider can quickly fill an
     * empty slot while the independent-provider search continues. */
    bool peer=!strcmp(list[i].id,primary.id) && endpoint_transport(list[i].url)!=endpoint_transport(primary.url);
    if (prefer_shared && !available && kind==SHARED_PROVIDER && !peer) rank+=6;
    if ((kind==SHARED_PROVIDER)!=prefer_shared) rank+=12;
    if (rank<best_rank) { best_rank=rank; best=i; }
  }
  return best;
}

static void reserve_save(J *result,struct reserve_round *round,const char *key,
                         const struct ai_candidate *list,size_t count,const char *primary) {
  J *info=json_object_new_object();
  unsigned total=0,checked=0,counts[256]={0};
  for (size_t i=0;i<count;i++) {
    if (!strcmp(list[i].url,primary)) continue;
    total++;
    if (round->marks[i]!='-') { checked++; counts[(unsigned char)round->marks[i]]++; }
  }
  m_text(info,"key",key);
  m_text(info,"marks",round->marks);
  m_text(info,"wins",round->wins);
  m_num(info,"total",total);
  m_num(info,"checked",checked);
  m_num(info,"region",counts['r']);
  m_num(info,"timeout",counts['t']);
  m_num(info,"unknown",counts['u']);
  m_num(info,"failed",counts['f']);
  m_add(result,"reserve_scan",info);
}
static J *scan_route(struct manager *m, unsigned profile, J *previous, J *catalog,
               const struct bootstrap_servers *boot, uint8_t *wire,
               const struct dns_question *sample, enum scan_mode mode) {
  bool gemini=(dns_ai_services(profile)&DNS_AI_GEMINI)!=0;
  bool reset_region=gemini && !m_bool(previous,"gemini_region_check");
  struct ai_candidate current = { m_str(previous, "provider"), m_str(previous, "name"),
                                 m_str(previous, "url") };
  struct ai_candidate list[AI_MAX_CANDIDATES];
  size_t raw_count = catalog_candidates(catalog, list), count = 0;
  for (size_t i = 0; i < raw_count; i++)
    if (m_ai_route(list[i].url, profile)) list[count++] = list[i];
  size_t cursor = count ? (size_t)m_int(previous, "cursor") % count : 0, next_cursor = cursor;
  size_t current_index = count;
  for (size_t i = 0; i < count; i++)
    if (!strcmp(current.url, list[i].url)) { current = list[i]; current_index = i; break; }
  if ((!strncmp(current.id,"manual:",7) && current_index==count) || !m_ai_route(current.url, profile)) current = (struct ai_candidate){"", "", ""};
  struct ai_candidate selected = current;
  /* The previous verifier's verdicts and timers cannot authorize or delay
   * the new region check. Keep the active route while finding new proof. */
  J *prior_history = reset_region ? NULL : m_get(previous, "history");
  J *history = json_object_new_object();
  /* save_probe replaces entire rows; unchanged probe details can be shared. */
  if (json_object_is_type(prior_history, json_type_object)) {
    json_object_object_foreach(prior_history, url, record) {
      m_add(history, url, json_object_get(record));
    }
  }
  struct ai_probe probe;
  struct ai_scan scan={0};
  struct ai_sweep sweep = {0};
  sweep_load(&sweep, reset_region ? NULL : previous, catalog, count);
  struct reserve_round round={0};
  reserve_load(&round,reset_region ? NULL : previous,sweep.key,list,count);
  struct dns_question incident = {0}, queued = {0};
  const struct dns_question *pending = NULL;
  if (read_question(previous, "incident_name", "incident_type", &incident)) {
    if (read_question(previous, "pending_name", "pending_type", &queued)) pending = &queued;
    if (sample && (sample->type != incident.type || strcmp(sample->name, incident.name))) pending = sample;
    sample = &incident;
  }
  const char *claude_challenge_url = NULL;
  time_t now = time(NULL);
  /* A successful visit is not a permanent skip after eviction or expiry. */
  for (size_t i=0;i<count;i++)
    if (round.marks[i]=='s' && m_ai_spare_until(previous,list[i].url,profile,now)<=now)
      round.marks[i]='-';
  J *last_failure=reset_region ? NULL : m_get(previous,"reserve_failure");
  const char *lost_url=NULL;
  const char *phase = "unavailable", *reason = "no_confirmed_endpoint";
  int64_t failures = m_int(previous, "failures");
  bool current_ok = false, seek_better_aaaa = false;
  bool current_browser = false, selected_browser = false;
  bool region = false, transport_failed = false;
  int64_t health_due=m_int(previous,"next"), refill_due=m_int(previous,"next_refill");
  bool early_refill=mode==EARLY_REFILL && !sample && !reset_region && *current.url &&
      !strcmp(m_str(previous,"phase"),"ready") && health_due>now && health_due<=now+AI_HEALTH_SECONDS &&
      refill_due>0 && refill_due<=now && m_get(prior_history,current.url);
  if (mode==EARLY_REFILL) mode=REFILL;
  /* Leave time for the last candidate and for returning the new cursor to the parent. */
  uint64_t last_start = dns_now_ms() + AI_SCAN_SECONDS * 1000U -
                        candidate_budget(profile) - AI_PROBE_MS - 5000U;
  if (early_refill) {
    current_ok=true;
    phase="ready";
    reason=m_str(previous,"reason");
    selected_browser=current_browser=!strcmp(m_str(m_get(m_get(prior_history,current.url),"services"),"claude"),"browser_check");
  } else if (*current.url) {
    current_ok = candidate_score(m, current.url, profile, boot, wire, &probe, sample, true, &scan);
    /* A single slow background probe is not a reason to switch routes. */
    if (current_ok && probe.first_exchange_ms>AI_EXCHANGE_MS &&
        m_int(m_get(prior_history,current.url),"first_exchange_ms")>AI_EXCHANGE_MS)
      mode=SLOW_TRANSPORT;
    selected_browser = current_browser = current_ok && probe.services[1] == AI_CLAUDE_BROWSER;
    /* A healthy IPv4 route stays usable. Only use the scheduled alternative
     * probe to improve it after two observed incompatible AAAA checks. */
    seek_better_aaaa = current_ok && gemini_quality(&probe) == AAAA_POOR && !probe.timeouts &&
        !strcmp(m_str(m_get(prior_history, current.url), "gemini_aaaa"), "poor");
    if (probe.services[1] == AI_CF_CHALLENGE) claude_challenge_url = current.url;
    save_probe(history, current.url, &probe, profile, current_ok, now);
    if (!current_ok) {
      region = probe_failure(&probe) == 'r';
      transport_failed = !probe.dns_ok && probe.transport_errors && probe.transport_errors == probe.errors;
      sweep_record(&sweep, current_index, &probe, m_get(history, current.url));
    }
    if (current_ok) { phase = "ready"; reason = "reconfirmed"; }
    else if (mode!=DEGRADED && mode!=SLOW_TRANSPORT && !failures && !region && (!sample || probe.timeouts || probe.inconclusive)) {
      phase = "retry"; reason = "checking_failure";
    }
  }
  int64_t next_alternative = reset_region ? 0 : m_int(previous, "next_alternative");
  if (next_alternative > now + AI_ALTERNATIVE_SECONDS) next_alternative = 0;
  bool filling_only=mode==REFILL && next_alternative>now;
  /* Do not wait out the 30-minute timer after the last proof expires. */
  const struct ai_candidate *prior_pool[AI_STANDBYS];
  size_t prior_available=standbys(list,count,current,prior_history,profile,now,prior_pool);
  bool shared_pool=false;
  for (size_t j=0;j<prior_available;j++)
    if (reserve_kind(*prior_pool[j],current,prior_pool,j)==SHARED_PROVIDER) shared_pool=true;
  if (current_ok && (mode!=ROUTINE || ((!prior_available || shared_pool) && !sample && m_int(previous,"next")<=now)))
    next_alternative=0;
  if (strcmp(phase, "retry") && count && (!current_ok || next_alternative <= now)) {
    /* A provisional route ranks last even if it is newer. Refresh by
     * expiry, not by position in the pool. */
    const char *oldest="";
    int64_t oldest_at=INT64_MAX;
    bool conditional=false;
    for (size_t j=0;j<prior_available;j++) {
      J *proof=last_proof(m_get(prior_history,prior_pool[j]->url));
      if (!strcmp(m_str(m_get(proof,"services"),"claude"),"browser_check")) conditional=true;
      if (m_int(proof,"at")<oldest_at) {
        oldest_at=m_int(proof,"at");
        oldest=prior_pool[j]->url;
      }
    }
    bool expiring=prior_available && now-oldest_at>=AI_RECENT_SUCCESS_SECONDS-AI_ALTERNATIVE_SECONDS;
    bool filling=current_ok && !expiring && (mode==REFILL || (mode==ROUTINE && (!prior_available || conditional || shared_pool))) &&
                 (prior_available<AI_STANDBYS || conditional || shared_pool);
    unsigned budget = current_ok ? (filling && !prior_available ? 4 : 1) : *current.url ? 4 : 8;
    /* A partial pool gets one extra same-provider attempt per vacancy.
     * Keep the regular probe for independent discovery if vacancies remain. */
    size_t quick=filling && prior_available ? AI_STANDBYS-prior_available : 0;
    /* Only untested addresses compete until all eligible entries have a verdict. */
    bool incomplete = strchr(sweep.verdict, '-') != NULL;
    bool prioritize = !current_ok && *current.url && incomplete;
    const struct ai_candidate **pool=prior_pool;
    size_t available=prior_available;
    const char *standby=available ? pool[0]->url : "";
    unsigned passes = filling ? 1 : current_ok ? 3 : prioritize ? 10 : 1;
    bool tried_transport = false, missed_spare = false;
    if (current_ok && !filling_only) next_alternative = now + AI_ALTERNATIVE_SECONDS;
    for (unsigned pass = 0; pass < passes && budget; pass++) {
      uint64_t best = UINT64_MAX;
      bool best_aaaa = false;
      for (size_t i = 0; i < count && budget && dns_now_ms() < last_start; i++) {
        size_t index = (cursor + i) % count;
        bool quick_probe=false;
        if (filling) {
          bool prefer_shared=quick || (!prior_available && (!i || (missed_spare && i%2==0)));
          index=reserve_pick(&round,list,count,next_cursor,current,history,now,pool,available,prefer_shared);
          if (index==count && !i) {
            memset(round.marks,'-',count);
            index=reserve_pick(&round,list,count,next_cursor,current,history,now,pool,available,prefer_shared);
          }
          if (index==count) break;
          quick_probe=quick && reserve_kind(list[index],current,pool,available)==SHARED_PROVIDER;
        }
        struct ai_candidate candidate = list[index];
        bool same_provider = *current.id && !strcmp(current.id, candidate.id);
        bool prefer_dot = mode==SLOW_TRANSPORT && !region && same_provider &&
            !strncmp(current.url,"https://",8) && !strncmp(candidate.url,"tls://",6);
        bool peer_transport = (transport_failed || prefer_dot) && same_provider &&
            endpoint_transport(candidate.url) != endpoint_transport(current.url);
        int64_t until = m_int(m_get(history, candidate.url), "until");
        if (current_ok && !filling) {
          /* Preserve transport recovery and scheduled proof renewal. */
          size_t slot=0;
          while (slot<available && strcmp(pool[slot]->id,candidate.id)) slot++;
          bool refresh=available==AI_STANDBYS || expiring;
          bool renew=expiring && !strcmp(candidate.url,oldest);
          unsigned priority=renew ? 0 : same_provider && !current_browser ? 2 :
              (refresh ? strcmp(candidate.url,oldest)!=0 : slot<available);
          if (mode!=ROUTINE) {
            if (same_provider && !prefer_dot && !(mode==REFILL && renew)) continue;
            if (filling_only && slot<available && !refresh) continue;
            /* A degraded route needs a freshly tested replacement. When
             * refilling a depleted pool, prefer a different provider. */
            if (mode==SLOW_TRANSPORT)
              priority=prefer_dot ? 0U : 1U+(available && strcmp(candidate.url,standby)!=0);
            else if (mode==DEGRADED) priority=available && strcmp(candidate.url,standby)!=0;
            else priority=refresh ? strcmp(candidate.url,oldest)!=0 : slot<available;
          }
          if (pass != priority) continue;
        } else if (prioritize) {
          J *prior = m_get(prior_history, candidate.url);
          bool known = recent_success(prior, now);
          unsigned priority = !strcmp(candidate.url, standby) ? 0 :
              1U + (known ? 0U : 2U) + (same_provider ? 0U : 1U);
          if (priority && gemini && (!known || strcmp(m_str(prior, "gemini_aaaa"), "good"))) priority += 2U;
          if (region && same_provider) priority = 8;
          if (mode==SLOW_TRANSPORT && !region) priority=prefer_dot ? 0 : priority+1;
          else if (transport_failed) priority = peer_transport && !tried_transport ? 0 : priority + 1;
          if (pass != priority) continue;
        }
        if (sweep.until[index] > until) until = sweep.until[index];
        if (!strcmp(candidate.url, current.url) || (until > now && until <= now + 1920) ||
            (!current_ok && incomplete && sweep.verdict[index] != '-'))
          continue;
        if (quick_probe) quick--;
        else budget--;
        if (peer_transport) tried_transport = true;
        next_cursor = (index + 1) % count;
        bool ok = candidate_score(m, candidate.url, profile, boot, wire, &probe, sample, false, &scan);
        if (!claude_challenge_url && probe.services[1] == AI_CF_CHALLENGE)
          claude_challenge_url = candidate.url;
        bool had_proof=m_ai_spare_until(previous,candidate.url,profile,now)>now;
        uint64_t score = save_probe(history, candidate.url, &probe, profile, ok, now);
        J *tested=m_get(history,candidate.url);
        if (!ok && had_proof) lost_url=candidate.url;
        if (ok) round.wins[index]=probe.services[1]==AI_CLAUDE_BROWSER ? '1' : '2';
        else if (!had_proof && round.wins[index]>'0') round.wins[index]--;
        if (!filling) {
          if (ok || m_get(tested,"prior_proof")) round.marks[index]='s';
          else if (had_proof) {
            round.marks[index]='-';
            round.wins[index]='2';
          } else round.marks[index]=probe_failure(&probe);
        }
        if (filling) {
          round.marks[index]=ok ? 's' : probe_failure(&probe);
          if (!ok) missed_spare=true;
          if (ok) {
            available=standbys(list,count,current,history,profile,now,prior_pool);
            if (available==AI_STANDBYS) budget=0;
          }
        }
        if (!ok) sweep_record(&sweep, index, &probe, m_get(history, candidate.url));
        bool compatible = gemini_quality(&probe) == AAAA_GOOD;
        bool browser = probe.services[1] == AI_CLAUDE_BROWSER;
        if (ok && browser) {
          /* Keep one provisional route while the remaining probe budget looks
           * for a confirmed login. Never displace a healthy current route. */
          if (!current_ok && strcmp(phase, "ready")) {
            phase = "ready";
            reason = same_provider ? "another_transport" : *current.url ? "another_provider" : "first_choice";
            selected = candidate;
            selected_browser = true;
          }
          continue;
        }
        if (ok && (!current_ok || mode==DEGRADED || mode==SLOW_TRANSPORT || current_browser || (seek_better_aaaa && compatible)) &&
            (best == UINT64_MAX || (compatible && !best_aaaa) ||
             (compatible == best_aaaa && score < best))) {
          phase = "ready";
          reason = same_provider ? "another_transport" : *current.url ? "another_provider" : "first_choice";
          best = score;
          best_aaaa = compatible;
          selected = candidate;
          selected_browser = false;
          if (*current.url) break;
        }
      }
      if (best != UINT64_MAX) break;
    }
  }
  bool ready = !strcmp(phase, "ready"), switched = strcmp(current.url, selected.url) != 0;
  if ((mode==DEGRADED || mode==SLOW_TRANSPORT) && current_ok && switched) {
    /* A successful service probe alone cannot put a failing client route
     * straight back in the reserve list. Require a later fresh proof. */
    if (mode==SLOW_TRANSPORT) {
      reason="slow_transport";
      m_num(m_get(history,current.url),"until",now+AI_HEALTH_SECONDS);
      m_flag(m_get(history,current.url),"displaced",true);
    } else {
      reason="client_failures";
      json_object_object_del(history,current.url);
    }
  }
  J *result = json_object_new_object();
  if (gemini) m_flag(result,"gemini_region_check",true);
  if (lost_url) {
    J *issue=json_object_new_object(), *failed=m_get(history,lost_url);
    m_text(issue,"url",lost_url);
    json_timestamp(issue,"at",now);
    m_num(issue,"retry_at",m_int(failed,"until"));
    m_text(issue,"reason",m_str(failed,"failure_reason"));
    m_text(issue,"detail",*m_str(failed,"https_detail") ? m_str(failed,"https_detail") : m_str(failed,"tls_error"));
    m_flag(issue,"retained",m_get(failed,"prior_proof")!=NULL);
    m_add(result,"reserve_failure",issue);
  } else if (last_failure) m_add(result,"reserve_failure",json_object_get(last_failure));
  if (switched && current_index<count) round.marks[current_index]='-';
  reserve_save(result,&round,sweep.key,list,count,selected.url);
  if (!ready) sweep_save(&sweep, result);
  if (ready && pending) {
    /* A newer error arrived for a different question while recovering.
     * Keep the normal retry cadence and verify it before clearing the cap. */
    ready = false;
    phase = "retry";
    sample = pending;
    pending = NULL;
  }
  if (!ready) {
    if (m_ai_service_failed(previous)) m_flag(result, "confirmed_failure", true);
    if (sample) {
      m_text(result, "incident_name", sample->name);
      m_num(result, "incident_type", sample->type);
    }
    if (pending) {
      m_text(result, "pending_name", pending->name);
      m_num(result, "pending_type", pending->type);
    }
  }
  const struct ai_candidate *pool[AI_STANDBYS];
  size_t available=standbys(list,count,selected,history,profile,now,pool);
  if (*selected.url && available) {
    J *urls=json_object_new_array();
    J *shared=json_object_new_array();
    for (size_t i=0;i<available;i++) {
      J *url=json_object_new_string(pool[i]->url);
      json_object_array_add(urls,url);
      if (reserve_kind(*pool[i],selected,pool,i)==SHARED_PROVIDER)
        json_object_array_add(shared,json_object_get(url));
    }
    m_add(result,"shared_standbys",shared);
    m_add(result,"standby_urls",urls);
    const char *standby=pool[0]->url;
    m_text(result, "standby_url", standby);
    json_timestamp(result, "standby_checked", m_int(last_proof(m_get(history, standby)), "at"));
  }
  if (ready && selected_browser) m_text(result, "claude_challenge_url", selected.url);
  else if (!ready && claude_challenge_url) m_text(result, "claude_challenge_url", claude_challenge_url);
  m_text(result, "phase", phase);
  m_text(result, "reason", reason);
  if (*selected.url) {
    m_text(result, "url", selected.url);
    m_text(result, "name", selected.name);
    m_text(result, "provider", selected.id);
    m_text(result, "transport", ai_transports[endpoint_transport(selected.url)]);
    J *record = m_get(history, selected.url);
    if (record) {
      m_num(result, "latency_ms", m_int(record, "latency_ms"));
      m_add(result, "probe", json_object_get(record));
    }
  }
  if (switched) json_timestamp(result, "switched", now);
  else if (*m_str(previous, "switched")) m_text(result, "switched", m_str(previous, "switched"));
  if (!switched && *m_str(previous, "switch_reason"))
    m_text(result, "switch_reason", m_str(previous, "switch_reason"));
  else if (switched) m_text(result, "switch_reason", reason);
  m_add(result, "history", history);
  m_num(result, "cursor", (int64_t)next_cursor);
  /* Publish a working replacement first. Refill independently of its
   * scheduled health check, keeping the previous catalog sweep. */
  if (ready && !available) {
    if (switched && *current.url) next_alternative=0;
    else if (next_alternative>now+AI_HEALTH_SECONDS) next_alternative=now+AI_HEALTH_SECONDS;
  }
  else if (ready && available && !prior_available) next_alternative=now+AI_ALTERNATIVE_SECONDS;
  /* Renew a retained proof on the next health round, even with three spares. */
  for (size_t j=0;j<available;j++)
    if (m_get(m_get(history,pool[j]->url),"prior_proof")) next_alternative=0;
  m_num(result, "next_alternative", next_alternative);
  m_num(result, "failures", ready ? 0 : failures < 2 ? failures + 1 : 2);
  if (early_refill && !switched && *m_str(previous,"checked")) m_text(result,"checked",m_str(previous,"checked"));
  else json_timestamp(result, "checked", now);
  time_t finished=time(NULL);
  m_num(result,"next",ready && early_refill && !switched ? health_due : finished + (ready ? AI_HEALTH_SECONDS :
        (!strcmp(phase, "retry") || !available) ? AI_RETRY_SECONDS : AI_SEARCH_SECONDS));
  size_t eligible=count;
  for (size_t i=0;i<count;i++) if (!strcmp(list[i].url,selected.url)) { eligible--; break; }
  m_num(result,"next_refill",ready && eligible ? finished+
        (available && available<AI_STANDBYS && available<eligible ? AI_SEARCH_SECONDS : AI_REFILL_SECONDS) : 0);
  return result;
}


/* A closed peer must surface as a TLS error even outside the panel process. */
static void scan_signals(void) { signal(SIGPIPE,SIG_IGN); }

int m_ai_scan_main(int argc, char **argv) {
  scan_signals();
  enum scan_mode mode=ROUTINE;
  if (argc==6 || argc==8) {
    const char *flag=argv[--argc];
    if (!strcmp(flag,"--degraded")) mode=DEGRADED;
    else if (!strcmp(flag,"--transport")) mode=SLOW_TRANSPORT;
    else if (!strcmp(flag,"--refill")) mode=REFILL;
    else if (!strcmp(flag,"--refill-only")) mode=EARLY_REFILL;
    else return 2;
  }
  unsigned profile = (argc == 5 || argc == 7) ? dns_ai_profile(argv[4]) : 0;
  if (!profile || profile >= DNS_AI_PROFILE_COUNT)
    return 2;
  struct dns_question sample = {0};
  if (argc == 7) {
    char *end;
    long type = strtol(argv[6], &end, 10);
    uint8_t q[512];
    if (*end || type <= 0 || type > UINT16_MAX ||
        !dns_make_question(q, argv[5], (uint16_t)type, 0)) return 2;
    snprintf(sample.name, sizeof(sample.name), "%s", argv[5]);
    sample.type = (uint16_t)type;
  }
  struct manager *m = calloc(1, sizeof(*m));
  uint8_t *wire = malloc(DNS_MAX_PACKET);
  if (!m || !wire) {
    free(m); free(wire);
    return 1;
  }
  snprintf(m->dir, sizeof(m->dir), "%s", argv[2]);
  size_t size;
  char *config = m_read(argv[3], 1 << 20, &size);
  char boot_text[16][320], cafile[4096] = "";
  const char *boot_values[16] = {"1.1.1.1", "8.8.8.8", "[2606:4700:4700::1111]:53", "[2001:4860:4860::8888]:53"};
  struct bootstrap_servers boot = {boot_values, 0};
  if (config) {
    char *saved, *line = strtok_r(config, "\n", &saved);
    for (; line; line = strtok_r(NULL, "\n", &saved)) {
      if (boot.count < 16 && sscanf(line, "bootstrap %319s", boot_text[boot.count]) == 1) {
        boot_values[boot.count] = boot_text[boot.count];
        boot.count++;
      } else if (!strncmp(line, "ca_file ", 8))
        (void)sscanf(line + 8, "%4095s", cafile);
    }
    free(config);
  }
  if (!boot.count) boot.count = 4;
  int result = 1;
  if (!transport_init(*cafile ? cafile : NULL)) {
    J *state = read_small(m, AI_STATE), *catalog = catalog_load(m, false, false);
    char path[4096];
    m_path(m,path,"config.json");
    J *config_json=m_json_file(path);
    catalog_add_manual(catalog,m_get(config_json,"manual_smart_dns"));
    if(config_json) json_object_put(config_json);
    J *row = scan_route(m, profile, m_get(state, argv[4]), catalog, &boot, wire,
                        argc == 7 ? &sample : NULL, mode);
    puts(json_object_to_json_string_ext(row, JSON_C_TO_STRING_PLAIN));
    json_object_put(row);
    if (catalog) json_object_put(catalog);
    if (state) json_object_put(state);
    result = 0;
  }
  transport_cleanup();
  free(wire);
  free(m);
  return result;
}


int m_ai_apply_ready(struct manager *m, struct dns_ai_profiles profiles) {
  if (dns_ai_profiles_have(profiles, 0))
    return m_error(m, "Добавьте в группу DNS-AI домены ChatGPT, Claude, Gemini, Grok или OpenRouter");
  J *state = read_small(m, AI_STATE);
  bool ready = true;
  for (unsigned i = 1; i < DNS_AI_PROFILE_COUNT; i++) {
    char key[12];
    snprintf(key, sizeof(key), "%u", i);
    if (dns_ai_profiles_have(profiles, i) && !m_ai_route(m_str(m_get(state, key), "url"), i))
      ready = false;
  }
  if (state) json_object_put(state);
  return ready ? 0 : m_error(m, "Подбор DNS-AI ещё не нашёл подходящий сервер. Текущий маршрут сохранён");
}

J *m_ai_status(struct manager *m) {
  J *result = json_object_new_object(), *groups = m_get(m->config, "groups");
  J *group_profiles = m_ai_group_profiles(m->config);
  J *state = NULL, *active = NULL;
  bool loaded = false;
  for (size_t i = 0; i < json_object_array_length(groups); i++) {
    J *group = json_object_array_get_idx(groups, i);
    if (!m_bool(group, "ai_dns")) continue;
    if (!loaded) {
      state = read_small(m, AI_STATE);
      active = m_ipc(m, "GET", "/ai-profiles", NULL);
      loaded = true;
    }
    const char *id = m_str(group, "id");
    unsigned profile = (unsigned)m_int(group_profiles, id);
    char key[12];
    snprintf(key, sizeof(key), "%u", profile);
    J *saved = m_get(state, key), *row = json_object_new_object();
    static const char *fields[] = {"url","name","phase","checked","switched","switch_reason","transport","probe",
                                  "claude_challenge_url","incident_name","standby_url","standby_checked","search",
                                  "scan_error","scan_error_at","reserve_scan","reserve_failure","shared_standbys"};
    for (size_t j = 0; j < sizeof(fields) / sizeof(*fields); j++) {
      J *value = m_get(saved, fields[j]);
      if (value) m_add(row, fields[j], json_object_get(value));
    }
    J *statistics=m_get(m_get(active,"statistics"),key);
    if (statistics) m_add(row,"statistics",json_object_get(statistics));
    const char *active_url = m_str(active, key);
    if (*active_url) {
      m_text(row, "active_url", active_url);
      m_text(row, "active_transport", ai_transports[endpoint_transport(active_url)]);
      /* A successful probe cannot erase a real timeout. Do not combine
       * different routes while a switch is being applied. */
      J *probe=m_get(row,"probe");
      int64_t total=m_int(statistics,"client_exchanges"), lost=m_int(statistics,"client_timeouts");
      bool same=!strcmp(active_url,m_str(row,"url"));
      int64_t background=same && m_get(probe,"stability") ? m_int(probe,"stability") : -1;
      int64_t score=background;
      if (total>0 && total<=UINT32_MAX && lost>=0 && lost<=total) {
        int64_t client=100*(total-lost)/total;
        if (score<0 || client<score) score=client;
      }
      if (score>=0 && score<=100) m_num(row,"stability",score);
    }
    J *history = m_get(saved, "history"), *alternatives = json_object_new_array();
    J *conditional=json_object_new_array();
    J *urls=m_get(saved,"standby_urls");
    if (json_object_is_type(urls,json_type_array)) {
      for (size_t i=0;i<json_object_array_length(urls);i++) {
        J *url=json_object_array_get_idx(urls,i);
        if (!json_object_is_type(url,json_type_string)) continue;
        J *proof=last_proof(m_get(history,json_object_get_string(url)));
        if (!strcmp(m_str(m_get(proof,"services"),"claude"),"browser_check"))
          json_object_array_add(conditional,json_object_get(url));
      }
    }
    m_add(row,"conditional_standbys",conditional);
    if (json_object_is_type(history, json_type_object)) {
      time_t now = time(NULL);
      json_object_object_foreach(history, url, probe) {
        if (!strcmp(url, m_str(saved, "url")) || !recent_success(probe, now))
          continue;
        J *alt = json_object_new_object();
        m_text(alt, "url", url);
        m_text(alt, "transport", ai_transports[endpoint_transport(url)]);
        json_object_array_add(alternatives, alt);
      }
    }
    m_add(row, "alternatives", alternatives);
    if (!m_bool(group, "enabled"))
      m_text(row, "phase", "paused");
    else if (!profile)
      m_text(row, "phase", "unsupported");
    else if (*active_url && !strcmp(active_url,m_str(row,"url")) &&
             !strcmp(m_str(row,"phase"),"ready") && m_bool(statistics,"unstable"))
      m_text(row, "phase", "degraded");
    else if ((!*m_str(row, "phase")) || (m->ai_checking == profile &&
             !strcmp(m_str(row, "phase"), "ready")))
      m_text(row, "phase", m->ai_checking == profile ? "checking" : "pending");
    m_add(result, id, row);
  }
  if (state) json_object_put(state);
  if (active) json_object_put(active);
  if (group_profiles) json_object_put(group_profiles);
  return result;
}

void m_ai_tick(struct manager *m) {
  pthread_mutex_lock(&m->lock);
  struct dns_ai_profiles desired = {0};
  J *groups = m_get(m->config, "groups");
  J *group_profiles = m_ai_group_profiles(m->config);
  for (size_t i = 0; i < json_object_array_length(groups); i++) {
    J *g = json_object_array_get_idx(groups, i);
    if (m_bool(g, "ai_dns") && m_bool(g, "enabled"))
      dns_ai_profiles_add(&desired, (unsigned)m_int(group_profiles, m_str(g, "id")));
  }
  if (group_profiles) json_object_put(group_profiles);
  char snapshot[4096];
  struct stat st;
  m_path(m, snapshot, "active.hosts");
  ino_t inode = !stat(snapshot, &st) ? st.st_ino : 0;
  if (!(dns_ai_profiles_any(desired)) && m->ai_polled && !(dns_ai_profiles_any(m->ai_applied)) &&
      inode == m->ai_snapshot_inode) {
    pthread_mutex_unlock(&m->lock);
    return;
  }
  J *active = m_ipc(m, "GET", "/ai-profiles", NULL);
  struct dns_ai_profiles applied = {(uint64_t)m_int(active, "profiles"), (uint64_t)m_int(active, "profiles_grok"),
      (uint64_t)m_int(active,"profiles_openrouter"), (uint64_t)m_int(active,"profiles_mixed")};
  if (active) {
    m->ai_polled = true;
    m->ai_applied = applied;
    m->ai_snapshot_inode = inode;
  }
  struct dns_ai_profiles profiles = applied;
  profiles.legacy |= desired.legacy;
  profiles.grok |= desired.grok;
  profiles.openrouter |= desired.openrouter;
  profiles.mixed |= desired.mixed;
  J *state = ((profiles.legacy & ~UINT64_C(1)) || profiles.grok || profiles.openrouter || profiles.mixed) ? read_small(m, AI_STATE) : NULL;
  if (!json_object_is_type(state, json_type_object)) {
    if (state) json_object_put(state);
    state = NULL;
  }
  unsigned due = 0;
  char *mode_flag=NULL;
  char sample_name[DNS_MAX_NAME] = "", sample_type[8] = "";
  uint64_t clock_ms = dns_now_ms();
  int64_t earliest = INT64_MAX, now = time(NULL);
  bool reload = false, refresh_health = false;
  for (unsigned i = 1; i < DNS_AI_PROFILE_COUNT; i++) {
    if (!dns_ai_profiles_have(profiles, i)) continue;
    char key[12];
    snprintf(key, sizeof(key), "%u", i);
    J *row = m_get(state, key);
    bool route_matches = !strcmp(m_str(active, key), m_str(row, "url"));
    if (dns_ai_profiles_have(applied, i) && !route_matches && m_ai_route(m_str(row, "url"), i))
      reload = true;
    if (route_matches && *m_str(row, "url") && dns_ai_profiles_have(applied, i) &&
        m_bool(m_get(active, "service_failed"), key) != m_ai_service_failed(row))
      refresh_health = true;
    int64_t next = m_int(row, "next");
    if (next > now + AI_HEALTH_SECONDS) next = 0;
    J *sample = m_get(m_get(active, "errors"), key);
    if (!route_matches) sample = NULL;
    uint64_t observed = (uint64_t)m_int(sample, "at_ms");
    if (observed <= m->ai_checked_ms[i]) sample = NULL;
    J *stats=m_get(m_get(active,"statistics"),key);
    uint64_t wake=(uint64_t)m_int(stats,"wake_ms");
    bool exhausted=route_matches && wake>m->ai_checked_ms[i];
    if (next > now && (sample || exhausted) &&
        clock_ms - m->ai_checked_ms[i] >= AI_RETRY_SECONDS * 1000U)
      next = now;
    /* Prioritize an exhausted profile among already due tasks only.
     * Bounded priority keeps older work ahead during a long outage. */
    J *available=m_get(stats,"available");
    J *round=m_get(row,"reserve_scan"), *saved=m_get(row,"standby_urls");
    int64_t total=m_get(round,"total") ? m_int(round,"total") : AI_STANDBYS;
    size_t target=total<=0 ? 0 : total<AI_STANDBYS ? (size_t)total : AI_STANDBYS;
    bool live_pool=route_matches && json_object_is_type(available,json_type_array);
    bool refill=live_pool && json_object_array_length(available)<target;
    size_t saved_count=json_object_is_type(saved,json_type_array) ? json_object_array_length(saved) : 0;
    int64_t refill_due=m_int(row,"next_refill");
    bool early_refill=false;
    /* A ready profile restored from an older version may have no refill timer. */
    if (!m_get(row,"next_refill") && refill) refill_due=now;
    if (!strcmp(m_str(row,"phase"),"ready") && refill_due>0 && refill_due<next &&
        refill_due<=now+AI_SEARCH_SECONDS && (live_pool ? refill : saved_count<target)) {
      early_refill=m_get(row,"next_refill") && next>now && !sample && !exhausted;
      next=refill_due;
      refill=true;
    }
    bool no_spare=refill && !(live_pool ? json_object_array_length(available) : saved_count);
    int64_t priority=next>0 ? next : 0;
    if (no_spare) priority-=exhausted || sample ? AI_RETRY_SECONDS : 5;
    if (next <= now && priority < earliest) {
      due = i;
      mode_flag=route_matches && m_bool(stats,"slow_transport") ? "--transport" :
                route_matches && m_bool(stats,"unstable") ? "--degraded" :
                early_refill ? "--refill-only" : refill ? "--refill" : NULL;
      earliest = priority;
      snprintf(sample_name, sizeof(sample_name), "%s", m_str(sample, "name"));
      snprintf(sample_type, sizeof(sample_type), "%u", (unsigned)(uint16_t)m_int(sample, "type"));
    }
  }
  if (active) json_object_put(active);
  if (reload || refresh_health) {
    J *reply = m_ipc(m, "POST", reload ? "/ai-routes" : "/ai-health", NULL);
    if (reply) json_object_put(reply);
  }
  m->ai_checking = due;
  if (due) m->ai_checked_ms[due] = clock_ms;
  pthread_mutex_unlock(&m->lock);
  if (!due) {
    if (state) json_object_put(state);
    return;
  }
  char key[12];
  snprintf(key, sizeof(key), "%u", due);
  char *args[] = {"/proc/self/exe", "ai-dns-scan", m->dir, m->conf, key,
                  *sample_name ? sample_name : mode_flag, *sample_name ? sample_type : NULL,
                  *sample_name ? mode_flag : NULL, NULL};
  struct buffer output = {0};
  int failed = m_exec_stdout(args[0], args, &output, AI_SCAN_SECONDS);
  J *row = !failed && output.data && !memchr(output.data,0,output.size) ? m_json_parse(output.data) : NULL;
  free(output.data);
  if (row) {
    const char *phase=m_str(row,"phase");
    bool ready=!strcmp(phase,"ready");
    if ((!ready && strcmp(phase,"retry") && strcmp(phase,"unavailable")) ||
        (ready && !m_ai_route(m_str(row,"url"),due)) || !m_int(row,"next")) {
      json_object_put(row);
      row=NULL;
    }
  }
  pthread_mutex_lock(&m->lock);
  m->ai_checking = 0;
  if (!m->stop) {
    if (!state) state = json_object_new_object();
    if (!row) {
      row = m_copy(m_get(state, key));
      if (!row) row = json_object_new_object();
      if (*sample_name && !*m_str(row, "incident_name")) {
        m_text(row, "incident_name", sample_name);
        m_num(row, "incident_type", atoi(sample_type));
      }
      /* No fresh verdict. Retain the last proof, route, incident and health
       * cap. In particular, do not date an old browser challenge as new. */
      if (!*m_str(row,"phase") ||
          (!strcmp(m_str(row,"phase"),"unavailable") && !m_ai_service_failed(row)))
        m_text(row,"phase","retry");
      m_text(row,"scan_error",failed ? "worker_failed" : "invalid_result");
      json_timestamp(row,"scan_error_at",time(NULL));
      time_t retry=time(NULL)+AI_RETRY_SECONDS;
      if (mode_flag && !strcmp(mode_flag,"--refill-only") && m_int(row,"next")>retry)
        m_num(row,"next_refill",retry);
      else {
        m_num(row,"next",retry);
        if (m_int(row,"next_refill")>0 && m_int(row,"next_refill")<retry) m_num(row,"next_refill",retry);
      }
    }
    J *old=m_get(state,key);
    bool changed = strcmp(m_str(old, "url"), m_str(row, "url")) != 0;
    bool health_changed = m_get(row,"standby_urls") || m_get(old,"standby_urls") ||
        m_ai_service_failed(old) != m_ai_service_failed(row) ||
        strcmp(m_str(old,"standby_url"),m_str(row,"standby_url")) ||
        strcmp(m_str(old,"standby_checked"),m_str(row,"standby_checked")) ||
        m_int(m_get(old,"probe"),"at")!=m_int(m_get(row,"probe"),"at");
    m_add(state, key, row);
    row = NULL;
    char path[4096];
    m_path(m, path, AI_STATE);
    size_t size = 0;
    const char *packed = json_object_to_json_string_length(state, JSON_C_TO_STRING_PLAIN, &size);
    if (packed && size <= DNS_AI_STATE_LIMIT && !m_write(path, packed, size) &&
        (changed || health_changed) && dns_ai_profiles_have(applied, due)) {
      J *reply = m_ipc(m, "POST", changed ? "/ai-routes" : "/ai-health", NULL);
      if (reply) json_object_put(reply);
    }
  }
  pthread_mutex_unlock(&m->lock);
  if (row) json_object_put(row);
  if (state) json_object_put(state);
}
