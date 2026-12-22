/* SPDX-License-Identifier: MIT */
#ifndef SMARTDNS_TELEMETRY_H
#define SMARTDNS_TELEMETRY_H
#include "core.h"
#include <json-c/json.h>
#include <stdatomic.h>
#include <time.h>
enum { DNS_JOURNAL_CAPACITY = 1024 };

struct telemetry_bucket {
    time_t minute;
    uint64_t total, local, cache, remote, errors;
};
struct ai_failures {
    uint64_t times[3];
    char name[DNS_MAX_NAME];
    uint16_t type;
};
void ai_note_reply(struct ai_failures **, const struct dns_question *, int, uint64_t);
bool ai_recent_failures(const struct ai_failures *, uint64_t);
struct telemetry {
    struct journal_entry **events;
    size_t capacity;
    struct telemetry_bucket buckets[1440];
    struct error_peak {
        time_t minute;
        uint64_t total, errors, ptr, ai;
    } peaks[16], current_peak;
    unsigned peak_next;
    uint64_t shared_replies,ready_cache;
    uint64_t sequence, total, errors, local, cached, remote;
    uint64_t rd0_replies[7], attempt_timeouts, rd0_attempt_timeouts;
    uint64_t ptr_errors, ai_errors, cached_ptr_errors, dnssec_refusals;
    uint64_t ai_attempted, ai_coalesced, ai_paused, ai_queued;
    uint64_t type_a, type_aaaa, type_other;
    uint64_t paths[10],types[18];
    double duration;
    size_t next, used;
    atomic_bool logging;
    time_t started;
};
void telemetry_init(struct telemetry *t);
bool telemetry_valid_capacity(struct json_object *value);
bool telemetry_resize(struct telemetry *t, size_t capacity);
void telemetry_clear(struct telemetry *t);
/* Copy under the telemetry lock. Caller owns the serialized array. */
struct journal_view {
    size_t count,retained,capacity;
    bool logging;
    struct journal_entry *rows[];
};
struct journal_view *telemetry_pin(const struct telemetry *t,size_t offset,size_t limit);
void telemetry_unpin(struct journal_view *v);
char *telemetry_export_view(const struct journal_view *v);
char *telemetry_journal_page(const struct journal_view *v,int limit,int offset,const char *search,const char *path);
char *telemetry_journal_export(const struct telemetry *t);
struct json_object *telemetry_event(const uint8_t *query, size_t query_size,
    const uint8_t *answer, size_t size, const char *path, const char *rule,
    const char *source, const char *group, const char *upstream,
    const char *peer, bool diagnostic, double milliseconds);
void telemetry_record(struct telemetry *t, struct json_object *event);
void telemetry_count_reply(struct telemetry *t, const struct dns_question *q,
                           const char *path, const uint8_t *query, const uint8_t *answer, size_t size, double milliseconds, bool ai, const char *note, bool shared, bool delayed);
struct json_object *telemetry_snapshot(struct telemetry *t, int limit, int offset,
                                      const char *search, const char *path);
void json_string(struct json_object *object, const char *key, const char *value);
void json_number(struct json_object *object, const char *key, int64_t value);
void json_timestamp(struct json_object *object, const char *key, time_t value);
#endif
