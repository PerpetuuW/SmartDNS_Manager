/* SPDX-License-Identifier: MIT */
#include "transport.h"

static bool faster(const struct upstream_health *a, const struct upstream_health *b) {
    return a->probe_samples >= 3 && b->probe_samples >= 3 &&
           a->probe_average_ms + 10 <= b->probe_average_ms &&
           (uint64_t)a->probe_average_ms * 5 <= (uint64_t)b->probe_average_ms * 4;
}

/* measured is a background probe index, or SIZE_MAX after a request failed. */
void upstream_select_health(struct pool_choice *choice, struct upstream_health **samples,
                            size_t count, size_t measured, uint64_t now) {
    if (!count) return;
    struct upstream_health *active = samples[choice->index];
    if (measured < count) {
        struct upstream_health *h = samples[measured];
        if (h->failed) {
            h->probe_samples = h->faster_probes = 0;
        } else {
            unsigned sample = (unsigned)h->latency_ms;
            h->probe_average_ms = h->probe_samples ? (3 * h->probe_average_ms + sample + 2) / 4 : sample;
            if (h->probe_samples < 3) h->probe_samples++;
            if (!faster(h, active)) h->faster_probes = 0;
            else if (h->faster_probes < 2) h->faster_probes++;
        }
    }
    bool rejected=upstream_dnssec_status(active,now)==DNSSEC_REJECTED;
    if (!rejected && !active->failed && choice->reason && now - choice->switched_ms < 120000) return;
    size_t best = choice->index;
    for (size_t i = 0; i < count; i++) {
        struct upstream_health *h = samples[i];
        if (h->failed || i == choice->index || upstream_dnssec_status(h,now)==DNSSEC_REJECTED) continue;
        if (!rejected && !active->failed && (h->faster_probes < 2 || !faster(h, active))) continue;
        struct upstream_health *leader = samples[best];
        if (upstream_dnssec_status(leader,now)==DNSSEC_REJECTED || leader->failed || (h->probe_samples >= 3 &&
            (leader->probe_samples < 3 || h->probe_average_ms < leader->probe_average_ms))) best = i;
    }
    if (best == choice->index) return;
    choice->reason = rejected ? "dnssec" : active->failed ? "failure" : "latency";
    choice->index = best;
    choice->switched_ms = now;
    for (size_t i = 0; i < count; i++) samples[i]->faster_probes = 0;
}

void upstream_select(struct pool_choice *choice, struct upstream *servers, size_t count,
                     size_t measured, uint64_t now) {
    struct upstream_health *samples[64];
    if (count > 64) return;
    for (size_t i=0; i<count; i++) samples[i]=&servers[i].health;
    upstream_select_health(choice,samples,count,measured,now);
}
