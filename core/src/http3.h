/* SPDX-License-Identifier: MIT */
#ifndef SDM_HTTP3_H
#define SDM_HTTP3_H
#include "transport.h"
#include <nghttp3/nghttp3.h>
#include <ngtcp2/ngtcp2.h>

struct stream_request {
    struct stream_request *next;
    int64_t id;
    uint8_t *tx, *rx;
    size_t tx_size, sent, rx_size, rx_capacity;
    unsigned status;
    bool complete, rejected, closed, released, dns_content, sent_body;
};

int stream_append(struct stream_request *request, const uint8_t *data, size_t size, size_t limit);
int http3_init(nghttp3_conn **http, ngtcp2_conn *quic);
int http3_bind(nghttp3_conn *http, ngtcp2_conn *quic);
int http3_submit(nghttp3_conn *http, struct stream_request *request, const struct upstream *server);
#endif
