/* SPDX-License-Identifier: MIT */
#include "http3.h"
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static int consume(nghttp3_conn *http, int64_t id, size_t size, void *conn, void *request) {
    (void)http; (void)request;
    if (ngtcp2_conn_extend_max_stream_offset(conn, id, size)) return NGHTTP3_ERR_CALLBACK_FAILURE;
    ngtcp2_conn_extend_max_offset(conn, size);
    return 0;
}

static int body(nghttp3_conn *http, int64_t id, const uint8_t *data, size_t size,
                void *conn, void *opaque) {
    struct stream_request *request = opaque;
    if (!request) return NGHTTP3_ERR_CALLBACK_FAILURE;
    /* Drain an HTTP rejection up to FIN without retaining its body. */
    if (request->status >= 300) return consume(http, id, size, conn, opaque);
    if (request->status != 200 || !request->dns_content ||
        stream_append(request, data, size, DNS_MAX_PACKET))
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    return consume(http, id, size, conn, opaque);
}

static int begin(nghttp3_conn *http, int64_t id, void *conn, void *opaque) {
    (void)http; (void)id; (void)conn;
    struct stream_request *request = opaque;
    if (!request) return NGHTTP3_ERR_CALLBACK_FAILURE;
    request->status = 0;
    request->dns_content = false;
    return 0;
}

static int header(nghttp3_conn *http, int64_t id, int32_t token, nghttp3_rcbuf *name,
                  nghttp3_rcbuf *value, uint8_t flags, void *conn, void *opaque) {
    (void)http; (void)id; (void)name; (void)flags; (void)conn;
    struct stream_request *request = opaque;
    if (!request) return NGHTTP3_ERR_CALLBACK_FAILURE;
    nghttp3_vec val = nghttp3_rcbuf_get_buf(value);
    if (token == NGHTTP3_QPACK_TOKEN__STATUS) {
        if (val.len != 3 || val.base[0] < '1' || val.base[0] > '5' ||
            val.base[1] < '0' || val.base[1] > '9' || val.base[2] < '0' || val.base[2] > '9')
            return NGHTTP3_ERR_CALLBACK_FAILURE;
        request->status = (val.base[0] - '0') * 100U + (val.base[1] - '0') * 10U + val.base[2] - '0';
    } else if (token == NGHTTP3_QPACK_TOKEN_CONTENT_TYPE) {
        const char mime[] = "application/dns-message";
        const size_t n = sizeof(mime) - 1;
        request->dns_content = val.len >= n && !strncasecmp((const char *)val.base, mime, n) &&
                               (val.len == n || val.base[n] == ';');
    }
    return 0;
}

static int end(nghttp3_conn *http, int64_t id, void *conn, void *opaque) {
    (void)http; (void)id; (void)conn;
    struct stream_request *request = opaque;
    if (!request) return NGHTTP3_ERR_CALLBACK_FAILURE;
    request->complete = true;
    return 0;
}

static int stop(nghttp3_conn *http, int64_t id, uint64_t error, void *conn, void *opaque) {
    (void)http; (void)opaque;
    return ngtcp2_conn_shutdown_stream_read(conn, 0, id, error) ? NGHTTP3_ERR_CALLBACK_FAILURE : 0;
}

static int reset(nghttp3_conn *http, int64_t id, uint64_t error, void *conn, void *opaque) {
    (void)http; (void)opaque;
    return ngtcp2_conn_shutdown_stream_write(conn, 0, id, error) ? NGHTTP3_ERR_CALLBACK_FAILURE : 0;
}

/* nghttp3 calls rand synchronously in conn_client_new to seed its stream
 * map. The callback has neither an error return nor a connection context. */
static _Thread_local bool random_failed;
static void randomize(uint8_t *dest, size_t size) {
    if (RAND_bytes(dest, (int)size) != 1) {
        memset(dest, 0, size);
        random_failed = true;
    }
}

int http3_init(nghttp3_conn **http, ngtcp2_conn *quic) {
    nghttp3_callbacks callbacks = {0};
    callbacks.recv_data = body;
    callbacks.deferred_consume = consume;
    callbacks.begin_headers = begin;
    callbacks.recv_header = header;
    callbacks.end_stream = end;
    callbacks.stop_sending = stop;
    callbacks.reset_stream = reset;
    callbacks.rand = randomize;
    nghttp3_settings settings;
    nghttp3_settings_default(&settings);
    settings.max_field_section_size = 8192;
    settings.qpack_max_dtable_capacity = 0;
    settings.qpack_encoder_max_dtable_capacity = 0;
    settings.qpack_blocked_streams = 0;
    random_failed = false;
    int result = nghttp3_conn_client_new(http, &callbacks, &settings, NULL, quic);
    if (!result && random_failed) {
        nghttp3_conn_del(*http);
        *http = NULL;
        return NGHTTP3_ERR_CALLBACK_FAILURE;
    }
    return result;
}

int http3_bind(nghttp3_conn *http, ngtcp2_conn *quic) {
    int64_t control, encoder, decoder;
    return ngtcp2_conn_open_uni_stream(quic, &control, NULL) ||
           ngtcp2_conn_open_uni_stream(quic, &encoder, NULL) ||
           ngtcp2_conn_open_uni_stream(quic, &decoder, NULL) ||
           nghttp3_conn_bind_control_stream(http, control) ||
           nghttp3_conn_bind_qpack_streams(http, encoder, decoder) ? -1 : 0;
}

static nghttp3_ssize read_query(nghttp3_conn *http, int64_t id, nghttp3_vec *vec, size_t capacity,
                               uint32_t *flags, void *conn, void *opaque) {
    (void)http; (void)id; (void)conn;
    struct stream_request *request = opaque;
    if (!request || !capacity) return NGHTTP3_ERR_CALLBACK_FAILURE;
    *flags |= NGHTTP3_DATA_FLAG_EOF;
    if (request->sent_body) return 0;
    vec[0] = (nghttp3_vec){request->tx, request->tx_size};
    request->sent_body = true;
    return 1;
}

#define FIELD(key, value) {(uint8_t *)(key), (uint8_t *)(value), sizeof(key) - 1, strlen(value), NGHTTP3_NV_FLAG_NONE}
int http3_submit(nghttp3_conn *http, struct stream_request *request, const struct upstream *server) {
    char authority[sizeof(server->host) + sizeof(server->port) + 3];
    bool ipv6 = strchr(server->host, ':') != NULL, standard = !strcmp(server->port, "443");
    snprintf(authority, sizeof(authority), "%s%s%s%s%s", ipv6 ? "[" : "", server->host,
             ipv6 ? "]" : "", standard ? "" : ":", standard ? "" : server->port);
    char size[24];
    snprintf(size, sizeof(size), "%zu", request->tx_size);
    nghttp3_nv fields[] = {
        FIELD(":method", "POST"), FIELD(":scheme", "https"),
        FIELD(":authority", authority), FIELD(":path", server->path),
        FIELD("content-type", "application/dns-message"), FIELD("accept", "application/dns-message"),
        FIELD("content-length", size),
    };
    const nghttp3_data_reader payload = {read_query};
    return nghttp3_conn_submit_request(http, request->id, fields, sizeof(fields)/sizeof(*fields),
                                       &payload, request);
}
