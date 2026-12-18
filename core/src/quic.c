/* SPDX-License-Identifier: MIT
 * ngtcp2 callback integration is based on its MIT simple-client example.
 * The original copyright notice is in LICENSE.ngtcp2-example.
 */
#include "http3.h"
#include <ngtcp2/ngtcp2.h>
#include <ngtcp2/ngtcp2_crypto.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include <openssl/x509v3.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <poll.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

struct quic_state {
    ngtcp2_crypto_conn_ref reference;
    ngtcp2_conn *conn;
    nghttp3_conn *http;
    ngtcp2_crypto_ossl_ctx *crypto;
    SSL *ssl;
    int fd;
    struct sockaddr_storage local, remote;
    socklen_t local_size, remote_size;
    struct stream_request *requests, *active;
    size_t pending;
    uint64_t started;
    unsigned connect_ms;
    bool http_bound, stateless_reset, random_failed;
};
/* Stateless resets also enter DRAINING without a CONNECTION_CLOSE code. */
static int on_reset(ngtcp2_conn *conn,const ngtcp2_pkt_stateless_reset2 *packet,void *user) {
    (void)conn; (void)packet;
    ((struct quic_state *)user)->stateless_reset=true;
    return 0;
}
static uint64_t timestamp(void) { return dns_now_ms()*NGTCP2_MILLISECONDS; }
static ngtcp2_conn *get_conn(ngtcp2_crypto_conn_ref *reference) {
    struct quic_state *state=reference->user_data;
    return state->conn;
}
static void random_bytes(uint8_t *data,size_t size,const ngtcp2_rand_ctx *ctx) {
    struct quic_state *state=ctx->native_handle;
    if (RAND_bytes(data,(int)size)!=1) {
        /* The callback cannot return an error. Discard its caller's result
         * before exposing the connection or sending a packet. */
        memset(data,0,size);
        state->random_failed=true;
    }
}
static int connection_id(ngtcp2_conn *conn,ngtcp2_cid *cid,uint8_t *token,size_t size,void *user) {
    (void)conn; (void)user;
    if (RAND_bytes(cid->data,(int)size)!=1 ||
        RAND_bytes(token,NGTCP2_STATELESS_RESET_TOKENLEN)!=1) return NGTCP2_ERR_CALLBACK_FAILURE;
    cid->datalen=size; return 0;
}
int stream_append(struct stream_request *request,const uint8_t *data,size_t size,size_t limit) {
    if (request->rx_size>limit || size>limit-request->rx_size) return -1;
    size_t needed=request->rx_size+size;
    if (needed>request->rx_capacity) {
        size_t capacity=needed<512 ? 512 : needed;
        void *buffer=realloc(request->rx,capacity);
        if (!buffer) return -1;
        request->rx=buffer; request->rx_capacity=capacity;
    }
    if (size) memcpy(request->rx+request->rx_size,data,size);
    request->rx_size+=size;
    return 0;
}
static int receive_stream(ngtcp2_conn *conn,uint32_t flags,int64_t id,uint64_t offset,
                          const uint8_t *data,size_t size,void *user,void *stream_user) {
    struct quic_state *state=user;
    bool fin=(flags&NGTCP2_STREAM_DATA_FLAG_FIN)!=0;
    if (state->http) {
        nghttp3_ssize consumed=nghttp3_conn_read_stream2(state->http,id,data,size,fin,timestamp());
        if (consumed<0 || ngtcp2_conn_extend_max_stream_offset(conn,id,(uint64_t)consumed))
            return NGTCP2_ERR_CALLBACK_FAILURE;
        ngtcp2_conn_extend_max_offset(conn,(uint64_t)consumed);
        return 0;
    }
    struct stream_request *request=stream_user;
    if (!request || id!=request->id || offset!=request->rx_size ||
        stream_append(request,data,size,DNS_MAX_PACKET+2)) return NGTCP2_ERR_CALLBACK_FAILURE;
    ngtcp2_conn_extend_max_stream_offset(conn,id,size);
    ngtcp2_conn_extend_max_offset(conn,size);
    if (fin) request->complete=true;
    return 0;
}
static int stream_closed(ngtcp2_conn *conn,uint32_t flags,int64_t id,uint64_t error,
                         void *user,void *stream_user) {
    (void)conn;
    struct quic_state *state=user;
    if (state->http) {
        if (!(flags&NGTCP2_STREAM_CLOSE_FLAG_APP_ERROR_CODE_SET)) error=NGHTTP3_H3_NO_ERROR;
        int rc=nghttp3_conn_close_stream(state->http,id,error);
        if (rc && rc!=NGHTTP3_ERR_STREAM_NOT_FOUND) return NGTCP2_ERR_CALLBACK_FAILURE;
    }
    struct stream_request *request=stream_user;
    if (request) request->closed=true;
    return 0;
}
static int stream_acked(ngtcp2_conn *conn,int64_t id,uint64_t offset,uint64_t size,
                        void *user,void *stream_user) {
    (void)conn; (void)offset; (void)stream_user;
    struct quic_state *state=user;
    return nghttp3_conn_add_ack_offset(state->http,id,size) ? NGTCP2_ERR_CALLBACK_FAILURE : 0;
}
static int stream_unblocked(ngtcp2_conn *conn,int64_t id,uint64_t maximum,void *user,void *stream_user) {
    (void)conn; (void)maximum; (void)stream_user;
    struct quic_state *state=user;
    return nghttp3_conn_unblock_stream(state->http,id) ? NGTCP2_ERR_CALLBACK_FAILURE : 0;
}
static int stream_reset(ngtcp2_conn *conn,int64_t id,uint64_t final_size,uint64_t error,
                         void *user,void *stream_user) {
    (void)conn; (void)final_size; (void)error;
    struct quic_state *state=user;
    struct stream_request *request=stream_user;
    if (request) request->rejected=true;
    return state->http && nghttp3_conn_shutdown_stream_read(state->http,id) ? NGTCP2_ERR_CALLBACK_FAILURE : 0;
}
static int handshake_completed(ngtcp2_conn *conn,void *user) {
    (void)conn;
    struct quic_state *state=user;
    const unsigned char *alpn=NULL;
    unsigned length=0;
    SSL_get0_alpn_selected(state->ssl,&alpn,&length);
    const char *expected=state->http ? "h3" : "doq";
    size_t expected_length=strlen(expected);
    if (length!=expected_length || memcmp(alpn,expected,length)) return NGTCP2_ERR_CALLBACK_FAILURE;
    state->connect_ms=(unsigned)(dns_now_ms()-state->started);
    return 0;
}
static void collect_requests(struct quic_state *state) {
    struct stream_request **cursor=&state->requests;
    while (*cursor) {
        struct stream_request *request=*cursor;
        if (request==state->active || !request->released || !request->closed) {
            cursor=&request->next;
            continue;
        }
        *cursor=request->next;
        free(request->tx); free(request->rx); free(request);
        state->pending--;
    }
}
void quic_close(void *opaque) {
    struct quic_state *state=opaque;
    if (!state) return;
    if (state->http) nghttp3_conn_del(state->http);
    /* SSL_free can call the QUIC crypto-data release callback. */
    if (state->ssl) SSL_set_app_data(state->ssl,NULL);
    if (state->conn) ngtcp2_conn_del(state->conn);
    SSL_free(state->ssl);
    if (state->crypto) ngtcp2_crypto_ossl_ctx_del(state->crypto);
    if (state->fd>=0) close(state->fd);
    struct stream_request *request=state->requests;
    while (request) {
        struct stream_request *next=request->next;
        free(request->tx); free(request->rx); free(request);
        request=next;
    }
    free(state);
}
static struct quic_state *create_connection(struct upstream *server,const char *ip) {
    struct quic_state *state=calloc(1,sizeof(*state));
    if (!state) return NULL;
    state->fd=-1;
    struct addrinfo hints={0},*address=NULL;
    hints.ai_flags=AI_NUMERICHOST|AI_NUMERICSERV; hints.ai_socktype=SOCK_DGRAM;
    if (getaddrinfo(ip,server->port,&hints,&address)) goto failed;
    state->remote_size=address->ai_addrlen;
    memcpy(&state->remote,address->ai_addr,address->ai_addrlen);
    state->fd=socket(address->ai_family,SOCK_DGRAM,0);
    server->isolation_mark=dns_mark_upstream(state->fd,ip);
    freeaddrinfo(address);
    if (state->fd<0 || fcntl(state->fd,F_SETFL,O_NONBLOCK) ||
        connect(state->fd,(struct sockaddr *)&state->remote,state->remote_size)) goto failed;
    state->local_size=sizeof(state->local);
    if (getsockname(state->fd,(struct sockaddr *)&state->local,&state->local_size)) goto failed;
    state->ssl=SSL_new(transport_tls_context());
    if (!state->ssl || ngtcp2_crypto_ossl_ctx_new(&state->crypto,state->ssl) ||
        ngtcp2_crypto_ossl_configure_client_session(state->ssl)) goto failed;
    state->reference.get_conn=get_conn; state->reference.user_data=state;
    SSL_set_app_data(state->ssl,&state->reference);
    SSL_set_connect_state(state->ssl);
    const uint8_t doq[]={3,'d','o','q'}, h3[]={2,'h','3'};
    bool http=server->protocol==DNS_DOH3;
    if (SSL_set_alpn_protos(state->ssl,http ? h3 : doq,http ? sizeof(h3) : sizeof(doq))) goto failed;
    uint8_t numeric[16];
    if (inet_pton(AF_INET,server->host,numeric)==1 || inet_pton(AF_INET6,server->host,numeric)==1) {
        if (!X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(state->ssl),server->host)) goto failed;
    } else if (!SSL_set1_host(state->ssl,server->host) ||
               !SSL_set_tlsext_host_name(state->ssl,server->host)) goto failed;
    ngtcp2_path path={
        {(struct sockaddr *)&state->local,state->local_size},
        {(struct sockaddr *)&state->remote,state->remote_size},NULL
    };
    ngtcp2_callbacks callbacks={0};
    callbacks.client_initial=ngtcp2_crypto_client_initial_cb;
    callbacks.recv_crypto_data=ngtcp2_crypto_recv_crypto_data_cb;
    callbacks.encrypt=ngtcp2_crypto_encrypt_cb;
    callbacks.decrypt=ngtcp2_crypto_decrypt_cb;
    callbacks.hp_mask=ngtcp2_crypto_hp_mask_cb;
    callbacks.recv_stream_data=receive_stream;
    callbacks.stream_close=stream_closed;
    callbacks.recv_stateless_reset2=on_reset;
    callbacks.recv_retry=ngtcp2_crypto_recv_retry_cb;
    callbacks.rand=random_bytes;
    callbacks.get_new_connection_id=connection_id;
    callbacks.update_key=ngtcp2_crypto_update_key_cb;
    callbacks.delete_crypto_aead_ctx=ngtcp2_crypto_delete_crypto_aead_ctx_cb;
    callbacks.delete_crypto_cipher_ctx=ngtcp2_crypto_delete_crypto_cipher_ctx_cb;
    callbacks.get_path_challenge_data=ngtcp2_crypto_get_path_challenge_data_cb;
    callbacks.version_negotiation=ngtcp2_crypto_version_negotiation_cb;
    callbacks.stream_reset=stream_reset;
    if (http) {
        callbacks.acked_stream_data_offset=stream_acked;
        callbacks.extend_max_stream_data=stream_unblocked;
    }
    ngtcp2_cid destination={0},source={0};
    destination.datalen=NGTCP2_MIN_INITIAL_DCIDLEN; source.datalen=8;
    if (RAND_bytes(destination.data,(int)destination.datalen)!=1 ||
        RAND_bytes(source.data,(int)source.datalen)!=1) goto failed;
    ngtcp2_settings settings;
    ngtcp2_settings_default(&settings);
    settings.initial_ts=timestamp();
    settings.rand_ctx.native_handle=state;
    callbacks.handshake_completed=handshake_completed;
    settings.handshake_timeout=2*NGTCP2_SECONDS;
    ngtcp2_transport_params params;
    ngtcp2_transport_params_default(&params);
    params.initial_max_stream_data_bidi_local=DNS_MAX_PACKET+2;
    params.initial_max_data=2*(DNS_MAX_PACKET+2);
    if (http) {
        params.initial_max_stream_data_bidi_local=DNS_MAX_PACKET+16384;
        params.initial_max_stream_data_uni=16384;
        params.initial_max_streams_uni=4;
        params.initial_max_data=DNS_MAX_PACKET+5*16384;
    }
    params.max_idle_timeout=30*NGTCP2_SECONDS;
    params.active_connection_id_limit=2;
    if (ngtcp2_conn_client_new(&state->conn,&destination,&source,&path,NGTCP2_PROTO_VER_V1,
                              &callbacks,&settings,&params,NULL,state) || state->random_failed) goto failed;
    ngtcp2_conn_set_tls_native_handle(state->conn,state->crypto);
    if (http && http3_init(&state->http,state->conn)) goto failed;
    if (!server->short_idle) ngtcp2_conn_set_keep_alive_timeout(state->conn,10*NGTCP2_SECONDS);
    return state;
failed:
    if (ERR_peek_last_error())
        server->health.tls_error=tls_failure_capture(state->ssl,"QUIC setup",0,0,0);
    quic_close(state); return NULL;
}
static int write_packets(struct quic_state *state,uint64_t deadline) {
    bool flow_blocked=false;
    for (unsigned i=0;i<64;i++) {
        ngtcp2_path_storage path;
        ngtcp2_path_storage_zero(&path);
        ngtcp2_pkt_info info={0};
        uint8_t packet[1280];
        struct stream_request *request=state->active;
        ngtcp2_vec data[8];
        size_t count=0;
        int64_t id=-1;
        uint32_t flags=0;
        if (state->http && state->http_bound) {
            nghttp3_vec values[8];
            int fin=0;
            nghttp3_ssize n=nghttp3_conn_writev_stream(state->http,&id,&fin,values,8);
            if (n<0) return -1;
            count=(size_t)n;
            for (size_t j=0;j<count;j++) data[j]=(ngtcp2_vec){values[j].base,values[j].len};
            if (fin) flags=NGTCP2_WRITE_STREAM_FLAG_FIN;
        } else if (!state->http && !flow_blocked && request && request->id>=0 && request->sent<request->tx_size) {
            data[0]=(ngtcp2_vec){request->tx+request->sent,request->tx_size-request->sent};
            count=1;
            id=request->id; flags=NGTCP2_WRITE_STREAM_FLAG_FIN;
        }
        ngtcp2_ssize consumed=-1;
        ngtcp2_ssize size=ngtcp2_conn_writev_stream(state->conn,&path.path,&info,
            packet,sizeof(packet),&consumed,flags,id,data,count,timestamp());
        if (state->random_failed) return -1;
        if (size==NGTCP2_ERR_STREAM_DATA_BLOCKED && id>=0) {
            if (state->http) nghttp3_conn_block_stream(state->http,id);
            else flow_blocked=true; /* Flush control packets, then wait for peer credit. */
            continue;
        }
        if (size==NGTCP2_ERR_STREAM_SHUT_WR && id>=0) {
            if (state->http) nghttp3_conn_shutdown_stream_write(state->http,id);
            else { request->rejected=true; return 0; }
            continue;
        }
        if (size<0) return -1;
        if (state->http && consumed>=0 &&
            nghttp3_conn_add_write_offset(state->http,id,(size_t)consumed)) return -1;
        if (!state->http && consumed>0 && request) request->sent+=(size_t)consumed;
        if (!size) return 0;
        for (;;) {
            ssize_t sent=send(state->fd,packet,(size_t)size,0);
            if (sent==size) break;
            if (sent<0 && errno==EINTR) continue;
            if (sent<0 && (errno==EAGAIN || errno==EWOULDBLOCK) &&
                !dns_wait(state->fd,POLLOUT,deadline)) continue;
            return -1;
        }
    }
    return 0;
}
static int read_packets(struct quic_state *state) {
    uint8_t packet[65536];
    ngtcp2_path path={
        {(struct sockaddr *)&state->local,state->local_size},
        {(struct sockaddr *)&state->remote,state->remote_size},NULL
    };
    for (unsigned i=0;i<64;i++) {
        ssize_t size=recv(state->fd,packet,sizeof(packet),0);
        if (size<0 && errno==EINTR) continue;
        if (size<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) return 0;
        if (size<=0) return -1;
        ngtcp2_pkt_info info={0};
        ERR_clear_error();
        int rc=ngtcp2_conn_read_pkt(state->conn,&path,&info,packet,(size_t)size,timestamp());
        if (state->random_failed) return -1;
        if (rc==NGTCP2_ERR_DRAINING && !state->stateless_reset && ngtcp2_conn_get_handshake_completed2(state->conn)) {
            const ngtcp2_ccerr *e=ngtcp2_conn_get_ccerr2(state->conn);
            if ((e->type==NGTCP2_CCERR_TYPE_TRANSPORT && e->error_code==NGTCP2_NO_ERROR) ||
                (e->type==NGTCP2_CCERR_TYPE_APPLICATION &&
                 e->error_code==(state->http ? NGHTTP3_H3_NO_ERROR : 0)))
                return UPSTREAM_PEER_CLOSED;
        }
        if (rc) return -1;
    }
    return 0;
}
void quic_maintain(struct upstream *server) {
    struct quic_state *state=server->quic;
    if (!state) return;
    if (read_packets(state) ||
        (ngtcp2_conn_get_expiry(state->conn)<=timestamp() &&
         ngtcp2_conn_handle_expiry(state->conn,timestamp())) ||
        write_packets(state,dns_now_ms()+20)) {
        quic_close(state); server->quic=NULL;
        return;
    }
    collect_requests(state);
}
int quic_exchange(struct upstream *server,const char *ip,const uint8_t *query,size_t length,
                 uint8_t *answer,size_t *answer_length,uint64_t deadline) {
    ERR_clear_error();
    server->health.connect_ms=server->health.exchange_ms=0;
    struct quic_state *state=server->quic;
    if (state && (state->pending>=64 || ngtcp2_conn_get_expiry(state->conn)<=timestamp())) {
        if (state->pending>=64 || ngtcp2_conn_handle_expiry(state->conn,timestamp())) {
            quic_close(state); server->quic=NULL; state=NULL;
        }
    }
    if (!state) {
        state=create_connection(server,ip);
        if (!state) return -1;
        state->started=dns_now_ms();
        server->quic=state;
    }
    bool handshaking=!ngtcp2_conn_get_handshake_completed2(state->conn);
    uint64_t began=handshaking ? state->started : dns_now_ms();
    struct stream_request *request=calloc(1,sizeof(*request));
    if (!request) return -1;
    size_t frame=state->http ? 0 : 2;
    request->tx=malloc(length+frame);
    if (!request->tx) { free(request); return -1; }
    request->id=-1; request->tx_size=length+frame;
    if (frame) dns_put16(request->tx,(uint16_t)length);
    memcpy(request->tx+frame,query,length);
    dns_put16(request->tx+frame,0);
    request->next=state->requests; state->requests=request;
    state->pending++; state->active=request;
    bool peer_closed=false;
    while (!request->complete && !request->rejected && !request->closed && dns_now_ms()<deadline && !dns_cancelled()) {
        if (state->http && !state->http_bound && ngtcp2_conn_get_streams_uni_left2(state->conn)>=3) {
            if (http3_bind(state->http,state->conn)) goto failed;
            state->http_bound=true;
        }
        if (request->id<0 && (!state->http || state->http_bound)) {
            int result=ngtcp2_conn_open_bidi_stream(state->conn,&request->id,request);
            if (result && result!=NGTCP2_ERR_STREAM_ID_BLOCKED) goto failed;
            if (!result && state->http && http3_submit(state->http,request,server)) goto failed;
        }
        if (write_packets(state,deadline)) goto failed;
        uint64_t now=timestamp(),expiry=ngtcp2_conn_get_expiry(state->conn);
        if (expiry<=now) {
            if (ngtcp2_conn_handle_expiry(state->conn,now)) goto failed;
            continue;
        }
        uint64_t wait=(expiry-now)/NGTCP2_MILLISECONDS;
        if (wait>50) wait=50;
        uint64_t current=dns_now_ms();
        if (current>=deadline) break;
        uint64_t remaining=deadline-current;
        if (wait>remaining) wait=remaining;
        struct pollfd fd={state->fd,POLLIN,0};
        int ready=poll(&fd,1,(int)dns_wait_slice(current,wait));
        if (ready<0 && errno!=EINTR) goto failed;
        if (ready>0) {
            int rc=read_packets(state);
            if (rc==UPSTREAM_PEER_CLOSED) {
                peer_closed=true;
                if (!request->complete && !request->rejected && !request->closed) {
                    if (request->status>=400) goto failed;
                    quic_close(state);
                    server->quic=NULL;
                    return UPSTREAM_PEER_CLOSED;
                }
                break;
            }
            if (rc) goto failed;
        }
        collect_requests(state);
    }
    if (!request->complete && !request->rejected && !request->closed) goto failed;
    int result=0;
    if (!request->complete || (!frame && request->status>=300)) {
        result=UPSTREAM_STREAM_REJECTED;
        *answer_length=0;
    } else {
        if (request->rx_size<12+frame ||
            (frame && dns_u16(request->rx)!=request->rx_size-frame) ||
            (!frame && (request->status!=200 || !request->dns_content)) ||
            dns_u16(request->rx+frame)!=0) goto failed;
        *answer_length=request->rx_size-frame;
        memcpy(answer,request->rx+frame,*answer_length);
        dns_put16(answer,dns_u16(query));
    }
    if (handshaking) server->health.connect_ms=state->connect_ms;
    unsigned duration=(unsigned)(dns_now_ms()-began);
    server->health.exchange_ms=duration>server->health.connect_ms ? duration-server->health.connect_ms : 0;
    request->released=true; state->active=NULL;
    if (!peer_closed) {
        if (!write_packets(state,deadline)) {
            collect_requests(state);
            return result;
        }
    }
    /* A failed final ACK invalidates the connection, not the completed reply. */
    quic_close(state);
    server->quic=NULL;
    return result;
failed:
    {
        unsigned elapsed=(unsigned)(dns_now_ms()-began);
        server->health.connect_ms=handshaking ? (state->connect_ms ? state->connect_ms : elapsed) : 0;
        server->health.exchange_ms=elapsed>server->health.connect_ms ? elapsed-server->health.connect_ms : 0;
        struct tls_failure f=tls_failure_capture(state->ssl,handshaking ? "QUIC handshake" : "QUIC",
                                                0,0,ngtcp2_conn_get_tls_alert2(state->conn));
        if (f.stage) server->health.tls_error=f;
        server->health.certificate_error|=f.verify!=X509_V_OK;
    }
    quic_close(state); server->quic=NULL; return -1;
}
