/* SPDX-License-Identifier: MIT */
#include "http2.h"
#include <nghttp2/nghttp2.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>

/* Each TLS connection is borrowed exclusively for one exchange at a time.
 * Stream IDs and HPACK state must follow the socket across workers. */
struct exchange {
    const uint8_t *query;
    size_t remaining;
    uint8_t *answer;
    size_t used, headers;
    int32_t id;
    bool ok, dns, closed, failed;
};

static nghttp2_ssize body(nghttp2_session *session, int32_t id, uint8_t *buf, size_t n,
                           uint32_t *flags, nghttp2_data_source *source, void *data) {
    (void)session; (void)source;
    struct exchange *x=data;
    if (id!=x->id) return NGHTTP2_ERR_CALLBACK_FAILURE;
    if (n>x->remaining) n=x->remaining;
    memcpy(buf,x->query,n);
    x->query+=n;
    x->remaining-=n;
    if (!x->remaining) *flags|=NGHTTP2_DATA_FLAG_EOF;
    return (nghttp2_ssize)n;
}

static int header(nghttp2_session *session, const nghttp2_frame *frame,
                  const uint8_t *name, size_t n, const uint8_t *value, size_t len,
                  uint8_t flags, void *data) {
    (void)session; (void)flags;
    struct exchange *x=data;
    if (frame->hd.stream_id!=x->id) return 0;
    x->headers+=n+len+32;
    if (x->headers>16384) return NGHTTP2_ERR_CALLBACK_FAILURE;
    if (n==7 && !memcmp(name,":status",7)) {
        x->ok=len==3 && !memcmp(value,"200",3);
        x->dns=false;
    } else if (n==12 && !memcmp(name,"content-type",12) && x->ok) {
        const size_t size=sizeof("application/dns-message")-1;
        x->dns=len>=size && !strncasecmp((const char *)value,"application/dns-message",size)
               && (len==size || value[size]==';');
    }
    return 0;
}

static int chunk(nghttp2_session *session, uint8_t flags, int32_t id,
                 const uint8_t *buf, size_t n, void *data) {
    (void)session; (void)flags;
    struct exchange *x=data;
    if (id!=x->id) return 0;
    if (n>DNS_MAX_PACKET-x->used) return NGHTTP2_ERR_CALLBACK_FAILURE;
    memcpy(x->answer+x->used,buf,n);
    x->used+=n;
    return 0;
}

static int closed(nghttp2_session *session, int32_t id, uint32_t error, void *data) {
    (void)session;
    struct exchange *x=data;
    if (id==x->id) {
        x->closed=true;
        x->failed=error!=NGHTTP2_NO_ERROR;
    }
    return 0;
}

void h2_free(SSL *tls) {
    nghttp2_session_del(SSL_get_app_data(tls));
}

static nghttp2_session *connection(SSL *tls) {
    nghttp2_session *h=SSL_get_app_data(tls);
    if (h) return h;
    nghttp2_session_callbacks *cb;
    if (nghttp2_session_callbacks_new(&cb)) return NULL;
    nghttp2_session_callbacks_set_on_header_callback(cb,header);
    nghttp2_session_callbacks_set_on_data_chunk_recv_callback(cb,chunk);
    nghttp2_session_callbacks_set_on_stream_close_callback(cb,closed);
    int rc=nghttp2_session_client_new(&h,cb,NULL);
    nghttp2_session_callbacks_del(cb);
    if (rc) return NULL;
    const nghttp2_settings_entry settings[]={
        {NGHTTP2_SETTINGS_ENABLE_PUSH,0},
        {NGHTTP2_SETTINGS_MAX_HEADER_LIST_SIZE,16384}
    };
    if (nghttp2_submit_settings(h,NGHTTP2_FLAG_NONE,settings,2) || !SSL_set_app_data(tls,h)) {
        nghttp2_session_del(h);
        return NULL;
    }
    return h;
}

#define NV(k,v) {(uint8_t *)(k),(uint8_t *)(v),sizeof(k)-1,strlen(v),NGHTTP2_NV_FLAG_NONE}
int h2_exchange(struct upstream *s, const uint8_t *query, size_t size,
                uint8_t *answer, size_t *length, uint64_t deadline) {
    nghttp2_session *h=connection(s->tls);
    if (!h || !nghttp2_session_check_request_allowed(h)) return -1;
    char authority[sizeof(s->host)+sizeof(s->port)+4], count[24];
    snprintf(authority,sizeof(authority),strchr(s->host,':') ? "[%s]:%s" : "%s:%s",s->host,s->port);
    snprintf(count,sizeof(count),"%zu",size);
    const nghttp2_nv headers[]={
        NV(":method","POST"), NV(":scheme","https"), NV(":authority",authority), NV(":path",s->path),
        NV("accept","application/dns-message"), NV("content-type","application/dns-message"),
        NV("content-length",count)
    };
    struct exchange x={.query=query,.remaining=size,.answer=answer};
    nghttp2_data_provider2 provider={.read_callback=body};
    nghttp2_session_set_user_data(h,&x);
    x.id=nghttp2_submit_request2(h,NULL,headers,sizeof(headers)/sizeof(*headers),&provider,NULL);
    int result=-1;
    while (x.id>0 && !x.closed && !dns_cancelled() && dns_now_ms()<deadline) {
        const uint8_t *out;
        nghttp2_ssize n=nghttp2_session_mem_send2(h,&out);
        if (n<0) break;
        if (n) {
            while (n>0) {
                int sent=tls_io(s,(uint8_t *)out,n>16384 ? 16384 : (int)n,true,deadline);
                if (sent<0) goto done;
                out+=sent;
                n-=sent;
            }
            continue;
        }
        if (x.closed || !nghttp2_session_want_read(h)) break;
        uint8_t buf[4096];
        int got=tls_io(s,buf,sizeof(buf),false,deadline);
        if (got<0 || nghttp2_session_mem_recv2(h,buf,(size_t)got)!=got) goto done;
    }
    if (x.closed && !x.failed) {
        if (!x.ok) result=DOH_HTTP_ERROR;
        else if (x.dns && x.used>=12) {
            *length=x.used;
            result=0;
        }
    }
done:
    nghttp2_session_set_user_data(h,NULL);
    return result;
}
