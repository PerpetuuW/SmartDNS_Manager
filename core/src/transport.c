/* SPDX-License-Identifier: MIT */
/* glibc hides SO_MARK in strict POSIX builds. */
#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#include "http2.h"
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/tcp.h>
#include <openssl/rand.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>
#include <openssl/err.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>
#include <pthread.h>
#include <ngtcp2/ngtcp2_crypto_ossl.h>
#ifndef OPENSSL_THREADS
#error "SmartDNS requires a thread-safe OpenSSL build"
#endif

static SSL_CTX *tls_context;
static pthread_mutex_t tls_context_lock=PTHREAD_MUTEX_INITIALIZER;
static _Thread_local int cancellation_fd=-1;
void dns_set_cancel_fd(int fd) { cancellation_fd=fd; }
bool dns_cancelled(void) {
    if (cancellation_fd<0) return false;
    struct pollfd fd={cancellation_fd,POLLIN,0};
    return poll(&fd,1,0)>0;
}
extern const unsigned char smartdns_trust_bundle[];
extern const size_t smartdns_trust_bundle_size;
uint64_t dns_now_ms(void) {
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (uint64_t)now.tv_sec * 1000 + (uint64_t)now.tv_nsec / 1000000;
}
/* One-shot timer on the calling worker. Fast exchanges allocate no
 * helper, pipes or packet buffers. Always disarm before leaving the caller. */
static _Thread_local struct {
    uint64_t at;
    void (*callback)(void *);
    void *arg;
} timer;

void dns_on_wait(uint64_t at,void (*callback)(void *),void *arg) {
    timer.at=at; timer.callback=callback; timer.arg=arg;
}

uint64_t dns_wait_slice(uint64_t now,uint64_t remaining) {
    if (!timer.callback) return remaining;
    if (now<timer.at) return timer.at-now<remaining ? timer.at-now : remaining;
    void (*callback)(void *)=timer.callback;
    timer.callback=NULL;
    callback(timer.arg);
    uint64_t elapsed=dns_now_ms()-now;
    return elapsed>=remaining ? 0 : remaining-elapsed;
}

int dns_wait(int fd, short events, uint64_t deadline) {
    for (;;) {
        uint64_t now = dns_now_ms();
        if (now >= deadline) return -1;
        struct pollfd ready[2] = {{fd, events, 0},{cancellation_fd,POLLIN,0}};
        uint64_t remaining = deadline - now;
        uint64_t slice=dns_wait_slice(now,remaining);
        int result = poll(ready, 2, (int)(slice > 10000 ? 10000 : slice));
        if (!result && slice<remaining) continue;
        if (result < 0 && errno == EINTR) continue;
        return result > 0 && !(ready[1].revents&POLLIN) && (ready[0].revents & events) ? 0 : -1;
    }
}
static bool openwrt_isolation;
int transport_init(const char *cafile) {
    openwrt_isolation=!access("/etc/openwrt_release",F_OK);
    if (ngtcp2_crypto_ossl_init()) return -1;
    if (!cafile || !*cafile) {
        const char *explicit=getenv("SSL_CERT_FILE");
        if (explicit && *explicit) cafile=explicit;
    }
    tls_context = SSL_CTX_new(TLS_client_method());
    if (!tls_context) return -1;
    SSL_CTX_set_verify(tls_context, SSL_VERIFY_PEER, NULL);
    SSL_CTX_set_min_proto_version(tls_context, TLS1_2_VERSION);
    SSL_CTX_set_session_cache_mode(tls_context, SSL_SESS_CACHE_OFF);
    SSL_CTX_set1_groups_list(tls_context, "X25519:P-256:P-384");
    if (cafile) return SSL_CTX_load_verify_file(tls_context, cafile) == 1 ? 0 : -1;
    const char *locations[] = {"/opt/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/certs/ca-certificates.crt"};
    for (size_t i = 0; i < sizeof(locations)/sizeof(locations[0]); i++) {
        if (SSL_CTX_load_verify_file(tls_context, locations[i]) == 1) return 0;
    }
    BIO *bundle=BIO_new_mem_buf(smartdns_trust_bundle,(int)smartdns_trust_bundle_size);
    if (!bundle) return -1;
    X509_STORE *store=SSL_CTX_get_cert_store(tls_context);
    size_t added=0;
    X509 *certificate;
    while ((certificate=PEM_read_bio_X509(bundle,NULL,NULL,NULL))) {
        if (X509_STORE_add_cert(store,certificate)==1) added++;
        X509_free(certificate);
    }
    BIO_free(bundle);
    ERR_clear_error();
    return added ? 0 : -1;
}
void transport_cleanup(void) {
    SSL_CTX_free(tls_context); tls_context = NULL;
    ngtcp2_crypto_ossl_free();
}
SSL_CTX *transport_tls_context(void) {
    pthread_mutex_lock(&tls_context_lock);
    if(!tls_context && transport_init(NULL))transport_cleanup();
    SSL_CTX *result=tls_context;
    pthread_mutex_unlock(&tls_context_lock);
    return result;
}

static int numeric_address(const char *text, char host[256], char port[6], const char *default_port) {
    const char *start = text, *end;
    strcpy(port, default_port);
    if (*start == '[') {
        end = strchr(++start, ']');
        if (!end || (end[1] && end[1] != ':')) return -1;
        if (end[1]) {
            if (strlen(end+2) > 5) return -1;
            strcpy(port, end+2);
        }
    } else {
        end = strchr(start, ':');
        if (end && !strchr(end+1, ':')) {
            if (strlen(end+1) > 5) return -1;
            strcpy(port, end+1);
        } else end = start + strlen(start);
    }
    size_t length = (size_t)(end-start);
    if (!length || length > 255) return -1;
    memcpy(host, start, length); host[length] = 0;
    char *tail;
    long number = strtol(port, &tail, 10);
    return *tail || number < 1 || number > 65535 ? -1 : 0;
}
/* Called before connect, only for DNS upstreams and DNS-AI service probes. */
static const char *isolation_flag(bool v6,bool failed) {
    if (openwrt_isolation) {
        if (v6) return failed ? "/var/run/smartdns-dns-isolated.6.failed" : "/var/run/smartdns-dns-isolated.6";
        return failed ? "/var/run/smartdns-dns-isolated.4.failed" : "/var/run/smartdns-dns-isolated.4";
    }
    if (v6) return failed ? SDM_ISOLATION_V6 ".failed" : SDM_ISOLATION_V6;
    return failed ? SDM_ISOLATION_V4 ".failed" : SDM_ISOLATION_V4;
}
unsigned dns_isolation_mark(bool v6) {
    int fd=open(isolation_flag(v6,false),O_RDONLY|O_CLOEXEC);
    if (fd<0) return 0;
    char buf[16]={0};
    ssize_t n=read(fd,buf,sizeof(buf)-1);
    close(fd);
    if (!n) return SDM_ISOLATION_BIT; /* Legacy empty flag. */
    if (n!=11 || buf[0]!='0' || buf[1]!='x' || buf[10]!='\n') return 0;
    char *end;
    unsigned long value=strtoul(buf,&end,16);
    return end==buf+10 && value && !(value&(value-1)) ? (unsigned)value : 0;
}
static bool isolation_v6(const char *ip) {
    struct in6_addr address;
    return inet_pton(AF_INET6,ip,&address)==1 && !IN6_IS_ADDR_V4MAPPED(&address);
}
int dns_mark_upstream(int fd, const char *ip, unsigned *applied_mark) {
    if (applied_mark) *applied_mark=0;
    if (fd<0) return -1;
    bool v6=isolation_v6(ip);
    unsigned bit=dns_isolation_mark(v6);
    if (!bit || !dns_public_address(ip)) return 0;
    const char *failure=isolation_flag(v6,true);
#ifdef SO_MARK
    if (!setsockopt(fd,SOL_SOCKET,SO_MARK,&bit,sizeof(bit))) {
        if (!access(failure,F_OK) && !unlink(failure))
            fprintf(stderr,"smartdns: IPv%d SO_MARK restored\n",v6 ? 6 : 4);
        if (applied_mark) *applied_mark=bit;
        return 0;
    }
#else
    errno=ENOTSUP;
#endif
    int saved=errno;
    int f=open(failure,O_WRONLY|O_CREAT|O_EXCL,0600);
    if (f>=0 || errno!=EEXIST) {
        if (f>=0) close(f);
        fprintf(stderr,"smartdns: IPv%d SO_MARK failed: %s, refusing unisolated connection\n",
                v6 ? 6 : 4,strerror(saved));
    }
    errno=saved;
    return -1;
}
static int open_numeric(const char *ip, const char *port, int type, uint64_t deadline, unsigned *mode) {
    struct addrinfo hints = {0}, *addr = NULL;
    hints.ai_socktype = type; hints.ai_flags = AI_NUMERICHOST | AI_NUMERICSERV;
    if (getaddrinfo(ip, port, &hints, &addr)) return -1;
    int fd = socket(addr->ai_family, type, 0);
    if (fd < 0) { freeaddrinfo(addr); return -1; }
    if (dns_mark_upstream(fd,ip,mode)) goto failed;
    if (fcntl(fd, F_SETFL, O_NONBLOCK)) goto failed;
    if (connect(fd, addr->ai_addr, addr->ai_addrlen)) {
        if (errno != EINPROGRESS || dns_wait(fd, POLLOUT, deadline)) goto failed;
        int error = 0; socklen_t size = sizeof(error);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &size) || error) goto failed;
    }
    freeaddrinfo(addr);
    return fd;
failed:
    close(fd); freeaddrinfo(addr); return -1;
}
static int socket_exact(int fd, uint8_t *data, size_t length, bool write, uint64_t deadline) {
    while (length) {
        ssize_t n = write ? send(fd, data, length, MSG_NOSIGNAL) : recv(fd, data, length, 0);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (dns_wait(fd, write ? POLLOUT : POLLIN, deadline)) return -1;
            continue;
        }
        if (n <= 0) return -1;
        data += n; length -= (size_t)n;
    }
    return 0;
}
static bool matching_response(const uint8_t *q, size_t qsize, const uint8_t *r, size_t rsize) {
    struct dns_question a, b;
    return !dns_question(q, qsize, &a) && !dns_question(r, rsize, &b) && !dns_validate(r,rsize) &&
        dns_u16(q) == dns_u16(r) && (dns_u16(r+2) & 0x8000) &&
        (dns_u16(q+2)&0x7800)==(dns_u16(r+2)&0x7800) &&
        a.type == b.type && a.class_id == b.class_id && !strcmp(a.name,b.name);
}
static bool dns_error_reply(const uint8_t *query,const uint8_t *reply) {
    unsigned code=dns_u16(reply+2)&15;
    return code==1 || code==2 || code==5 || dns_retry_notimp(query,code);
}
static bool valid_response(const uint8_t *q, size_t qsize, const uint8_t *r, size_t rsize) {
    return matching_response(q,qsize,r,rsize) && !dns_error_reply(q,r);
}
static int bootstrap_tcp(const char *server, const uint8_t *query, size_t length,
                         uint8_t *answer, size_t *size, uint64_t deadline) {
    char host[256], port[6];
    if (numeric_address(server,host,port,"53")) return -1;
    int fd = open_numeric(host,port,SOCK_STREAM,deadline,NULL);
    if (fd < 0) return -1;
    uint8_t header[2]; dns_put16(header,(uint16_t)length);
    int result = socket_exact(fd,header,2,true,deadline) ||
        socket_exact(fd,(uint8_t *)query,length,true,deadline) ||
        socket_exact(fd,header,2,false,deadline);
    if (!result) {
        *size = dns_u16(header);
        result = *size < 12 || socket_exact(fd,answer,*size,false,deadline) ||
            !valid_response(query,length,answer,*size) || (dns_u16(answer+2)&0x0200);
    }
    close(fd); return result ? -1 : 0;
}
static int bootstrap_udp_until(const char *server, const uint8_t *query, size_t length,
                       uint8_t answer[DNS_MAX_PACKET], size_t *answer_length, uint64_t deadline) {
    char host[256], port[6];
    if (numeric_address(server,host,port,"53")) return -1;
    int fd = open_numeric(host,port,SOCK_DGRAM,deadline,NULL);
    if (fd < 0) return -1;
    ssize_t size = -1;
    if (send(fd,query,length,0) == (ssize_t)length && !dns_wait(fd,POLLIN,deadline))
        size = recv(fd,answer,DNS_MAX_PACKET,0);
    close(fd);
    if (size < 12 || !valid_response(query,length,answer,(size_t)size)) return -1;
    *answer_length = (size_t)size; return 0;
}
int bootstrap_exchange_udp(const char *server,const uint8_t *query,size_t length,
                       uint8_t answer[DNS_MAX_PACKET],size_t *answer_length) {
    return bootstrap_udp_until(server,query,length,answer,answer_length,dns_now_ms()+1000);
}
int bootstrap_exchange(const char *server,const uint8_t *query,size_t length,
                       uint8_t answer[DNS_MAX_PACKET],size_t *answer_length,uint64_t deadline) {
    uint64_t limit=dns_now_ms()+1000;
    if (!bootstrap_udp_until(server,query,length,answer,answer_length,limit<deadline ? limit : deadline) &&
        !(dns_u16(answer+2)&0x0200)) return 0;
    if (dns_now_ms()>=deadline) return -1;
    limit=dns_now_ms()+1000;
    return bootstrap_tcp(server,query,length,answer,answer_length,limit<deadline ? limit : deadline);
}

void upstream_key(const struct upstream *server, char key[2048]) {
    uint8_t address[16];
    char host[sizeof(server->host)];
    strcpy(host,server->host);
    if (inet_pton(AF_INET6,server->host,address)==1)
        inet_ntop(AF_INET6,address,host,sizeof(host));
    for (char *p=host;*p;p++) if (*p>='A' && *p<='Z') *p+=(char)('a'-'A');
    snprintf(key,2048,"%u:[%s]:%ld%s",(unsigned)server->protocol,host,
             strtol(server->port,NULL,10),server->path);
}
int upstream_init(struct upstream *s, const char *url) {
    memset(s,0,sizeof(*s)); s->fd = -1;
    if (strlen(url) >= sizeof(s->url)) return -1;
    strcpy(s->url,url);
    const char *authority;
    if (!strncmp(url,"quic://",7)) { s->protocol=DNS_DOQ; authority=url+7; }
    else if (!strncmp(url,"tls://",6)) { s->protocol=DNS_DOT; authority=url+6; }
    else if (!strncmp(url,"https://",8)) { s->protocol=DNS_DOH; authority=url+8; }
    else if (!strncmp(url,"h3://",5)) { s->protocol=DNS_DOH3; authority=url+5; }
    else return -1;
    if (strpbrk(authority,"# \t\r\n")) return -1;
    const char *path = strchr(authority,'/');
    size_t length = path ? (size_t)(path-authority) : strlen(authority);
    char address[512];
    if (length >= sizeof(address)) return -1;
    memcpy(address,authority,length); address[length]=0;
    if (strpbrk(address,"@?")) return -1;
    bool http = s->protocol==DNS_DOH || s->protocol==DNS_DOH3;
    if (numeric_address(address,s->host,s->port,http ? "443" : "853")) return -1;
    if (http) {
        if (!path || strlen(path)>=sizeof(s->path)) return -1;
        if (s->protocol==DNS_DOH3) {
            if (path[1]==0) return -1;
            for (const unsigned char *p=(const unsigned char *)path; *p; p++)
                if (*p<=0x20 || *p>=0x7f) return -1;
        }
        strcpy(s->path,path);
    } else if (path) return -1;
    return 0;
}
void upstream_disconnect(struct upstream *s) {
    if (s->tls) {
        if (s->protocol==DNS_DOH) h2_free(s->tls);
        SSL_free(s->tls);
    }
    if (s->fd>=0) close(s->fd);
    if (s->quic) quic_close(s->quic);
    s->tls=NULL; s->fd=-1; s->quic=NULL;
    s->ai_tls_uses=0;
}
void upstream_free(struct upstream *s) { upstream_disconnect(s); }

/* OpenSSL's error queue is thread-local and can be overwritten by cleanup. */
struct tls_failure tls_failure_capture(SSL *ssl,const char *stage,int category,int saved_errno,unsigned alert) {
    struct tls_failure f={.code=ERR_peek_last_error(),.category=category,.alert=alert};
    if (ssl) f.verify=SSL_get_verify_result(ssl);
    if (category==SSL_ERROR_SYSCALL) f.system=saved_errno;
    if (category || f.code || f.verify || alert) f.stage=stage;
    return f;
}

const char *tls_failure_text(const struct tls_failure *f,char *out,size_t size) {
    if (!f->stage) return "";
    char reason[256]="",verify[160]="",alert[48]="";
    if (f->code) ERR_error_string_n(f->code,reason,sizeof(reason));
    else if (f->category==SSL_ERROR_SYSCALL) {
        if (f->system) snprintf(reason,sizeof(reason),"errno=%d (%s)",f->system,strerror(f->system));
        else strcpy(reason,"unexpected EOF");
    } else if (f->category==SSL_ERROR_ZERO_RETURN) strcpy(reason,"close_notify");
    if (f->verify!=X509_V_OK)
        snprintf(verify,sizeof(verify)," X509=%ld (%s)",f->verify,X509_verify_cert_error_string(f->verify));
    if (f->alert) snprintf(alert,sizeof(alert)," TLS alert=%u",f->alert);
    const char *kind=f->category==SSL_ERROR_SSL ? "SSL_ERROR_SSL " :
                     f->category==SSL_ERROR_SYSCALL ? "SSL_ERROR_SYSCALL " :
                     f->category==SSL_ERROR_ZERO_RETURN ? "SSL_ERROR_ZERO_RETURN " : "";
    snprintf(out,size,"OpenSSL %s: %s%s%s%s",f->stage,kind,reason,verify,alert);
    return out;
}

static int ssl_wait(struct upstream *s,int result,uint64_t deadline,const char *stage) {
    int saved_errno=errno;
    int error=SSL_get_error(s->tls,result);
    if (error==SSL_ERROR_WANT_READ || error==SSL_ERROR_WANT_WRITE)
        return dns_wait(s->fd,error==SSL_ERROR_WANT_READ ? POLLIN : POLLOUT,deadline);
    s->health.tls_error=tls_failure_capture(s->tls,stage,error,saved_errno,0);
    return -1;
}
static int tls_connect(struct upstream *s, const char *ip, uint64_t deadline, struct address_timing *t) {
    uint64_t start=dns_now_ms();
    s->fd = open_numeric(ip,s->port,SOCK_STREAM,deadline,&s->isolation_mark);
    if (t) t->tcp_ms=(unsigned)(dns_now_ms()-start);
    if (s->fd<0) return -1;
    /* DoH headers and DoT length prefixes are sent before the DNS payload. */
    const int no_delay = 1;
    setsockopt(s->fd, IPPROTO_TCP, TCP_NODELAY, &no_delay, sizeof(no_delay));
    ERR_clear_error();
    SSL_CTX *context = transport_tls_context();
    s->tls = context ? SSL_new(context) : NULL;
    if (!s->tls || !SSL_set_fd(s->tls,s->fd)) return -1;
    uint8_t numeric[16];
    if (inet_pton(AF_INET,s->host,numeric)==1 || inet_pton(AF_INET6,s->host,numeric)==1) {
        if (!X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(s->tls),s->host)) return -1;
    } else if (!SSL_set1_host(s->tls,s->host) || !SSL_set_tlsext_host_name(s->tls,s->host)) return -1;
    static const uint8_t http[] = {2,'h','2',8,'h','t','t','p','/','1','.','1'};
    static const uint8_t dot[] = {3,'d','o','t'};
    if (s->protocol==DNS_DOH && SSL_set_alpn_protos(s->tls,http,sizeof(http))) return -1;
    if (s->protocol==DNS_DOT && SSL_set_alpn_protos(s->tls,dot,sizeof(dot))) return -1;
    for (;;) {
        ERR_clear_error();
        errno = 0;
        int result = SSL_connect(s->tls);
        int saved_errno = errno;
        if (result == 1) return 0;

        int ssl_error = SSL_get_error(s->tls, result);
        if (ssl_error == SSL_ERROR_WANT_READ || ssl_error == SSL_ERROR_WANT_WRITE) {
            short events = ssl_error == SSL_ERROR_WANT_READ ? POLLIN : POLLOUT;
            if (dns_wait(SSL_get_fd(s->tls), events, deadline) == 0) continue;
            return -1;
        }

        /* Preserve the panel diagnostic before printing drains the error queue. */
        s->health.tls_error = tls_failure_capture(s->tls, "SSL_connect", ssl_error, saved_errno, 0);
        fprintf(stderr,
                "smartdns: SSL_connect host=%s ip=%s port=%s result=%d ssl_error=%d errno=%d\n",
                s->host, ip, s->port, result, ssl_error, saved_errno);
        ERR_print_errors_fp(stderr);
        return -1;
    }
}
int tls_io(struct upstream *s, uint8_t *data, int block, bool write, uint64_t deadline) {
    for (;;) {
        ERR_clear_error();
        errno=0;
        int result = write ? SSL_write(s->tls,data,block) : SSL_read(s->tls,data,block);
        if (result>0) return result;
        if (ssl_wait(s,result,deadline,write ? "SSL_write" : "SSL_read")) return -1;
    }
}
static int tls_exact(struct upstream *s, uint8_t *data, size_t length, bool write, uint64_t deadline) {
    while (length) {
        int block = (int)(length>16384 ? 16384 : length);
        int result=tls_io(s,data,block,write,deadline);
        if (result<0) return -1;
        data += result; length -= (size_t)result;
    }
    return 0;
}
struct http_reader {
    struct upstream *server;
    uint64_t deadline;
    uint8_t bytes[1024];
    size_t pos, end;
};
static int http_line(struct http_reader *r, char *line, size_t capacity) {
    size_t used=0;
    while (used+1<capacity) {
        if (r->pos==r->end) {
            int n=tls_io(r->server,r->bytes,sizeof(r->bytes),false,r->deadline);
            if (n<=0) return -1;
            r->pos=0;
            r->end=(size_t)n;
        }
        line[used++]=(char)r->bytes[r->pos++];
        if (used>=2 && line[used-1]=='\n' && line[used-2]=='\r') {
            line[used-2]=0;
            return (int)used;
        }
    }
    return -1;
}
static int http_read_exact(struct http_reader *r,uint8_t *out,size_t size) {
    size_t buffered=r->end-r->pos;
    if (buffered>size) buffered=size;
    memcpy(out,r->bytes+r->pos,buffered);
    r->pos+=buffered;
    return tls_exact(r->server,out+buffered,size-buffered,false,r->deadline);
}
static int dot_exchange(struct upstream *s,const uint8_t *query,size_t size,
                         uint8_t *answer,size_t *length,uint64_t deadline) {
    uint8_t prefix[2]; dns_put16(prefix,(uint16_t)size);
    if (tls_exact(s,prefix,2,true,deadline) ||
        tls_exact(s,(uint8_t *)query,size,true,deadline) ||
        tls_exact(s,prefix,2,false,deadline)) return -1;
    *length=dns_u16(prefix);
    return *length<12 ? -1 : tls_exact(s,answer,*length,false,deadline);
}
static int doh_exchange(struct upstream *s,const uint8_t *query,size_t size,
                         uint8_t *answer,size_t *length,uint64_t deadline) {
    const unsigned char *alpn=NULL;
    unsigned alpn_len=0;
    SSL_get0_alpn_selected(s->tls,&alpn,&alpn_len);
    s->health.http_version=(alpn_len==2 && !memcmp(alpn,"h2",2)) ? 2 : 1;
    if (s->health.http_version==2) {
        int rc=h2_exchange(s,query,size,answer,length,deadline);
        return rc==DOH_HTTP_ERROR ? UPSTREAM_STREAM_REJECTED : rc;
    }
    char header[4096];
    bool ipv6=strchr(s->host,':')!=NULL;
    int n=snprintf(header,sizeof(header),
        "POST %s HTTP/1.1\r\nHost: %s%s%s:%s\r\n"
        "Content-Type: application/dns-message\r\nAccept: application/dns-message\r\n"
        "Accept-Encoding: identity\r\nContent-Length: %zu\r\nConnection: keep-alive\r\n\r\n",
        s->path,ipv6 ? "[" : "",s->host,ipv6 ? "]" : "",s->port,size);
    if (n<=0 || n>=(int)sizeof(header) ||
        tls_exact(s,(uint8_t *)header,(size_t)n,true,deadline) ||
        tls_exact(s,(uint8_t *)query,size,true,deadline)) return -1;
    struct http_reader reader={.server=s,.deadline=deadline};
    int received=http_line(&reader,header,sizeof(header));
    if (received<0) return -1;
    if (strncmp(header,"HTTP/1.1 200 ",13) && strncmp(header,"HTTP/1.0 200 ",13)) {
        if (strncmp(header,"HTTP/",5)) return -1;
        /* The error body may still be on this connection. The request itself finished. */
        upstream_disconnect(s);
        return UPSTREAM_STREAM_REJECTED;
    }
    bool content=false,chunked=false,close_connection=false,has_length=false;
    size_t body_size=0,header_size=(size_t)received;
    while ((received=http_line(&reader,header,sizeof(header)))>0) {
        header_size+=(size_t)received;
        if (header_size>16384) return -1;
        if (!*header) break;
        char *colon=strchr(header,':');
        if (!colon) return -1;
        *colon++=0; while (*colon==' ' || *colon=='\t') colon++;
        if (!strcasecmp(header,"Content-Type")) {
            content=!strncasecmp(colon,"application/dns-message",23) &&
                (!colon[23] || colon[23]==';' || colon[23]==' ');
        } else if (!strcasecmp(header,"Content-Length")) {
            char *end;
            unsigned long count=strtoul(colon,&end,10);
            if (*end || count>DNS_MAX_PACKET || (has_length && body_size!=count)) return -1;
            has_length=true; body_size=(size_t)count;
        } else if (!strcasecmp(header,"Transfer-Encoding")) {
            if (strcasecmp(colon,"chunked")) return -1;
            chunked=true;
        } else if (!strcasecmp(header,"Content-Encoding")) {
            if (strcasecmp(colon,"identity")) return -1;
        } else if (!strcasecmp(header,"Connection")) {
            close_connection=!strcasecmp(colon,"close");
        }
    }
    if (received<0 || !content || (chunked && has_length)) return -1;
    *length=0;
    if (chunked) {
        for (;;) {
            if (http_line(&reader,header,sizeof(header))<0) return -1;
            char *end;
            unsigned long count=strtoul(header,&end,16);
            if (end==header || (*end && *end!=';') || count>DNS_MAX_PACKET-*length) return -1;
            if (!count) {
                size_t trailers=0;
                do {
                    received=http_line(&reader,header,sizeof(header));
                    if (received<0 || (trailers+=(size_t)received)>16384) return -1;
                } while (*header);
                break;
            }
            if (http_read_exact(&reader,answer+*length,(size_t)count)) return -1;
            *length+=(size_t)count;
            uint8_t crlf[2];
            if (http_read_exact(&reader,crlf,2) || memcmp(crlf,"\r\n",2)) return -1;
        }
    } else {
        if (!has_length || body_size<12 || http_read_exact(&reader,answer,body_size)) return -1;
        *length=body_size;
    }
    if (close_connection || reader.pos!=reader.end) upstream_disconnect(s);
    return *length>=12 ? 0 : -1;
}

/* A public bootstrap must never direct the router to a local address.
 * A manually configured local bootstrap may resolve local upstream names. */
static bool bootstrap_public_only(const char *server,bool public_only) {
    char host[256],port[6];
    return public_only || numeric_address(server,host,port,"53") || dns_public_address(host);
}

bool dns_answer_addresses(const uint8_t *wire,size_t size,
                                    char found[16][INET6_ADDRSTRLEN],size_t *count,uint32_t *ttl,
                                    bool public_only) {
    struct dns_question q;
    if (dns_question(wire,size,&q) || q.class_id!=1 || (q.type!=1 && q.type!=28)) return false;
    unsigned flags=dns_u16(wire+2), records=dns_u16(wire+6);
    if (flags&0x0200) return false;
    if ((flags&15)==3) return true;
    if (flags&15) return false;
    if (!records) return true;
    char owner[DNS_MAX_NAME];
    strcpy(owner,q.name);
    uint32_t chain_ttl=UINT32_MAX;
    /* Scan by owner so records may arrive in any order. Bound alias loops. */
    for (unsigned depth=0;depth<16;depth++) {
        char alias[DNS_MAX_NAME]="", addresses[16][INET6_ADDRSTRLEN];
        size_t used=0,pos=q.end;
        uint32_t address_ttl=chain_ttl;
        bool has_address=false;
        for (unsigned j=0;j<records;j++) {
            char name[DNS_MAX_NAME];
            if (dns_name(wire,size,&pos,name) || pos+10>size) return false;
            unsigned type=dns_u16(wire+pos),class_id=dns_u16(wire+pos+2),length=dns_u16(wire+pos+8);
            uint32_t record_ttl=dns_u32(wire+pos+4);
            pos+=10;
            size_t end=pos+length;
            if (end>size) return false;
            if (class_id==1 && !strcmp(name,owner)) {
                if (type==5) {
                    char target[DNS_MAX_NAME];
                    size_t offset=pos;
                    if (dns_name(wire,size,&offset,target) || offset!=end || !*target ||
                        (*alias && strcmp(alias,target))) return false;
                    strcpy(alias,target);
                    if (record_ttl<chain_ttl) chain_ttl=record_ttl;
                } else if (type==1 || type==28) {
                    has_address=true;
                    char ip[INET6_ADDRSTRLEN];
                    if (type==q.type && length==(type==1 ? 4 : 16) &&
                        inet_ntop(type==1 ? AF_INET : AF_INET6,wire+pos,ip,sizeof(ip)) &&
                        (!public_only || dns_public_address(ip))) {
                        bool duplicate=false;
                        for (size_t k=0;k<used;k++) duplicate|=!strcmp(addresses[k],ip);
                        if (!duplicate && used<16) strcpy(addresses[used++],ip);
                        if (record_ttl<address_ttl) address_ttl=record_ttl;
                    }
                }
            }
            pos=end;
        }
        if (*alias) {
            if (has_address || !strcmp(alias,owner)) return false;
            strcpy(owner,alias);
            continue;
        }
        /* A valid alias chain can end in NODATA, e.g. an IPv4-only host. */
        if (!used) return depth>0 && !has_address;
        for (size_t j=0;j<used;j++) {
            bool duplicate=false;
            for (size_t k=0;k<*count;k++) duplicate|=!strcmp(found[k],addresses[j]);
            if (!duplicate && *count<16) strcpy(found[(*count)++],addresses[j]);
        }
        if (address_ttl<*ttl) *ttl=address_ttl;
        return true;
    }
    return false;
}

static int lookup_addresses(struct upstream *s,const struct bootstrap_servers *boot,uint64_t deadline) {
    uint8_t numeric[16];
    if (inet_pton(AF_INET,s->host,numeric)==1 || inet_pton(AF_INET6,s->host,numeric)==1) {
        if (s->public_only && !dns_public_address(s->host)) return -1;
        strcpy(s->addresses[0],s->host); s->address_count=1; return 0;
    }
    uint64_t now=dns_now_ms();
    if (s->address_count && now<s->address_expires) return 0;
    struct pollfd fds[32];
    const char *servers[32];
    uint8_t questions[2][512]; size_t question_size[2];
    uint16_t id;
    if (RAND_bytes((uint8_t *)&id,sizeof(id))!=1) return -1;
    question_size[0]=dns_make_question(questions[0],s->host,1,id);
    question_size[1]=dns_make_question(questions[1],s->host,28,(uint16_t)(id+1));
    if (!question_size[0] || !question_size[1]) return -1;
    size_t used=0;
    uint64_t expires=now+1000;
    if (expires>deadline) expires=deadline;
    for (size_t i=0;i<boot->count && used+2<=32;i++) {
        char host[256],port[6];
        if (numeric_address(boot->addresses[i],host,port,"53")) continue;
        for (unsigned family=0;family<2;family++) {
            int fd=open_numeric(host,port,SOCK_DGRAM,expires,NULL);
            if (fd<0) continue;
            if (send(fd,questions[family],question_size[family],0)!=(ssize_t)question_size[family]) {
                close(fd); continue;
            }
            fds[used]=(struct pollfd){fd,POLLIN,0};
            servers[used]=boot->addresses[i]; used++;
        }
    }
    uint8_t *wire=malloc(DNS_MAX_PACKET);
    char found[16][INET6_ADDRSTRLEN]; size_t count=0;
    uint32_t ttl=300; bool answered[2]={false,false};
    size_t pending=used;
    while (wire && pending) {
        uint64_t current=dns_now_ms();
        if (current>=expires) break;
        int ready=poll(fds,(nfds_t)used,(int)(expires-current));
        if (ready<0 && errno==EINTR) continue;
        if (ready<=0) break;
        for (size_t i=0;i<used;i++) {
            if (fds[i].revents&(POLLERR|POLLHUP|POLLNVAL)) {
                close(fds[i].fd); fds[i].fd=-1; pending--;
                continue;
            }
            if (!(fds[i].revents&POLLIN)) continue;
            ssize_t n=recv(fds[i].fd,wire,DNS_MAX_PACKET,0);
            if (n<12) continue;
            unsigned family=dns_u16(wire)==id ? 0 : 1;
            if (!valid_response(questions[family],question_size[family],wire,(size_t)n)) continue;
            size_t size=(size_t)n;
            if ((dns_u16(wire+2)&0x0200) &&
                bootstrap_tcp(servers[i],questions[family],question_size[family],wire,&size,expires)) continue;
            if (dns_answer_addresses(wire,size,found,&count,&ttl,
                                        bootstrap_public_only(servers[i],s->public_only)))
                answered[family]=true;
        }
        if (answered[0] && answered[1]) break;
        if (count && expires>dns_now_ms()+200) expires=dns_now_ms()+200;
    }
    for (size_t i=0;i<used;i++) if (fds[i].fd>=0) close(fds[i].fd);
    if (wire && !count) {
        for (unsigned family=0;family<2 && dns_now_ms()<deadline;family++) {
            for(size_t i=0;i<boot->count && dns_now_ms()<deadline;i++) {
                size_t size=0;
                uint64_t current=dns_now_ms();if(current>=deadline)break;
                uint64_t remaining=deadline-current;
                uint64_t slice=remaining/(boot->count-i);
                if(slice<50)slice=50;
                if(slice>500)slice=500;
                uint64_t attempt=dns_now_ms()+slice;if(attempt>deadline)attempt=deadline;
                if(!bootstrap_tcp(boot->addresses[i],questions[family],question_size[family],wire,&size,attempt) &&
                   dns_answer_addresses(wire,size,found,&count,&ttl,
                                           bootstrap_public_only(boot->addresses[i],s->public_only))) break;
            }
        }
    }
    free(wire);
    if (count) {
        memcpy(s->addresses,found,count*sizeof(found[0])); s->address_count=count;
        s->address_expires=dns_now_ms()+(uint64_t)(ttl ? ttl : 1)*1000;
        return 0;
    }
    return s->address_count && now<s->address_expires+86400000 ? 0 : -1;
}

struct address_race;
struct race_result {
    struct address_timing timing;
    struct upstream connection;
    struct address_race *race;
    const uint8_t *query;
    size_t query_size,answer_size,index;
    uint64_t deadline;
    uint8_t answer[DNS_MAX_PACKET];
    int cancel[2],result;
    bool done,started;
    pthread_t thread;
};
struct address_race {
    pthread_mutex_t mutex;
    pthread_cond_t changed;
    struct race_result attempts[2];
};
static struct address_timing *next_timing(struct upstream *s) {
    if (!s->trace || s->trace->count>=sizeof(s->trace->addresses)/sizeof(s->trace->addresses[0])) return NULL;
    return &s->trace->addresses[s->trace->count++];
}
static void begin_timing(struct address_timing *t,const char *ip,uint64_t start,uint64_t deadline,bool open) {
    if (!t) return;
    *t=(struct address_timing){0};
    snprintf(t->ip,sizeof(t->ip),"%s",ip);
    t->timeout_ms=deadline>start ? (unsigned)(deadline-start) : 0;
    t->open=open;
}
static int exchange_address(struct upstream *s,const char *ip,const uint8_t *query,size_t length,
                            uint8_t *answer,size_t *answer_length,uint64_t deadline,struct address_timing *t) {
    uint64_t start=dns_now_ms();
    begin_timing(t,ip,start,deadline,false);
    /* Keep the reason from the current attempt, not a discarded idle socket. */
    s->health.tls_error=(struct tls_failure){0};
    if (s->protocol==DNS_DOQ || s->protocol==DNS_DOH3) {
        int rc=quic_exchange(s,ip,query,length,answer,answer_length,deadline);
        if (t) {
            t->tls_ms=s->health.connect_ms;
            t->exchange_ms=s->health.exchange_ms;
        }
        return rc;
    }
    int connected=tls_connect(s,ip,deadline,t);
    s->health.connect_ms=(unsigned)(dns_now_ms()-start);
    if (t && s->fd>=0) t->tls_ms=s->health.connect_ms-t->tcp_ms;
    if (connected) {
        if (s->fd>=0 && !s->health.tls_error.stage && ERR_peek_last_error())
            s->health.tls_error=tls_failure_capture(s->tls,"TLS setup",0,0,0);
        s->health.certificate_error|=s->tls && SSL_get_verify_result(s->tls)!=X509_V_OK;
        return -1;
    }
    start=dns_now_ms();
    int rc=s->protocol==DNS_DOT ? dot_exchange(s,query,length,answer,answer_length,deadline) :
                                 doh_exchange(s,query,length,answer,answer_length,deadline);
    s->health.exchange_ms=(unsigned)(dns_now_ms()-start);
    if (t) t->exchange_ms=s->health.exchange_ms;
    const struct tls_failure *failure=&s->health.tls_error;
    if (rc && failure->category==SSL_ERROR_ZERO_RETURN && failure->stage &&
        !strcmp(failure->stage,"SSL_read")) return UPSTREAM_PEER_CLOSED;
    return rc;
}
static void *race_address(void *opaque) {
    struct race_result *attempt=opaque;
    cancellation_fd=attempt->cancel[0];
    attempt->result=exchange_address(&attempt->connection,attempt->connection.addresses[attempt->index],
        attempt->query,attempt->query_size,attempt->answer,&attempt->answer_size,attempt->deadline,
                                     attempt->connection.trace ? &attempt->timing : NULL);
    attempt->timing.cancelled=dns_cancelled();
    if (!attempt->result && !matching_response(attempt->query,attempt->query_size,attempt->answer,attempt->answer_size))
        attempt->result=-1;
    pthread_mutex_lock(&attempt->race->mutex);
    attempt->done=true;
    pthread_cond_signal(&attempt->race->changed);
    pthread_mutex_unlock(&attempt->race->mutex);
    return NULL;
}
static bool address_replied(int result) {
    return result==0 || result==UPSTREAM_STREAM_REJECTED;
}
static int race_families(struct upstream *server,size_t v4,size_t v6,const uint8_t *query,size_t size,
                          uint8_t *answer,size_t *answer_size,uint64_t deadline) {
    struct address_race *race=calloc(1,sizeof(*race));
    if (!race) return -1;
    pthread_mutex_init(&race->mutex,NULL); pthread_cond_init(&race->changed,NULL);
    pthread_attr_t attributes;
    pthread_attr_init(&attributes); pthread_attr_setstacksize(&attributes,256*1024);
    int winner=-1;
    for (unsigned i=0;i<2;i++) {
        struct race_result *attempt=&race->attempts[i];
        attempt->cancel[0]=attempt->cancel[1]=-1;
        attempt->race=race; attempt->connection=*server;
        attempt->connection.tls=NULL; attempt->connection.quic=NULL; attempt->connection.fd=-1;
        attempt->index=i ? v6 : v4;
        attempt->query=query; attempt->query_size=size; attempt->deadline=deadline;
        attempt->result=-1;
    }
    for (unsigned i=0;i<2;i++) if (pipe(race->attempts[i].cancel)) goto done;
    if (pthread_create(&race->attempts[0].thread,&attributes,race_address,&race->attempts[0])) goto done;
    race->attempts[0].started=true;
    struct timespec wake;
    clock_gettime(CLOCK_REALTIME,&wake);
    wake.tv_nsec+=200000000;
    if (wake.tv_nsec>=1000000000) { wake.tv_nsec-=1000000000; wake.tv_sec++; }
    pthread_mutex_lock(&race->mutex);
    while (!race->attempts[0].done) {
        if (pthread_cond_timedwait(&race->changed,&race->mutex,&wake)==ETIMEDOUT) break;
    }
    if (race->attempts[0].done && address_replied(race->attempts[0].result)) winner=0;
    pthread_mutex_unlock(&race->mutex);
    if (winner==0) goto done;
    if (pthread_create(&race->attempts[1].thread,&attributes,race_address,&race->attempts[1])) goto done;
    race->attempts[1].started=true;
    pthread_mutex_lock(&race->mutex);
    for (;;) {
        for (unsigned i=0;i<2;i++)
            if (race->attempts[i].done && address_replied(race->attempts[i].result) &&
                (winner<0 || !race->attempts[i].result)) winner=(int)i;
        if (winner>=0 || (race->attempts[0].done && race->attempts[1].done)) break;
        if (dns_cancelled()) break;
        if (!timer.callback && cancellation_fd<0) {
            pthread_cond_wait(&race->changed,&race->mutex);
        } else {
            uint64_t wait=dns_wait_slice(dns_now_ms(),50);
            clock_gettime(CLOCK_REALTIME,&wake);
            wake.tv_nsec+=(long)wait*1000000L;
            if (wake.tv_nsec>=1000000000) { wake.tv_nsec-=1000000000; wake.tv_sec++; }
            pthread_cond_timedwait(&race->changed,&race->mutex,&wake);
        }
    }
    pthread_mutex_unlock(&race->mutex);
done:
    for (unsigned i=0;i<2;i++) {
        if ((int)i!=winner && race->attempts[i].cancel[1]>=0) {
            const uint8_t cancel=1;
            (void)write(race->attempts[i].cancel[1],&cancel,1);
        }
    }
    for (unsigned i=0;i<2;i++) {
        struct race_result *attempt=&race->attempts[i];
        if (attempt->started) pthread_join(attempt->thread,NULL);
        if (attempt->started && server->trace) {
            struct address_timing *t=next_timing(server);
            if (t) *t=attempt->timing;
        }
        if ((int)i==winner) {
            server->tls=attempt->connection.tls; server->fd=attempt->connection.fd;
            server->quic=attempt->connection.quic;
            server->isolation_mark=attempt->connection.isolation_mark;
            server->health.connect_ms=attempt->connection.health.connect_ms;
            server->health.http_version=attempt->connection.health.http_version;
            server->health.exchange_ms=attempt->connection.health.exchange_ms;
            memcpy(answer,attempt->answer,attempt->answer_size); *answer_size=attempt->answer_size;
            if (attempt->index) {
                char preferred[INET6_ADDRSTRLEN]; strcpy(preferred,server->addresses[attempt->index]);
                strcpy(server->addresses[attempt->index],server->addresses[0]); strcpy(server->addresses[0],preferred);
            }
        } else {
            if (winner<0 && attempt->connection.health.http_version)
                server->health.http_version=attempt->connection.health.http_version;
            server->health.certificate_error |= attempt->connection.health.certificate_error;
            const struct tls_failure *failure=&attempt->connection.health.tls_error;
            if (winner<0 && failure->stage && (!server->health.tls_error.stage || failure->verify))
                server->health.tls_error=*failure;
            upstream_disconnect(&attempt->connection);
        }
        if (attempt->cancel[0]>=0) close(attempt->cancel[0]);
        if (attempt->cancel[1]>=0) close(attempt->cancel[1]);
    }
    pthread_attr_destroy(&attributes);
    pthread_mutex_destroy(&race->mutex); pthread_cond_destroy(&race->changed);
    int result=winner>=0 ? race->attempts[winner].result : -1;
    free(race); return result;
}

/* Leave time for another IP if one remains. On the final address (or final
 * IPv4/IPv6 pair), TCP, TLS and the DNS reply share the caller's deadline. */
static uint64_t address_deadline(uint64_t deadline,size_t alternatives) {
    if (!alternatives) return deadline;
    uint64_t slice=dns_now_ms()+1500;
    return slice<deadline ? slice : deadline;
}

static int exchange_impl(struct upstream *s,const struct bootstrap_servers *bootstrap,
                      const char *cafile,const uint8_t *query,size_t length,
                      uint8_t answer[DNS_MAX_PACKET],size_t *answer_length,uint64_t deadline) {
    (void)cafile;
    uint64_t start=dns_now_ms();
    if (((s->tls || s->quic) && s->isolation_mark!=dns_isolation_mark(isolation_v6(s->addresses[0])) &&
         (s->isolation_mark || dns_public_address(s->addresses[0]))) ||
        (s->last_used && start-s->last_used>upstream_idle_ms(s,false))) upstream_disconnect(s);
    bool persistent=s->tls || s->quic;
    if (s->trace) s->trace->timeout_ms=deadline>start ? (unsigned)(deadline-start) : 0;
    int result=-1;
    s->health.connect_ms=s->health.exchange_ms=0;
    s->health.http_version=0;
    s->health.reused=false;
    s->health.certificate_error=false;
    s->health.tls_error=(struct tls_failure){0};
    s->health.timed_out=false;
    if (persistent) {
        struct address_timing *t=next_timing(s);
        begin_timing(t,s->addresses[0],start,deadline,true);
        if (s->protocol==DNS_DOQ || s->protocol==DNS_DOH3)
            result=quic_exchange(s,s->addresses[0],query,length,answer,answer_length,deadline);
        else if (s->protocol==DNS_DOT) result=dot_exchange(s,query,length,answer,answer_length,deadline);
        else result=doh_exchange(s,query,length,answer,answer_length,deadline);
        if (s->protocol==DNS_DOT || s->protocol==DNS_DOH)
            s->health.exchange_ms=(unsigned)(dns_now_ms()-start);
        if (t) {
            t->tls_ms=s->health.connect_ms;
            t->exchange_ms=s->health.exchange_ms;
        }
        if (result==UPSTREAM_STREAM_REJECTED || (!result && matching_response(query,length,answer,*answer_length))) {
            s->health.reused=s->health.connect_ms==0;
            goto done;
        }
        upstream_disconnect(s);
        result=-1;
    }
    if (dns_cancelled() || dns_now_ms()>=deadline || lookup_addresses(s,bootstrap,deadline) || dns_now_ms()>=deadline) goto done;
    size_t v4=SIZE_MAX,v6=SIZE_MAX;
    for (size_t i=0;i<s->address_count;i++) {
        if (strchr(s->addresses[i],':')) { if (v6==SIZE_MAX) v6=i; }
        else if (v4==SIZE_MAX) v4=i;
    }
    bool dual=v4!=SIZE_MAX && v6!=SIZE_MAX;
    size_t remaining=s->address_count;
    if (dual) {
        remaining-=2;
        uint64_t attempt=address_deadline(deadline,remaining);
        result=race_families(s,v4,v6,query,length,answer,answer_length,attempt);
        if (address_replied(result)) goto done;
        s->health.timed_out |= dns_now_ms()>=attempt;
    }
    for (size_t i=0;i<s->address_count && dns_now_ms()<deadline;i++) {
        if (dual && (i==v4 || i==v6)) continue;
        remaining--;
        uint64_t attempt=address_deadline(deadline,remaining);
        result=exchange_address(s,s->addresses[i],query,length,answer,answer_length,attempt,next_timing(s));
        /* Reuse and multi-address paths already get another connection. */
        if (result==UPSTREAM_PEER_CLOSED && !persistent && s->address_count==1 &&
            !dns_cancelled() && dns_now_ms()<attempt) {
            upstream_disconnect(s);
            result=exchange_address(s,s->addresses[i],query,length,answer,answer_length,attempt,next_timing(s));
        }
        if (result==UPSTREAM_STREAM_REJECTED || (!result && matching_response(query,length,answer,*answer_length))) {
            if (i) {
                char preferred[INET6_ADDRSTRLEN]; strcpy(preferred,s->addresses[i]);
                strcpy(s->addresses[i],s->addresses[0]); strcpy(s->addresses[0],preferred);
            }
            goto done;
        }
        s->health.timed_out |= dns_now_ms()>=attempt;
        upstream_disconnect(s); result=-1;
    }
done:
    s->last_used=dns_now_ms(); s->health.checked=time(NULL); s->health.checks++;
    s->health.failed=result!=0; s->health.latency_ms=s->last_used-start;
    s->health.connected=s->tls || s->quic;
    s->health.timed_out=result && result!=UPSTREAM_STREAM_REJECTED && (s->health.timed_out || s->last_used>=deadline) && !dns_cancelled();
    s->health.certificate_error=result && s->health.certificate_error;
    if (!result) s->health.tls_error=(struct tls_failure){0};
    if (s->health.timed_out) s->health.timeouts++;
    if (result) { s->health.failures++; s->health.last_failure=s->health.checked; }
    else s->health.last_success=s->health.checked;
    if (result==UPSTREAM_STREAM_REJECTED) return -1;
    return !result && dns_error_reply(query,answer) ? UPSTREAM_DNS_ERROR : result;
}

int upstream_exchange(struct upstream *s,const struct bootstrap_servers *bootstrap,
                      const char *cafile,const uint8_t *query,size_t length,
                      uint8_t answer[DNS_MAX_PACKET],size_t *answer_length,uint64_t deadline) {
    return exchange_impl(s,bootstrap,cafile,query,length,answer,answer_length,deadline);
}

bool upstream_recovery_probe(struct upstream *s,const struct bootstrap_servers *bootstrap,
                             uint8_t answer[DNS_MAX_PACKET],uint64_t deadline) {
    uint8_t q[512];
    size_t n=dns_make_question(q,"example.com",1,0),length=0;
    return n && !exchange_impl(s,bootstrap,NULL,q,n,answer,&length,deadline) &&
           length>=12 && !(answer[3]&15) && dns_u16(answer+6);
}
