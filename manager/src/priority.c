/* SPDX-License-Identifier: MIT */
#include "priority.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/tcp.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/x509v3.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <syslog.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

#define DOT_PORT 8853
#define DOT_ROUTE "tls upstream 127.0.0.1 8853"
static volatile sig_atomic_t quitting;
static void terminate(int sig) { (void)sig; quitting = 1; }

static bool pin_valid(const char *s) {
  return strlen(s)==44 && s[43]=='=' && strspn(s,"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/")==43;
}
static int cert_pin(X509 *cert, char pin[45]) {
  unsigned char digest[EVP_MAX_MD_SIZE]; unsigned len=0;
  unsigned char *der=NULL;
  int size=i2d_X509_PUBKEY(X509_get_X509_PUBKEY(cert),&der);
  int ok=size>0 && EVP_Digest(der,(size_t)size,digest,&len,EVP_sha256(),NULL) && len==32 &&
         EVP_EncodeBlock((unsigned char *)pin,digest,(int)len)==44;
  OPENSSL_free(der);
  return ok ? 0 : -1;
}
static int add_san(X509 *cert) {
  X509_EXTENSION *san=X509V3_EXT_conf_nid(NULL,NULL,NID_subject_alt_name,
                                         "DNS:" SDM_PRIORITY_NAME ",IP:127.0.0.1");
  int ok=san && X509_add_ext(cert,san,-1);
  X509_EXTENSION_free(san);
  return ok;
}
int m_priority_identity(char pin[45]) {
  BIO *existing=BIO_new_file(SDM_PRIORITY_PEM,"r");
  if (existing) {
    X509 *cert=PEM_read_bio_X509(existing,NULL,NULL,NULL);
    EVP_PKEY *key=PEM_read_bio_PrivateKey(existing,NULL,NULL,NULL);
    int ok=key && cert && X509_check_private_key(cert,key) && !cert_pin(cert,pin);
    X509_free(cert); EVP_PKEY_free(key); BIO_free(existing);
    return ok ? 0 : -1;
  }
  if (access(SDM_PRIORITY_PEM,F_OK)==0 || errno!=ENOENT) return -1;
  EVP_PKEY *key=EVP_EC_gen("prime256v1");
  X509 *cert=X509_new();
  BIO *out=BIO_new(BIO_s_mem());
  unsigned char random[8]; uint64_t serial=0;
  if (RAND_bytes(random,sizeof(random))==1) memcpy(&serial,random,sizeof(serial));
  char *pem=NULL;
  int ok=key && cert && out && serial && X509_set_version(cert,2) &&
    ASN1_INTEGER_set_uint64(X509_get_serialNumber(cert),serial) &&
    X509_gmtime_adj(X509_getm_notBefore(cert),-86400L) &&
    X509_gmtime_adj(X509_getm_notAfter(cert),10L*365*86400) &&
    X509_NAME_add_entry_by_txt(X509_get_subject_name(cert),"CN",MBSTRING_ASC,
      (const unsigned char *)SDM_PRIORITY_NAME,-1,-1,0) &&
    X509_set_issuer_name(cert,X509_get_subject_name(cert)) && X509_set_pubkey(cert,key) &&
    add_san(cert) && X509_sign(cert,key,EVP_sha256())>0 && !cert_pin(cert,pin) &&
    PEM_write_bio_X509(out,cert) && PEM_write_bio_PrivateKey(out,key,NULL,NULL,0,NULL,NULL);
  long len=ok ? BIO_get_mem_data(out,&pem) : 0;
  int rc=len>0 ? m_write(SDM_PRIORITY_PEM,pem,(size_t)len) : -1;
  if (pem) OPENSSL_cleanse(pem,(size_t)len);
  BIO_free(out); X509_free(cert); EVP_PKEY_free(key);
  return rc;
}

/* Inspect the dns-proxy section only. Preserve conditional and personal DNS. */
struct routes { bool ours, occupied; };
static int routes(struct manager *m,const char *pin,struct routes *r) {
  struct buffer b={0}; bool section=false;
  memset(r,0,sizeof(*r));
  if (m_ndm_command(m,"show running-config",&b) || !b.data) {free(b.data);return -1;}
  char expected[160];snprintf(expected,sizeof(expected),DOT_ROUTE " sni " SDM_PRIORITY_NAME " spki %s",pin);
  char *next=NULL;
  for (char *s=strtok_r(b.data,"\r\n",&next);s;s=strtok_r(NULL,"\r\n",&next)) {
    if (!isspace((unsigned char)*s)) {section=!strcmp(s,"dns-proxy");continue;}
    if (!section) continue;
    while (isspace((unsigned char)*s)) s++;
    if (strcmp(s,expected)==0) r->ours=true;
    else if (!strncmp(s,DOT_ROUTE,sizeof(DOT_ROUTE)-1) &&
             (!s[sizeof(DOT_ROUTE)-1] || isspace((unsigned char)s[sizeof(DOT_ROUTE)-1]))) r->occupied=true;
  }
  free(b.data);return 0;
}
int m_priority_preflight(struct manager *m) {
  struct routes r;
  if (access("/usr/sbin/stubby",X_OK)) return m_error(m,"Нужен компонент Keenetic DNS-over-TLS");
  if (routes(m,"",&r)) return -1;
  if (r.occupied) return m_error(m,"Адрес локального DoT " SDM_PRIORITY_ENDPOINT " уже занят другой записью Keenetic");
  return 0;
}
/* The system resolver's generated table tells us which route is installed,
 * including withdrawals made by the watchdog. No ndmc call on dashboard polls. */
static const char *priority_route_state(FILE *conf) {
  char line[512], server[128], domain[256], label[128];
  bool ours=false, other=false;
  while (fgets(line,sizeof(line),conf)) {
    if (strncmp(line,"dns_server",10)) continue;
    int fields=sscanf(line,"dns_server = %127s %255s # %127s",server,domain,label);
    if (fields<2 || strcmp(domain,".")) continue;
    if (fields==3 && !strcmp(label,SDM_PRIORITY_ENDPOINT "@" SDM_PRIORITY_NAME))
      ours=true;
    else
      other=true;
  }
  if (ferror(conf)) return "unknown";
  if (ours) return other ? "mixed" : "active";
  return other ? "fallback" : "unknown";
}
void m_priority_status(J *out) {
  if (!access("/etc/openwrt_release",F_OK)) {
    size_t size=0;
    char *route=m_read(SDM_WRT_STATE,32,&size);
    m_text(out,"dot_priority",route && access("/var/run/smartdns-dnsmasq-reload",F_OK) ? route : "unknown");
    free(route);
    return;
  }
  char target[64];
  ssize_t n=readlink(SDM_PRIORITY_INIT,target,sizeof(target));
  const char *state="unknown";
  if (n<0 && errno==ENOENT) state="off";
  if (n==(ssize_t)strlen("S56smartdns-dns") && !memcmp(target,"S56smartdns-dns",(size_t)n)) {
    m_text(out,"dot_address",SDM_PRIORITY_ENDPOINT);
    FILE *conf=fopen("/var/ndnproxymain.conf","r");
    if (conf) {
      state=priority_route_state(conf);
      fclose(conf);
    }
  }
  m_text(out,"dot_priority",state);
}
static int set_route(struct manager *m,const char *pin,bool enabled) {
  if (!pin_valid(pin)) return -1;
  struct routes r;
  if (routes(m,pin,&r)) return -1;
  if (r.occupied) {
    if (!enabled && !r.ours) return 0;
    return m_error(m,"Адрес локального DoT " SDM_PRIORITY_ENDPOINT " занят другой записью Keenetic");
  }
  if (r.ours==enabled) return 0;
  char cmd[200];
  if (enabled) snprintf(cmd,sizeof(cmd),"dns-proxy " DOT_ROUTE " sni " SDM_PRIORITY_NAME " spki %s",pin);
  else snprintf(cmd,sizeof(cmd),"no dns-proxy " DOT_ROUTE);
  if (m_ndm_command(m,cmd,NULL) || routes(m,pin,&r) || r.ours!=enabled) return -1;
  syslog(LOG_NOTICE,"Приоритет SmartDNS: %s",enabled ? "локальный DoT включён" : "возвращён штатный DNS");
  return 0;
}

static struct sockaddr_in backend;
static SSL_CTX *server_ctx;
static atomic_uint sessions;
static void timeout_fd(int fd,int seconds) {
  struct timeval tv={seconds,0};
  setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof(tv));
  setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof(tv));
}
/* One owner for SSL and a bounded set of independent, nonblocking TCP exchanges.
 * DNS IDs travel unchanged. A partial length or body must never block other replies. */
#define DOT_WINDOW 8
struct dot_frame {
  uint8_t header[2], *data;
  size_t used, size;
};
struct dot_request {
  struct dot_frame query,reply;
  size_t sent;
  uint64_t deadline;
  int fd;
};

static int tls_retry(SSL *tls,int result) {
  switch (SSL_get_error(tls,result)) {
    case SSL_ERROR_WANT_READ: return POLLIN;
    case SSL_ERROR_WANT_WRITE: return POLLOUT;
    default: return -1;
  }
}

/* Return 0 for a full frame, a poll event for missing bytes, -1 on failure. */
static int dot_read(struct dot_frame *frame,int fd,SSL *tls) {
  for (;;) {
    uint8_t *buf=frame->data ? frame->data : frame->header;
    size_t left=(frame->data ? frame->size : 2)-frame->used;
    ssize_t n;
    if (tls) {
      ERR_clear_error();
      n=SSL_read(tls,buf+frame->used,(int)left);
      if (n<=0) return tls_retry(tls,(int)n);
    } else {
      n=read(fd,buf+frame->used,left);
      if (n<0 && errno==EINTR) continue;
      if (n<0 && (errno==EAGAIN || errno==EWOULDBLOCK)) return POLLIN;
      if (n<=0) return -1;
    }
    frame->used+=(size_t)n;
    if ((size_t)n<left) continue;
    if (frame->data) return 0;
    frame->size=2u+dns_u16(frame->header);
    if (frame->size<14 || !(frame->data=malloc(frame->size))) return -1;
    memcpy(frame->data,frame->header,2);
  }
}

static int dot_send(SSL *tls,int fd,const struct dot_frame *frame) {
  uint64_t deadline=dns_now_ms()+4000;
  for (;;) {
    ERR_clear_error();
    int n=SSL_write(tls,frame->data,(int)frame->size);
    if (n>0) return (size_t)n==frame->size ? 0 : -1;
    int event=tls_retry(tls,n);
    if (event<0 || dns_wait(fd,(short)event,deadline)) return -1;
  }
}

/* Limit a failed backend exchange to its own question. */
static void dot_servfail(struct dot_frame *frame) {
  struct dns_question q;
  uint8_t *p=frame->data+2;
  if (dns_question(p,frame->size-2,&q)) {
    frame->size=14;
    dns_put16(p+4,0);
  } else frame->size=2+q.end;
  dns_put16(frame->data,(uint16_t)(frame->size-2));
  dns_put16(p+2,0x8082|(dns_u16(p+2)&0x0110));
  memset(p+6,0,6);
}

static void dot_close(struct dot_request *r) {
  if (r->fd>=0) close(r->fd);
  free(r->query.data);
  free(r->reply.data);
  *r=(struct dot_request){.fd=-1};
}

static int dot_start(struct dot_request *r) {
  r->fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
  if (r->fd<0) return -1;
  r->deadline=dns_now_ms()+1500;
  if (connect(r->fd,(struct sockaddr *)&backend,sizeof(backend)) && errno!=EINPROGRESS) return -1;
  return 0;
}

static int dot_step(struct dot_request *r) {
  if (r->sent<r->query.size) {
    ssize_t n=write(r->fd,r->query.data+r->sent,r->query.size-r->sent);
    if (n<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK)) return POLLOUT;
    if (n<=0) return -1;
    r->sent+=(size_t)n;
    if (r->sent<r->query.size) return POLLOUT;
    r->deadline=dns_now_ms()+DNS_REQUEST_TIMEOUT_MS+1000;
  }
  int result=dot_read(&r->reply,r->fd,NULL);
  if (!result && (dns_u16(r->reply.data+2)!=dns_u16(r->query.data+2) || !(r->reply.data[4]&128)))
    return -1;
  return result;
}

static void dot_pipeline(SSL *tls,int fd) {
  struct dot_request requests[DOT_WINDOW]={0};
  struct dot_frame input={0};
  struct pollfd fds[DOT_WINDOW+1];
  for (int i=0;i<DOT_WINDOW;i++) requests[i].fd=-1;
  uint64_t idle=dns_now_ms()+35000;
  for (;;) {
    /* Drain decrypted records too, including data buffered while the window was full. */
    fds[DOT_WINDOW]=(struct pollfd){.fd=fd};
    bool retry=false;
    for (int i=0;i<DOT_WINDOW;i++) {
      struct dot_request *r=&requests[i];
      if (r->fd>=0) continue;
      int event=dot_read(&input,fd,tls);
      if (event<0) goto done;
      if (event) {
        fds[DOT_WINDOW].events=(short)event;
        break;
      }
      r->query=input;
      input=(struct dot_frame){0};
      idle=dns_now_ms()+35000;
      if (dot_start(r)) {
        dot_servfail(&r->query);
        if (dot_send(tls,fd,&r->query)) goto done;
        dot_close(r);
        retry=true;
        break;
      }
    }
    uint64_t until=idle,now=dns_now_ms();
    if (now>=idle) break;
    for (int i=0;i<DOT_WINDOW;i++) {
      struct dot_request *r=&requests[i];
      fds[i]=(struct pollfd){.fd=r->fd,.events=r->sent<r->query.size ? POLLOUT : POLLIN};
      if (r->fd>=0 && r->deadline<until) until=r->deadline;
    }
    int result=poll(fds,DOT_WINDOW+1,!retry && until>now ? (int)(until-now) : 0);
    if (result<0 && errno==EINTR) continue;
    if (result<0 || (fds[DOT_WINDOW].revents&(POLLERR|POLLHUP|POLLNVAL))) break;
    now=dns_now_ms();
    for (int i=0;i<DOT_WINDOW;i++) {
      struct dot_request *r=&requests[i];
      if (r->fd<0 || (!fds[i].revents && now<r->deadline)) continue;
      int state=now>=r->deadline ? -1 : dot_step(r);
      if (state>0) continue;
      if (state<0) dot_servfail(&r->query);
      if (dot_send(tls,fd,state<0 ? &r->query : &r->reply)) goto done;
      dot_close(r);
      idle=dns_now_ms()+35000;
    }
  }
done:
  free(input.data);
  for (int i=0;i<DOT_WINDOW;i++) dot_close(&requests[i]);
}

static void *session(void *arg) {
  int fd=(int)(intptr_t)arg;
  timeout_fd(fd,4);
  SSL *tls=SSL_new(server_ctx);
  if (tls && SSL_set_fd(tls,fd) && SSL_accept(tls)==1 && !fcntl(fd,F_SETFL,O_NONBLOCK))
    dot_pipeline(tls,fd);
  SSL_free(tls);close(fd);atomic_fetch_sub(&sessions,1);return NULL;
}
static int relay(const char *address) {
  char ip[INET_ADDRSTRLEN],extra;
  unsigned port;
  if (sscanf(address,"%15[0-9.]:%u%c",ip,&port,&extra)!=2 || port!=5354 ||
      inet_pton(AF_INET,ip,&backend.sin_addr)!=1) return -1;
  backend.sin_family=AF_INET;backend.sin_port=htons((uint16_t)port);
  server_ctx=SSL_CTX_new(TLS_server_method());
  if (!server_ctx || !SSL_CTX_set_min_proto_version(server_ctx,TLS1_2_VERSION) ||
      !SSL_CTX_use_certificate_file(server_ctx,SDM_PRIORITY_PEM,SSL_FILETYPE_PEM) ||
      !SSL_CTX_use_PrivateKey_file(server_ctx,SDM_PRIORITY_PEM,SSL_FILETYPE_PEM) ||
      !SSL_CTX_check_private_key(server_ctx)) return -1;
  int fd=socket(AF_INET,SOCK_STREAM|SOCK_CLOEXEC,0),one=1;
  struct sockaddr_in addr={.sin_family=AF_INET,.sin_port=htons(DOT_PORT),.sin_addr={htonl(INADDR_LOOPBACK)}};
  if (fd<0 || setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one)) ||
      bind(fd,(struct sockaddr *)&addr,sizeof(addr)) || listen(fd,12)) return -1;
  pthread_attr_t attr;pthread_attr_init(&attr);pthread_attr_setdetachstate(&attr,PTHREAD_CREATE_DETACHED);
  pthread_attr_setstacksize(&attr,256*1024);
  for (;;) {
    int c=accept(fd,NULL,NULL);
    if (c<0) {if (errno==EINTR) continue;return -1;}
    if (atomic_load(&sessions)>=12) {close(c);continue;}
    /* Send small consecutive replies without waiting for a delayed ACK. */
    setsockopt(c,IPPROTO_TCP,TCP_NODELAY,&one,sizeof(one));
    pthread_t tid;atomic_fetch_add(&sessions,1);
    if (pthread_create(&tid,&attr,session,(void *)(intptr_t)c)) {atomic_fetch_sub(&sessions,1);close(c);}
  }
}

/* Mixed-case wire questions keep a previous SmartDNS cache entry from masking
 * an external failure. The DNS name and the upstream's own cache stay valid. */
static bool probe(const char *domain) {
  char name[64]; unsigned char bits[sizeof(name)];
  if (strlen(domain)>=sizeof(name) || RAND_bytes(bits,sizeof(bits))!=1) return false;
  strcpy(name,domain);
  for (size_t i=0;name[i];i++) if (bits[i]&1) name[i]=(char)toupper((unsigned char)name[i]);
  struct upstream upstream;
  if (upstream_init(&upstream,"tls://" SDM_PRIORITY_ENDPOINT)) return false;
  uint8_t q[512],*a=malloc(DNS_MAX_PACKET);
  size_t n=dns_make_question(q,name,1,(uint16_t)dns_now_ms()),len=0;
  bool ok=a && n && !upstream_exchange(&upstream,NULL,NULL,q,n,a,&len,dns_now_ms()+3200) && m_recovery_answer(a,len);
  upstream_free(&upstream);free(a);return ok;
}
static pid_t spawn_relay(const char *address) {
  pid_t parent=getpid(),pid=fork();
  if (!pid) {
    signal(SIGTERM,SIG_DFL);
    if (prctl(PR_SET_PDEATHSIG,SIGTERM) || getppid()!=parent) _exit(1);
    _exit(relay(address) ? 1 : 0);
  }
  return pid;
}
int m_priority_main(const char *mode) {
  J *owner=m_json_file(SDM_PRIORITY_OWNER);
  const char *pin=m_str(owner,"priority_pin"),*address=m_str(owner,"target");
  if (!m_bool(owner,"priority") || !pin_valid(pin)) {json_object_put(owner);return 1;}
  struct manager *m=calloc(1,sizeof(*m));
  if (!m) {json_object_put(owner);return 1;}
  int lock=open("/tmp/smartdns-priority.lock",O_CREAT|O_RDWR|O_CLOEXEC|O_NOFOLLOW,0600);
  int result=1;
  openlog("smartdns-priority",LOG_PID,LOG_DAEMON);
  if (lock<0 || flock(lock,LOCK_EX|LOCK_NB)) {result=75;goto done;}
  if (!strcmp(mode,"priority-release")) {result=set_route(m,pin,false)!=0;goto done;}
  signal(SIGPIPE,SIG_IGN);signal(SIGTERM,terminate);signal(SIGINT,terminate);
  if (set_route(m,pin,false) || transport_init(SDM_PRIORITY_PEM)) goto done;
  pid_t child=-1;unsigned good=0,bad=0;bool active=false;
  uint64_t reconcile=0;
  while (!quitting) {
    if (child>0 && waitpid(child,NULL,WNOHANG)==child) child=-1;
    if (child<=0) child=spawn_relay(address);
    bool ok=child>0 && (probe("www.iana.org") || probe("example.com"));
    good=ok ? (good<2 ? good+1 : 2) : 0;
    bad=ok ? 0 : (bad<2 ? bad+1 : 2);
    bool desired=good>=2 ? true : bad>=2 ? false : active;
    if (desired!=active || dns_now_ms()>=reconcile) {
      if (!set_route(m,pin,desired)) {active=desired;reconcile=dns_now_ms()+60000;}
    }
    unsigned delay=active && ok ? 15 : 3;
    while (delay-- && !quitting) sleep(1);
  }
  result=set_route(m,pin,false)!=0;
  if (child>0) {kill(child,SIGTERM);waitpid(child,NULL,0);}
  transport_cleanup();
done:
  if (lock>=0) close(lock);
  if (result && *m->error) syslog(LOG_WARNING,"%s",m->error);
  closelog();
  free(m);json_object_put(owner);return result;
}
