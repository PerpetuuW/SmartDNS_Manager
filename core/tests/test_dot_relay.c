/* SPDX-License-Identifier: MIT */
#include <assert.h>
#include "priority.h"
static char test_path[128];
#undef SDM_PRIORITY_PEM
#define SDM_PRIORITY_PEM test_path
#include "../../manager/src/priority.c"

static size_t question(uint8_t *p,uint16_t id,uint16_t type) {
  const char *name=type==12 ? "1.2.0.192.in-addr.arpa" : "fast.example";
  size_t n=dns_make_question(p+2,name,type,id);
  assert(n);
  dns_put16(p,(uint16_t)n);
  return n+2;
}

static int receive_query(int listener,uint8_t *q) {
  struct pollfd p={listener,POLLIN,0};
  assert(poll(&p,1,2000)==1 && "a pending PTR blocked the next query");
  int fd=accept(listener,NULL,NULL);
  assert(fd>=0);
  timeout_fd(fd,2);
  assert(recv(fd,q,2,MSG_WAITALL)==2);
  int n=dns_u16(q);
  assert(n>=12 && n<=512 && recv(fd,q+2,n,MSG_WAITALL)==n);
  return fd;
}

static void answer(int fd,uint8_t *q,unsigned code) {
  dns_put16(q+4,(uint16_t)(0x8180|code));
  int size=dns_u16(q)+2;
  assert(write(fd,q,(size_t)size)==size);
  close(fd);
}

static void expect(SSL *tls,unsigned id,unsigned type,unsigned code) {
  uint8_t bytes[514];
  int used=0,need=2;
  while (used<need) {
    int n=SSL_read(tls,bytes+used,need-used);
    assert(n>0);
    used+=n;
    if (used==2) need=2+dns_u16(bytes);
    assert(need>=2 && need<=(int)sizeof(bytes));
  }
  struct dns_question q;
  assert(!dns_question(bytes+2,(size_t)used-2,&q));
  assert(dns_u16(bytes+2)==id && q.type==type && (bytes[4]&128) && (bytes[5]&15)==code);
}

int main(int argc,char **argv) {
  signal(SIGPIPE,SIG_IGN);
  char dir[]="/tmp/sdm-dot-XXXXXX",pin[45];
  if (argc==2 && !strcmp(argv[1],"--loopback")) {
    strcpy(test_path,"test.pem");
    assert(!m_priority_identity(pin));
    return relay("127.0.0.1:5354");
  }
  assert(mkdtemp(dir));
  snprintf(test_path,sizeof(test_path),"%s/test.pem",dir);
  assert(!m_priority_identity(pin));
  server_ctx=SSL_CTX_new(TLS_server_method());
  SSL_CTX *client=SSL_CTX_new(TLS_client_method());
  assert(server_ctx && client && SSL_CTX_use_certificate_file(server_ctx,test_path,SSL_FILETYPE_PEM)==1 &&
         SSL_CTX_use_PrivateKey_file(server_ctx,test_path,SSL_FILETYPE_PEM)==1 &&
         SSL_CTX_load_verify_locations(client,test_path,NULL)==1);
  SSL_CTX_set_verify(client,SSL_VERIFY_PEER,NULL);
  assert(!unlink(test_path) && !rmdir(dir));
  int listener=socket(AF_INET,SOCK_STREAM,0),pair[2];
  backend=(struct sockaddr_in){.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
  socklen_t len=sizeof(backend);
  assert(listener>=0 && !bind(listener,(struct sockaddr *)&backend,len) &&
         !getsockname(listener,(struct sockaddr *)&backend,&len) && !listen(listener,16));
  assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
  timeout_fd(pair[0],3);
  pthread_t thread;
  atomic_store(&sessions,1);
  assert(!pthread_create(&thread,NULL,session,(void *)(intptr_t)pair[1]));
  SSL *tls=SSL_new(client);
  assert(tls && SSL_set_fd(tls,pair[0]) && SSL_set1_host(tls,SDM_PRIORITY_NAME) && SSL_connect(tls)==1);

  uint8_t batch[1542],ptr[514],a[514],aaaa[514];
  int size=(int)question(batch,101,12);
  assert(SSL_write(tls,batch,size)==size);
  int slow=receive_query(listener,ptr);
  assert(dns_u16(ptr+2)==101);
  /* Hold the PTR indefinitely. Pack two questions and part of the next length in one record. */
  size=(int)question(batch,102,1);
  size+=(int)question(batch+size,103,28);
  int tail=(int)question(batch+size,104,1);
  assert(SSL_write(tls,batch,size+1)==size+1);
  int first=receive_query(listener,a),second=receive_query(listener,aaaa);
  assert(dns_u16(a+2)==102 && dns_u16(aaaa+2)==103);
  answer(second,aaaa,0);
  expect(tls,103,28,0);
  answer(first,a,0);
  expect(tls,102,1,0);
  answer(slow,ptr,2);
  expect(tls,101,12,2);
  assert(SSL_write(tls,batch+size+1,tail-1)==tail-1);
  close(receive_query(listener,a));
  expect(tls,104,1,2);
  size=(int)question(batch,105,1);
  assert(SSL_write(tls,batch,size)==size);
  first=receive_query(listener,a);
  answer(first,a,0);
  expect(tls,105,1,0);

  /* Full window, one stalled PTR and two more frames still buffered in TLS. */
  uint8_t burst[514*(DOT_WINDOW+2)],queries[DOT_WINDOW][514];
  int pending[DOT_WINDOW];
  size=0;
  for (int i=0;i<DOT_WINDOW+2;i++) size+=(int)question(burst+size,(uint16_t)(200+i),i ? 1 : 12);
  uint64_t start=dns_now_ms();
  assert(SSL_write(tls,burst,size)==size);
  for (int i=0;i<DOT_WINDOW;i++) {
    pending[i]=receive_query(listener,queries[i]);
    assert(dns_u16(queries[i]+2)==200+i);
  }
  struct pollfd ready={listener,POLLIN,0};
  assert(poll(&ready,1,50)==0);
  /* Even an incomplete backend response must not stall unrelated results. */
  assert(write(pending[0],queries[0],1)==1);
  for (int i=DOT_WINDOW-1;i>0;i--) {
    answer(pending[i],queries[i],0);
    expect(tls,200+i,1,0);
  }
  for (int i=0;i<2;i++) {
    first=receive_query(listener,a);
    answer(first,a,0);
    expect(tls,200+DOT_WINDOW+i,1,0);
  }
  unsigned fast=(unsigned)(dns_now_ms()-start);
  assert(fast<2000);
  timeout_fd(pair[0],12);
  expect(tls,200,12,2);
  unsigned stalled=(unsigned)(dns_now_ms()-start);
  printf("DoT: %d fast replies in %u ms, incomplete PTR timed out in %u ms\n",DOT_WINDOW+1,fast,stalled);
  assert(stalled>=DNS_REQUEST_TIMEOUT_MS && stalled<12000);
  close(pending[0]);
  timeout_fd(pair[0],3);

  /* A disconnected client must not keep an outstanding backend socket alive. */
  size=(int)question(batch,106,12);
  assert(SSL_write(tls,batch,size)==size);
  slow=receive_query(listener,ptr);
  SSL_free(tls);
  close(pair[0]);
  assert(read(slow,ptr,1)==0);
  close(slow);
  assert(!pthread_join(thread,NULL) && !atomic_load(&sessions));
  close(listener);
  SSL_CTX_free(client);
  SSL_CTX_free(server_ctx);
  puts("DoT: fast replies precede stalled PTR, backend errors and disconnects isolated.");
  return 0;
}
