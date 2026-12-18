/* SPDX-License-Identifier: MIT */
#include "../src/http3.h"
#include <assert.h>
#include <openssl/rand.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <stdio.h>
#include <unistd.h>

/* Fault injection in the two transport translation units, only in this test executable. The two initial
 * 8-byte CIDs precede ngtcp2's map seed in the pinned library. */
static unsigned fail_at,calls;
int fixture_rand_bytes(unsigned char *out,int size) {
    if (size==8 && ++calls==fail_at) return 0;
    return RAND_bytes(out,size);
}
int main(void) {
    assert(!transport_init(NULL));
    nghttp3_conn *http=NULL;
    fail_at=1;
    assert(http3_init(&http,NULL)!=0 && !http && calls==1);
    fail_at=0;
    assert(!http3_init(&http,NULL) && http);
    nghttp3_conn_del(http);

    int fd=socket(AF_INET,SOCK_DGRAM,0);
    struct sockaddr_in addr={.sin_family=AF_INET,.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    socklen_t len=sizeof(addr);
    assert(fd>=0 && !bind(fd,(struct sockaddr *)&addr,len));
    assert(!getsockname(fd,(struct sockaddr *)&addr,&len));
    char url[64];
    snprintf(url,sizeof(url),"quic://127.0.0.1:%u",ntohs(addr.sin_port));
    struct upstream s;
    assert(!upstream_init(&s,url));
    uint8_t q[512],answer[DNS_MAX_PACKET],packet[1500];
    size_t n=dns_make_question(q,"example.org",1,1),answer_size=0;
    calls=0;
    fail_at=3;
    assert(n && quic_exchange(&s,"127.0.0.1",q,n,answer,&answer_size,dns_now_ms()+150)<0);
    assert(calls>=fail_at && !s.quic && recv(fd,packet,sizeof(packet),MSG_DONTWAIT)<0);
    calls=fail_at=0;
    assert(quic_exchange(&s,"127.0.0.1",q,n,answer,&answer_size,dns_now_ms()+150)<0);
    assert(recv(fd,packet,sizeof(packet),MSG_DONTWAIT)>0);
    upstream_free(&s);
    close(fd);
    transport_cleanup();
    return 0;
}
