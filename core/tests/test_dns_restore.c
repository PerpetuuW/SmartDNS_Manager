/* SPDX-License-Identifier: MIT */
#include "manager.h"
#include <assert.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <stdio.h>
#include <string.h>

static J *field(J *o,const char *name) { J *v=NULL;assert(json_object_object_get_ex(o,name,&v));return v; }
int main(void) {
  struct sockaddr_in lan4={.sin_family=AF_INET};inet_pton(AF_INET,"192.0.2.1",&lan4.sin_addr);
  struct sockaddr_in6 ula={.sin6_family=AF_INET6},local={.sin6_family=AF_INET6},wan={.sin6_family=AF_INET6};
  inet_pton(AF_INET6,"fd00:1::10",&ula.sin6_addr);inet_pton(AF_INET6,"fe80::1234",&local.sin6_addr);inet_pton(AF_INET6,"fe80::5678",&wan.sin6_addr);
  struct ifaddrs interfaces[4]={0};
  for(unsigned n=0;n<4;n++){interfaces[n].ifa_name=n==3?"wan0":"br0";interfaces[n].ifa_next=n<3?&interfaces[n+1]:NULL;}
  interfaces[0].ifa_addr=(struct sockaddr *)&lan4;interfaces[1].ifa_addr=(struct sockaddr *)&ula;
  interfaces[2].ifa_addr=(struct sockaddr *)&local;interfaces[3].ifa_addr=(struct sockaddr *)&wan;
  J *endpoints=m_recovery_endpoints("192.0.2.1:5354",interfaces);
  J *moved=m_recovery_endpoints("192.0.2.99:5354",interfaces);
  assert(json_object_array_length(moved)==2 && !strstr(json_object_to_json_string(moved),"192.0.2.99"));
  json_object_put(moved);
  assert(json_object_array_length(endpoints)==5);
  assert(!strcmp(json_object_get_string(json_object_array_get_idx(endpoints,0)),"[fe80::1234%br0]:53"));
  assert(!strcmp(json_object_get_string(json_object_array_get_idx(endpoints,1)),"[fd00:1::10]:53"));
  assert(!strstr(json_object_to_json_string(endpoints),"5678"));json_object_put(endpoints);
  const char *config="system\n    password SECRET_DO_NOT_SAVE\n"
    "ip name-server 8.8.8.8\n"
    "dns-proxy\n    https upstream https://1.1.1.1/dns-query dnsm on ISP\n"
    "    filter profile Work\n        https upstream https://private.example/query\n"
    "        tls upstream 9.9.9.9 sni private.example\n"
    "    tls upstream 8.8.8.8 853 sni dns.google spki ABC on ISP domain corp.test\n"
    "interface ISP\n    authentication password OTHER_SECRET\n";
  J *s=m_keenetic_dns_snapshot(config);assert(s);
  assert(json_object_array_length(field(s,"https"))==1);
  assert(json_object_array_length(field(s,"tls"))==1);
  assert(json_object_array_length(field(s,"ip_name_servers"))==1);
  assert(!strstr(json_object_to_json_string(s),"SECRET"));
  assert(strstr(json_object_get_string(json_object_array_get_idx(field(s,"tls"),0)),"853 sni dns.google spki ABC on ISP domain corp.test"));
  assert(json_object_array_length(field(s,"proxy_config"))==5);
  json_object_put(s);
  s=m_keenetic_dns_snapshot("dns-proxy https upstream https://dns.example/path dnsm\n");
  assert(json_object_array_length(field(s,"https"))==1);json_object_put(s);

  uint8_t wire[512]={0};size_t n=dns_make_question(wire,"example.com",1,123);
  dns_put16(wire+2,0x8180);
  assert(!m_recovery_answer(wire,n)); /* NOERROR without records */
  dns_put16(wire+2,0x8183);assert(!m_recovery_answer(wire,n));
  dns_put16(wire+2,0x8180);dns_put16(wire+6,1);
  uint8_t rr[]={0xc0,0x0c,0,1,0,1,0,0,0,60,0,4,1,1,1,1};
  memcpy(wire+n,rr,sizeof(rr));n+=sizeof(rr);
  assert(m_recovery_answer(wire,n));
  dns_put16(wire+2,0x8380);assert(!m_recovery_answer(wire,n)); /* truncated */
  dns_put16(wire+2,0x8182);assert(!m_recovery_answer(wire,n)); /* SERVFAIL */
  dns_put16(wire+2,0x8180);assert(!m_recovery_answer(wire,n-1));
  puts("DNS rollback: complete encrypted options, profile isolation, secret exclusion and real-record validation passed");
  return 0;
}
