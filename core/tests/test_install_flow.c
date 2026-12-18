/* SPDX-License-Identifier: MIT */
/* Exercise installer logic with local temporary files and mocked router operations. */
#define m_exec_env fake_exec_env
#define m_exec fake_exec
#define m_dns fake_dns
#define access fake_access
#define getifaddrs fake_getifaddrs
#define freeifaddrs fake_freeifaddrs
#include "../../manager/src/install_keenetic.c"
#include "../../manager/src/install_openwrt.c"
#include "../../manager/src/install_priority.c"
#include "../../manager/src/install_upgrade.c"
#include "../../manager/src/install_recovery.c"
#include "../../manager/src/install.c"
#include "../../manager/src/priority.c"
#undef m_exec
#undef m_exec_env
#undef m_dns
#undef access
#undef getifaddrs
#undef freeifaddrs
#include <assert.h>

/* A failed cleanup must not start a service or reach verification. */
int m_service(struct manager *m,const char *op) { (void)m;(void)op;abort(); }
int m_verify(struct manager *m,const char *op) { (void)m;(void)op;abort(); }
static bool block_cleanup;
static unsigned cleanup_calls;
static bool alive=true,registered=false,https_on=true,tls_on=true;
static bool require_stopped=false,empty_answer=false;
static bool example_unavailable=false;
static bool registration_only=false;
static const char *profile_config=NULL;
static bool client_fixture=false, client_bound=false, fail_save=false;
static unsigned client_writes=0, client_saves=0;
static unsigned transports=2,queries=0,starts=0,stops=0;
int fake_getifaddrs(struct ifaddrs **out) { *out=NULL;return 0; }
void fake_freeifaddrs(struct ifaddrs *out) { (void)out; }
int fake_access(const char *path,int mode) { (void)path;(void)mode;return 0; }
int fake_exec(const char *path,char *const args[],struct buffer *out,unsigned seconds) {
  (void)seconds;
  if(!strcmp(path,"test-dns")) {
    if(!strcmp(args[1],"isolation-off") || !strcmp(args[1],"isolation")) {
      if(!strcmp(args[1],"isolation-off")) assert(!args[2]);
      else assert(args[2] && !strcmp(args[2],"off") && !args[3]);
      cleanup_calls++;
      return block_cleanup ? -1 : 0;
    }
    if(!strcmp(args[1],"stop")){alive=false;stops++;}
    if(!strcmp(args[1],"start")){alive=true;starts++;}
    return 0;
  }
  const char *cmd=args[2];assert(cmd);
  if (client_fixture) {
    if (!strcmp(cmd,"show running-config")) {
      char data[1024];
      snprintf(data,sizeof(data),"dns-proxy\n    filter engine public\n"
          "    filter assign interface profile Home SmartDNSManager\n"
          "    filter profile SmartDNSManager dns53 upstream 192.0.2.1:5354\n"
          "    filter assign host preset 00:aa:bb:cc:dd:03 safe\n%s!\n",
          client_bound ? "    filter assign host profile 00:aa:bb:cc:dd:02 SmartDNSManager\n" : "");
      return m_buffer(out,data,strlen(data));
    }
    if (!strcmp(cmd,"show ip hotspot")) {
      const char *clients="host:\n mac: 00:aa:bb:cc:dd:02\n interface:\n id: Bridge0\n active: yes\n registered: yes\n"
          "host:\n mac: 00:aa:bb:cc:dd:03\n interface:\n id: Bridge0\n active: yes\n registered: yes\n";
      return m_buffer(out,clients,strlen(clients));
    }
    if (!strcmp(cmd,"system configuration save")) { client_saves++; return fail_save ? -1 : 0; }
    if (!strcmp(cmd,"dns-proxy filter assign host profile 00:aa:bb:cc:dd:02 SmartDNSManager")) {
      assert(!client_bound); client_bound=true; client_writes++; return 0;
    }
    if (!strcmp(cmd,"no dns-proxy filter assign host profile 00:aa:bb:cc:dd:02")) {
      assert(client_bound); client_bound=false; client_writes++; return 0;
    }
    assert(0);
  }
  if(profile_config && !strcmp(cmd,"show running-config"))
    return m_buffer(out,profile_config,strlen(profile_config));
  if(registration_only)
    assert(!strcmp(cmd,"show ip name-server") ||
           !strcmp(cmd,"system configuration save") ||
           !strcmp(cmd,"ip name-server 192.0.2.1:5354") ||
           !strcmp(cmd,"no ip name-server 192.0.2.1:5354"));
  if(!strcmp(cmd,"show running-config")) {
    const char *config="dns-proxy\n    https upstream https://1.1.1.1/dns-query dnsm\n    tls upstream 8.8.8.8 853 sni dns.google spki ABC\n";
    return m_buffer(out,config,strlen(config));
  }
  if(!strcmp(cmd,"show ip name-server")) {
    const char *config=registered?"server:\n address: 192.0.2.1\n port: 5354\n service: Dns::Manager\n":"server:\n address: 8.8.8.8\n global: 0\n service: Dns::Manager\n";
    return m_buffer(out,config,strlen(config));
  }
  if(!strcmp(cmd,"no dns-proxy https upstream"))https_on=false;
  if(!strcmp(cmd,"no dns-proxy tls upstream"))tls_on=false;
  if(!strcmp(cmd,"dns-proxy https upstream https://1.1.1.1/dns-query dnsm"))https_on=true;
  if(!strcmp(cmd,"dns-proxy tls upstream 8.8.8.8 853 sni dns.google spki ABC"))tls_on=true;
  if(!strcmp(cmd,"no ip name-server 192.0.2.1:5354"))registered=false;
  if(!strcmp(cmd,"ip name-server 192.0.2.1:5354"))registered=true;
  return 0;
}
static bool isolated_ndm;
int fake_exec_env(const char *path, char *const args[], char *const env[], struct buffer *out, unsigned seconds) {
  assert(!strcmp(path,"/bin/ndmc") && env);
  for (size_t i = 0; env[i]; i++) {
    assert(strncmp(env[i], "LD_LIBRARY_PATH=", 16) && strncmp(env[i], "LD_PRELOAD=", 11));
    if (!strcmp(env[i], "SDM_TEST_NDM=keep")) isolated_ndm = true;
  }
  return fake_exec(path,args,out,seconds);
}
int fake_dns(const char *address,const char *domain,uint16_t type,bool tcp,uint8_t *answer,size_t *size) {
  (void)address;(void)type;queries++;
  if(require_stopped)assert(!alive && !registered && https_on && tls_on);
  if(example_unavailable && !strcmp(domain,"example.com"))return -1;
  if(!(transports&(tcp?2U:1U)))return -1;
  *size=dns_make_question(answer,domain,1,123);dns_put16(answer+2,0x8180);
  /* This resolver answers real public domains, but omits SOA on NXDOMAIN. */
  if(strcmp(domain,"example.com") && strcmp(domain,"github.com")) {
    dns_put16(answer+2,0x8183);
    return 0;
  }
  if(!empty_answer) {
    uint8_t rr[]={0xc0,0x0c,0,1,0,1,0,0,0,60,0,4,1,1,1,1};
    dns_put16(answer+6,1);memcpy(answer+*size,rr,sizeof(rr));*size+=sizeof(rr);
  }
  return 0;
}
static void test_wrt_watch(void) {
  char path[]="/tmp/sdm-watch-XXXXXX";
  int fd=mkstemp(path);
  assert(fd>=0);
  assert(!wrt_stock_allowed(path,true));
  assert(dprintf(fd,"dns_profile gateway\ngateway_fallback false\n")>0);
  assert(!wrt_stock_allowed(path,true));
  assert(!ftruncate(fd,0) && !lseek(fd,0,SEEK_SET));
  assert(dprintf(fd,"dns_profile gateway\ngateway_fallback true\n")>0);
  assert(wrt_stock_allowed(path,true));
  assert(!wrt_stock_allowed(path,false));
  assert(!ftruncate(fd,0) && !lseek(fd,0,SEEK_SET));
  assert(dprintf(fd,"dns_profile normal\n")>0);
  assert(wrt_stock_allowed(path,false));
  close(fd);
  unlink(path);
  assert(!wrt_stock_allowed(path,true));

  struct wrt_watch w={0};
  J *report=json_object_new_object();
  m_flag(report,"stock_allowed",true);
  m_text(report,"state","down");
  assert(wrt_target(&w,true,true,report)==-1);
  assert(wrt_target(&w,true,true,NULL)==-1);
  assert(wrt_target(&w,true,true,report)==-1);
  assert(wrt_target(&w,true,true,report)==0);
  m_text(report,"state","up");
  assert(wrt_target(&w,true,true,report)==-1);
  assert(wrt_target(&w,true,true,report)==-1);
  assert(wrt_target(&w,true,true,report)==1);
  assert(wrt_target(&w,true,false,NULL)==-1);
  assert(wrt_target(&w,true,false,NULL)==0);
  assert(wrt_target(&w,false,false,NULL)==1);
  m_flag(report,"stock_allowed",false);
  m_text(report,"state","down");
  assert(wrt_target(&w,true,true,report)==1);
  json_object_put(report);
}

int main(void) {
  test_wrt_watch();
  for (int k=0;k<2;k++) {
    struct installation fixture={0};
    fixture.keenetic=k!=0;
    strcpy(fixture.m.init,"test-dns");
    block_cleanup=true;
    assert(finish_uninstall(&fixture)!=0);
    assert(stops==0);
    assert(activate_services(&fixture,NULL,false,false,false)!=0);
    assert(strstr(fixture.m.error,"очистку правил изоляции"));
    block_cleanup=false;
    assert(!clear_isolation(&fixture));
  }
  assert(cleanup_calls==6);
  const char *files[] = {"/opt/sbin/smartdns-manager", "/opt/etc/init.d/smartdns-dns"};
  const char *package_files[] = {"bin/smartdns-manager", "services/smartdns-dns"};
  J *installed = json_object_new_object(), *manifest = json_object_new_object();
  for (size_t n = 0; n < 2; ++n) {
    m_text(installed, files[n], "original");
    m_text(manifest, package_files[n], "original");
  }
  assert(upgrade_files_match(installed, manifest, files, package_files, 2));
  m_text(manifest, package_files[0], "rebuilt");
  assert(!upgrade_files_match(installed, manifest, files, package_files, 2));
  json_object_put(installed);
  json_object_put(manifest);

  assert(recovery_probe("8.8.8.8:53")==2);assert(queries==2);
  transports=1;assert(recovery_probe("8.8.8.8:53")==1);
  empty_answer=true;assert(!recovery_probe("8.8.8.8:53"));empty_answer=false;
  struct installation i={0};i.keenetic=true;i.owner=json_object_new_object();
  J *checks=json_object_new_object(),*entry=json_object_new_object();m_flag(entry,"tcp",true);
  m_add(checks,"8.8.8.8:53",entry);m_add(i.owner,"recovery_transports",checks);
  char dir[]="/tmp/sdm-defaults-XXXXXX";
  assert(mkdtemp(dir));
  snprintf(i.m.conf,sizeof(i.m.conf),"%s/dns.conf",dir);
  unsetenv("SDM_INITIAL_UPSTREAM");
  assert(!initial_config(&i));
  char *defaults=m_read(i.m.conf,16384,NULL);
  assert(defaults && strstr(defaults,"\nupstream quic://dns.quad9.net\nfallback tls://one.one.one.one\n"
                            "fallback tls://dns.google\nfallback https://dns.google/dns-query\nfallback quic://p0.freedns.controld.com\n"));
  unsigned reserve_count=0;
  for (char *p=defaults;(p=strstr(p,"\nfallback "));p++) reserve_count++;
  assert(reserve_count==9);
  free(defaults);
  assert(!setenv("SDM_INITIAL_UPSTREAM","tls://custom.test",1));
  assert(!initial_config(&i));
  char *custom=m_read(i.m.conf,16384,NULL);
  assert(custom && strstr(custom,"\nupstream tls://custom.test\n") && !strstr(custom,"\nfallback "));
  free(custom);
  unsetenv("SDM_INITIAL_UPSTREAM");
  assert(!unlink(i.m.conf) && !rmdir(dir));
  i.m.conf[0]=0;
  struct buffer bootstrap={0};bootstrap_config(&i,&bootstrap);
  assert(!strncmp(bootstrap.data,"bootstrap 8.8.8.8:53\n",21));free(bootstrap.data);
  snprintf(i.m.init,sizeof(i.m.init),"test-dns");m_text(i.owner,"target","192.0.2.1:5354");
  assert(!setenv("LD_LIBRARY_PATH","/opt/lib",1) && !setenv("LD_PRELOAD","/opt/lib/fixture.so",1));
  assert(!setenv("SDM_TEST_NDM","keep",1));
  assert(!capture_dns(&i) && isolated_ndm);
  assert(!strcmp(getenv("LD_LIBRARY_PATH"),"/opt/lib") && !strcmp(getenv("LD_PRELOAD"),"/opt/lib/fixture.so"));
  unsetenv("LD_LIBRARY_PATH");
  unsetenv("LD_PRELOAD");
  assert(json_object_array_length(m_get(i.owner,"manuals"))==0);
  transports=2;example_unavailable=true;assert(!verify_original_dns(&i));example_unavailable=false;
  assert(!verify_original_dns(&i));
  assert(!route_dns(&i,true));assert(registered && !https_on && !tls_on);
  require_stopped=true;assert(!restore_original_dns(&i,true));
  assert(!alive && !registered && https_on && tls_on && stops==1 && starts==0);
  require_stopped=false;alive=true;assert(!route_dns(&i,true));
  transports=0;require_stopped=true;assert(restore_original_dns(&i,true));
  assert(alive && registered && !https_on && !tls_on && starts==1);
  assert(m_get(i.owner,"original_dns"));
  assert(!route_dns(&i,false));
  assert(!registered && https_on && tls_on);
  registration_only=true;
  m_flag(i.owner,"registration_only",true);
  assert(!route_dns(&i,true));
  assert(registered && https_on && tls_on);
  unsigned before_removal=queries;
  assert(!restore_original_dns(&i,false));
  assert(!registered && !alive && https_on && tls_on && queries==before_removal);
  profile_config="dns-proxy\n    filter engine public\n"
      "    filter profile SmartDNSManager dns53 upstream 192.0.2.1:5354\n"
      "    filter profile SmartDNSManager intercept no enable\n"
      "    filter assign interface profile Home SmartDNSManager\n"
      "    filter assign host profile 00:01:02:03:04:05 Other\n!\n";
  struct home_state hs;
  assert(!home_state(&i,&hs) && hs.exists && hs.upstream && !hs.modified &&
         !hs.intercept && hs.foreign && !hs.referenced && !strcmp(hs.assignment,HOME_PROFILE));
  profile_config="dns-proxy\n    filter assign interface preset Bridge0 quad9-security\n"
      "    filter assign interface profile Guest SmartDNSManager\n!\n";
  assert(!home_state(&i,&hs) && hs.referenced && !strcmp(hs.kind,"preset") &&
         !strcmp(hs.assignment,"quad9-security"));
  J *hosts=json_object_new_object();
  char snapshot[]=" host: \n mac: 00:AA:BB:CC:DD:02\n interface: \n id: Bridge0\n registered: yes\n active: yes\n"
      " host: \n mac: 00:aa:bb:cc:dd:03\n interface:\n id: Bridge1\n registered: yes\n active: yes\n"
      " host:\n mac: 00:aa:bb:cc:dd:04\n interface:\n id: Bridge0\n registered: no\n active: yes\n"
      " host:\n mac: 00:aa:bb:cc:dd:05\n interface:\n id: Bridge0\n registered: yes\n active: no\n";
  active_home_hosts(snapshot,hosts);
  assert(json_object_object_length(hosts)==1 && m_bool(hosts,"00:aa:bb:cc:dd:02"));
  m_add(i.owner,"home_clients",hosts);
  profile_config="dns-proxy\n    filter assign host profile 00:AA:BB:CC:DD:02 SmartDNSManager\n"
      "    filter assign host preset 00:aa:bb:cc:dd:03 safe\n!\n";
  J *bindings=json_object_new_object();
  assert(!read_home(&i,&hs,bindings) && !hs.referenced && hs.foreign);
  assert(m_bool(bindings,"00:aa:bb:cc:dd:02") && m_get(bindings,"00:aa:bb:cc:dd:03") &&
         !m_bool(bindings,"00:aa:bb:cc:dd:03"));
  json_object_put(bindings);
  profile_config="dns-proxy\n    filter assign host profile 00:aa:bb:cc:dd:04 SmartDNSManager\n!\n";
  assert(!home_state(&i,&hs) && hs.referenced);
  char journal[]="/tmp/sdm-home-test-XXXXXX";
  int journal_fd=mkstemp(journal); assert(journal_fd>=0); close(journal_fd);
  snprintf(i.owner_path,sizeof(i.owner_path),"%s",journal);
  json_object_object_del(i.owner,"home_clients");
  client_fixture=true;
  fail_save=true;
  assert(home_clients(&i,false) && client_bound && client_writes==1 && client_saves==1);
  json_object_put(i.owner); i.owner=m_json_file(journal);
  assert(m_bool(i.owner,"home_clients_save_pending"));
  fail_save=false;
  assert(!home_clients(&i,false) && client_saves==2 && !m_bool(i.owner,"home_clients_save_pending"));
  assert(!home_clients(&i,false) && client_writes==1 && client_saves==2);
  assert(!home_clients(&i,true) && !client_bound && client_writes==2);
  assert(!home_clients(&i,true) && client_writes==2);
  client_fixture=false; unlink(journal);
  FILE *table=tmpfile();
  assert(table);
  fputs("dns_server = 192.0.2.1:53 example.com\n",table);
  rewind(table);
  assert(!strcmp(priority_route_state(table),"unknown"));
  fputs("dns_server = 127.0.0.1:40500 . # " SDM_PRIORITY_ENDPOINT "@" SDM_PRIORITY_NAME "\n",table);
  rewind(table);
  assert(!strcmp(priority_route_state(table),"active"));
  fputs("dns_server = 192.0.2.2:53 .\n",table);
  rewind(table);
  assert(!strcmp(priority_route_state(table),"mixed"));
  fclose(table);
  table=tmpfile(); assert(table);
  fputs("dns_server = 192.0.2.2:53 .\n",table);
  rewind(table);
  assert(!strcmp(priority_route_state(table),"fallback"));
  fclose(table);
  const char *pin="AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
  struct routes found;
  profile_config="dns-proxy\n    " DOT_ROUTE " sni " SDM_PRIORITY_NAME
      " spki AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n!\n";
  assert(!routes(&i.m,pin,&found) && found.ours && !found.occupied);
  assert(!set_route(&i.m,pin,true));
  profile_config="dns-proxy\n    " DOT_ROUTE " sni other.example spki foreign\n!\n";
  assert(!routes(&i.m,pin,&found) && !found.ours && found.occupied);
  assert(m_priority_preflight(&i.m));
  assert(set_route(&i.m,pin,true) && !set_route(&i.m,pin,false));
  profile_config="dns-proxy\n    tls upstream 1.1.1.1 853 sni one.one.one.one\n!\n";
  assert(!m_priority_preflight(&i.m));
  profile_config="dns-proxy\n    https upstream https://resolver.example/dns-query dnsm\n"
      "    tls upstream 1.1.1.1 853 sni one.one.one.one\n    " DOT_ROUTE " sni " SDM_PRIORITY_NAME
      " spki AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n!\n";
  assert(!set_route(&i.m,pin,true)); /* keep our working route alongside both user servers */
  profile_config="dns-proxy\n    filter engine public\n!\n";
  assert(!m_priority_preflight(&i.m));
  profile_config=NULL;
  json_object_put(i.owner);
  i.owner=json_object_new_object();
  m_text(i.owner,"product","SmartDNS Manager");
  m_text(i.owner,"layout","c11-clean-v1");
  m_text(i.owner,"platform","keenetic");
  m_text(i.owner,"target","192.0.2.1:5354");
  m_flag(i.owner,"registration_only",true);
  assert(set_priority_choice(&i,true)<0); /* incomplete installation */
  FILE *reserves=tmpfile();
  assert(reserves);
  fputs("dns_server = 192.0.2.1:5354 .\n"
        "dns_server = 192.0.2.1 .\n"
        "dns_server = 127.0.0.1:53 .\n"
        "dns_server = ::1 .\n"
        "dns_server = 127.0.0.1:40100 . # " SDM_PRIORITY_ENDPOINT "@" SDM_PRIORITY_NAME "\n"
        "dns_server = 192.0.2.3:53 internal.test\n",reserves);
  rewind(reserves);
  unsigned before=queries;
  assert(!probe_reserve_table(&i,reserves) && before==queries);
  fputs("dns_server = 192.0.2.4:53 .\n",reserves);
  rewind(reserves);
  transports=3;
  assert(probe_reserve_table(&i,reserves) && queries>before);
  fclose(reserves);
  m_flag(i.owner,"committed",true);
  assert(auto_priority_eligible(&i));
  snprintf(i.owner_path,sizeof(i.owner_path),"/tmp/sdm-choice-XXXXXX");
  int fd=mkstemp(i.owner_path);
  assert(fd>=0);
  close(fd);
  assert(!set_priority_choice(&i,false));
  json_object_put(i.owner);
  i.owner=m_json_file(i.owner_path);
  assert(m_get(i.owner,"priority") && !m_bool(i.owner,"priority"));
  assert(!auto_priority_eligible(&i) && !set_priority_choice(&i,false));
  m_flag(i.owner,"home_profile",true);
  assert(set_priority_choice(&i,true)<0);
  unlink(i.owner_path);
  json_object_put(i.owner);
  puts("Installer recovery preserves DNS settings, verifies failed-install recovery and skips probes on uninstall.");
  return 0;
}
