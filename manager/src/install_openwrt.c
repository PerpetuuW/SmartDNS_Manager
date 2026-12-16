/* SPDX-License-Identifier: MIT */
#include "install_internal.h"
#include <signal.h>

/* libuci reads /tmp/.uci even with a private -t directory. Give our
 * transaction a different package name, so it only sees its own deltas.
 * libuci locks the original file and commits to the symlink's real target. */
static bool wrt_config_link(void) {
  const char target[]="/etc/config/dhcp";
  if (!symlink(target,WRT_ALIAS)) return true;
  char buf[sizeof(target)];
  ssize_t n=readlink(WRT_ALIAS,buf,sizeof(buf));
  return n==(ssize_t)(sizeof(target)-1) && !memcmp(buf,target,(size_t)n);
}

static int wrt_uci(const char *dir, const char *action, const char *arg,
                   struct buffer *out) {
  char *args[] = {"/sbin/uci", "-q", "-c", WRT_OWNER_DIR, "-t", (char *)dir,
                  (char *)action, (char *)arg, NULL};
  return m_exec(args[0], args, out, 10);
}

static int wrt_set(const char *dir, const char *action, const char *key, const char *value) {
  char arg[1024];
  int n = snprintf(arg,sizeof(arg),WRT_PACKAGE ".@dnsmasq[0].%s%s%s",key,value ? "=" : "",value ? value : "");
  return n < 0 || (size_t)n >= sizeof(arg) || wrt_uci(dir,action,arg,NULL);
}

static bool wrt_stock_allowed(const char *path,bool fallback);

int wrt_route(struct installation *i, bool active) {
  bool shared=active && m_bool(i->owner,"wrt_shared") && wrt_stock_allowed(i->m.conf,false);
  bool exclusive=active && !shared;
  char dir[] = "/tmp/smartdns-uci.XXXXXX";
  if (!wrt_config_link() || !mkdtemp(dir))
    return m_error(&i->m,"Конфигурация DHCP занята или недоступна");
  int result = -1;
  struct buffer section={0}, servers={0}, mode={0}, changes={0};
  if (wrt_uci(dir,"get",WRT_PACKAGE ".@dnsmasq[0]",&section) ||
      !section.data || strcspn(section.data,"\r\n")!=7 || strncmp(section.data,"dnsmasq",7)) goto done;
  /* Missing options are valid for a stock dnsmasq section. */
  wrt_uci(dir,"get",WRT_PACKAGE ".@dnsmasq[0].server",&servers);
  wrt_uci(dir,"get",WRT_PACKAGE ".@dnsmasq[0].noresolv",&mode);
  J *before = m_get(i->owner,"servers");
  if (!before || !json_object_is_type(before,json_type_array)) goto done;
  J *current=json_object_new_array();
  char *save=NULL;
  for (char *s=strtok_r(servers.data ? servers.data : "", " \t\r\n",&save); s; s=strtok_r(NULL," \t\r\n",&save))
    json_object_array_add(current,json_object_new_string(s));
  bool failed=false;
  for (size_t n=0; n<json_object_array_length(before) && !failed; ++n) {
    const char *s=json_object_get_string(json_object_array_get_idx(before,n));
    if (!s || !strcmp(s,WRT_LOCAL)) continue;
    if (m_contains(current,s)==exclusive)
      failed=wrt_set(dir,exclusive ? "del_list" : "add_list","server",s);
  }
  if (!failed && m_contains(current,WRT_LOCAL)!=active)
    failed=wrt_set(dir,active ? "add_list" : "del_list","server",WRT_LOCAL);
  json_object_put(current);
  if (mode.data) mode.data[strcspn(mode.data,"\r\n")]=0;
  const char *wanted=exclusive ? "1" : m_str(i->owner,"noresolv");
  if (!failed && strcmp(mode.data ? mode.data : "",wanted))
    failed=wrt_set(dir,*wanted ? "set" : "delete","noresolv",*wanted ? wanted : NULL);
  if (failed || wrt_uci(dir,"changes",WRT_PACKAGE,&changes)) goto done;
  if (changes.size) {
    if (m_write(WRT_RELOAD,"1",1) || wrt_uci(dir,"commit",WRT_PACKAGE,NULL)) goto done;
  }
  /* A failed reload is retried even when the committed values already match. */
  if (!access(WRT_RELOAD,F_OK)) {
    if (run_command(i,"/etc/init.d/dnsmasq","reload",NULL,NULL,NULL)) goto done;
    unlink(WRT_RELOAD);
  }
  const char *route=exclusive ? "active" : shared ? "mixed" : "fallback";
  if (m_write(SDM_WRT_STATE,route,strlen(route))) unlink(SDM_WRT_STATE);
  result=0;
done:
  free(section.data); free(servers.data); free(mode.data); free(changes.data);
  char delta[128];
  snprintf(delta,sizeof(delta),"%s/" WRT_PACKAGE,dir);
  unlink(delta); rmdir(dir);
  return result ? m_error(&i->m,"Не удалось переключить DNS в dnsmasq") : 0;
}
/* The snapshot writer appends its marker as the last line. Read only the
 * tail, even for large HOSTS, and require the current snapshot on UDP and TCP. */
static bool wrt_engine_alive(uint8_t *wire) {
  FILE *f=fopen("/etc/smartdns-manager/active.hosts","r");
  if (!f) return false;
  char tail[512], name[DNS_MAX_NAME]={0};
  if (fseek(f,-(long)(sizeof(tail)-1),SEEK_END)) rewind(f);
  size_t end=fread(tail,1,sizeof(tail)-1,f);
  fclose(f);
  tail[end]=0;
  while (end && (tail[end-1]=='\n' || tail[end-1]=='\r')) tail[--end]=0;
  const char *line=strrchr(tail,'\n');
  line=line ? line+1 : tail;
  if (strncmp(line,"1.0.0.1 ",8) || strlen(line+8)>=sizeof(name) ||
      !dns_service_marker(line+8)) return false;
  strcpy(name,line+8);
  for (int tcp=0; tcp<=1; ++tcp) {
    size_t n=0;
    if (m_dns("127.0.0.1:5354",name,1,tcp!=0,wire,&n) || n<16 ||
        (dns_u16(wire+2)&15) || dns_u16(wire+6)!=1 ||
        memcmp(wire+n-4,"\1\0\0\1",4)) return false;
  }
  return true;
}

/* Also used when procd has stopped the engine and IPC is gone. Require
 * an explicit installed profile. Never infer consent from an empty file. */
static bool wrt_stock_allowed(const char *path,bool fallback) {
  FILE *f=fopen(path,"r");
  if (!f) return false;
  bool normal=false, gateway=false, consent=false, valid=true;
  char line[4096], key[64], value[64];
  while (fgets(line,sizeof(line),f)) {
    if (!strchr(line,'\n') && !feof(f)) { valid=false; break; }
    int n=sscanf(line,"%63s %63s",key,value);
    if (n<1 || key[0]=='#') continue;
    if (n!=2) { valid=false; break; }
    if (!strcmp(key,"dns_profile")) {
      normal=!strcmp(value,"normal");
      gateway=!strcmp(value,"gateway");
    } else if (!strcmp(key,"gateway_fallback"))
      consent=!strcmp(value,"true") || !strcmp(value,"1");
  }
  valid=valid && !ferror(f);
  fclose(f);
  return valid && (normal || (fallback && gateway && consent));
}

/* The installer lock serializes this transaction with the watchdog. Keep
 * stock DNS in place during an outage until the watchdog confirms recovery. */
int wrt_set_priority(struct installation *i,bool enabled) {
  if (!owner_valid(i) || !m_bool(i->owner,"committed"))
    return m_error(&i->m,"Не найдена установка OpenWrt");
  if (!enabled && !wrt_stock_allowed(i->m.conf,false))
    return m_error(&i->m,"Совместный режим доступен только для обычного DNS");
  bool old=m_bool(i->owner,"wrt_shared");
  size_t size=0;
  char *state=m_read(SDM_WRT_STATE,32,&size);
  bool fallback=state && !strcmp(state,"fallback");
  bool known=fallback || (state && (!strcmp(state,"active") || !strcmp(state,"mixed")));
  free(state);
  if (!known) {
    uint8_t *wire=malloc(DNS_MAX_PACKET);
    bool alive=wire && wrt_engine_alive(wire);
    free(wire);
    if (!alive) return m_error(&i->m,"Дождитесь запуска DNS-службы и повторите переключение");
  }
  m_flag(i->owner,"wrt_shared",!enabled);
  if ((fallback || !wrt_route(i,true)) && !m_json_save(i->owner_path,i->owner)) return 0;
  m_flag(i->owner,"wrt_shared",old);
  if (!fallback && wrt_route(i,true)) return m_error(&i->m,"Не подтверждён откат dnsmasq");
  return m_error(&i->m,"Не удалось сохранить режим dnsmasq");
}

struct wrt_watch { int previous; unsigned consecutive; };

static int wrt_target(struct wrt_watch *watch,bool allowed,bool local,J *report) {
  int target=-1;
  if (!allowed || (report && !m_bool(report,"stock_allowed"))) {
    watch->consecutive=0;
    return 1; /* Revoke bypass immediately, even while on stock DNS. */
  }
  if (!local) target=0;
  else if (report) {
    const char *state=m_str(report,"state");
    if (!strcmp(state,"up")) target=1;
    if (!strcmp(state,"down")) target=0;
  }
  if (target!=watch->previous || target<0) watch->consecutive=0;
  watch->previous=target;
  if (target<0) return -1;
  if (watch->consecutive<3) ++watch->consecutive;
  return watch->consecutive>=(target ? 3U : 2U) ? target : -1;
}

static int wrt_switch(struct installation *i, bool active) {
  /* A manual service stop may race the final watchdog probe. Wait for that
   * transition, but never block on a running installer. */
  int guard=open("/var/lock/smartdns-openwrt-route.lock",O_RDWR|O_CREAT|O_CLOEXEC,0600);
  if (guard<0) return -1;
  if (flock(guard,LOCK_EX)) { close(guard); return -1; }
  int fd=open(WRT_LOCK,O_RDWR|O_CREAT|O_CLOEXEC,0600);
  if (fd<0) { close(guard); return -1; }
  int result=-1;
  if (!flock(fd,LOCK_EX|LOCK_NB)) {
    i->owner=m_json_file(SDM_WRT_OWNER);
    if (owner_valid(i) && m_bool(i->owner,"committed") &&
        (active || wrt_stock_allowed(i->m.conf,true)))
      result=wrt_route(i,active);
    json_object_put(i->owner);
    i->owner=NULL;
  }
  close(fd);
  close(guard);
  return result;
}

int m_openwrt_guard(bool release) {
  if (access("/etc/openwrt_release",F_OK)) return 1;
  struct installation *i=calloc(1,sizeof(*i));
  if (!i) return 1;
  strcpy(i->m.conf,"/etc/smartdns.conf");
  if (release) {
    int r=wrt_switch(i,!wrt_stock_allowed(i->m.conf,true));
    free(i);
    return r!=0;
  }
  uint8_t *wire=malloc(DNS_MAX_PACKET);
  if (!wire) { free(i); return 1; }
  signal(SIGPIPE,SIG_IGN);
  int applied=-1;
  bool previous_allowed=false;
  struct wrt_watch watch={0};
  for (;;) {
    bool allowed=wrt_stock_allowed(i->m.conf,true);
    bool local=allowed && wrt_engine_alive(wire);
    J *report=local ? m_ipc(&i->m,"GET","/watchdog",NULL) : NULL;
    int target=wrt_target(&watch,allowed,local,report);
    json_object_put(report);
    if (target>=0 && (applied!=target || previous_allowed!=allowed || !access(WRT_RELOAD,F_OK)) &&
        !wrt_switch(i,target)) {
      if (applied>=0 || !target)
        syslog(LOG_NOTICE,"SmartDNS: dnsmasq использует %s",target ? "SmartDNS" :
               local ? "штатный DNS (внешние DNS недоступны)" : "штатный DNS (движок недоступен)");
      previous_allowed=allowed;
      applied=target;
    }
    sleep(5);
  }
}
