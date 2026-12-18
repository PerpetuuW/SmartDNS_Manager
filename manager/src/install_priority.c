/* SPDX-License-Identifier: MIT */
#include "install_internal.h"

static bool priority_link(void) {
  char dst[160];
  ssize_t n=readlink(SDM_PRIORITY_INIT,dst,sizeof(dst)-1);
  if (n<0) return false;
  dst[n]=0;
  return !strcmp(dst,"S56smartdns-dns");
}
int priority_start(struct installation *i) {
  if (!priority_link() && symlink("S56smartdns-dns",SDM_PRIORITY_INIT))
    return m_error(&i->m,"Не удалось создать службу приоритета");
  return run_command(i,SDM_PRIORITY_INIT,"start",NULL,NULL,NULL);
}
int priority_stop(struct installation *i) {
  if (priority_link() && run_command(i,SDM_PRIORITY_INIT,"stop",NULL,NULL,NULL)) return -1;
  return run_command(i,i->bin,"priority-release",NULL,NULL,NULL);
}
int priority_remove(struct installation *i) {
  if (priority_stop(i)) return -1;
  if (priority_link() && unlink(SDM_PRIORITY_INIT)) return -1;
  /* Discard an owned runtime entry if a separate router settings save persisted it. */
  return ndm(i,"system configuration save",NULL);
}
/* Keep the old ownership record until the previous route is detached.
 * A retry after interruption can repeat the detach operation safely. */
int priority_prepare(struct installation *i) {
  struct stat st;
  if (!lstat(SDM_PRIORITY_INIT,&st) || errno!=ENOENT)
    return m_error(&i->m,"Место службы приоритета занято");
  int fd=socket(AF_INET,SOCK_STREAM,0);
  struct sockaddr_in local={.sin_family=AF_INET,.sin_port=htons(8853),
                            .sin_addr={htonl(INADDR_LOOPBACK)}};
  int one=1;
  bool busy=fd<0 || setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,&one,sizeof(one)) ||
            bind(fd,(struct sockaddr *)&local,sizeof(local)) || listen(fd,1);
  if (fd>=0) close(fd);
  if (busy) return m_error(&i->m,"Порт локального DoT 127.0.0.1:8853 занят");
  return m_priority_preflight(&i->m);
}
int priority_identity(struct installation *i) {
  char pin[45];
  if (m_priority_identity(pin)) return m_error(&i->m,"Не удалось подготовить сертификат локального DoT");
  m_text(i->owner,"priority_pin",pin);
  return 0;
}
bool priority_ready(void) {
  for (unsigned attempt=0;attempt<30;attempt++) {
    J *status=json_object_new_object();
    if (!status) return false;
    m_priority_status(status);
    const char *route=m_str(status,"dot_priority");
    bool active=!strcmp(route,"active") || !strcmp(route,"mixed");
    json_object_put(status);
    if (active) return true;
    sleep(1);
  }
  return false;
}
int finish_home_conversion(struct installation *i) {
  if (home_route(i,false)) return -1;
  m_flag(i->owner,"home_profile",false);
  m_flag(i->owner,"registration_only",false);
  json_object_object_del(i->owner,"priority_home_detach_pending");
  return m_json_save(i->owner_path,i->owner);
}
/* Journal ownership before changing routing. Save the plain registration
 * change before the watchdog creates its runtime-only DoT entry. */
int undo_auto_priority(struct installation *i) {
  if (!m_bool(i->owner,"home_profile") && register_plain(i,true)) {
    /* Keep a working resolver. Leave the journal pending until registration succeeds. */
    if (independent_dns(i)) priority_remove(i);
    return -1;
  }
  if (priority_remove(i)) return -1;
  json_object_object_del(i->owner,"auto_priority_pending");
  if (m_bool(i->owner,"priority_restore_off")) m_flag(i->owner,"priority",false);
  else json_object_object_del(i->owner,"priority");
  json_object_object_del(i->owner,"priority_restore_off");
  json_object_object_del(i->owner,"priority_pin");
  m_flag(i->owner,"registration_only",true);
  return m_json_save(i->owner_path,i->owner);
}
static bool probe_reserve_table(struct installation *i, FILE *f) {
  char line[512],address[160],domain[256],label[128];
  struct ifaddrs *interfaces=NULL;
  getifaddrs(&interfaces);
  J *system=m_recovery_endpoints(m_str(i->owner,"target"),interfaces);
  if (interfaces) freeifaddrs(interfaces);
  bool ok=false;
  uint64_t deadline=dns_now_ms()+10000;
  while (!ok && dns_now_ms()<deadline && fgets(line,sizeof(line),f)) {
    int fields=sscanf(line," dns_server = %159s %255s # %127s",address,domain,label);
    if (fields<2 || strcmp(domain,".") || !strcmp(address,m_str(i->owner,"target")) ||
        !strcmp(address,SDM_PRIORITY_ENDPOINT) ||
        (fields==3 && !strcmp(label,SDM_PRIORITY_ENDPOINT "@" SDM_PRIORITY_NAME))) continue;
    char endpoint[192];
    const char *colon=strchr(address,':');
    if (!colon) snprintf(endpoint,sizeof(endpoint),"%s:53",address);
    else if (*address!='[' && strchr(colon+1,':')) snprintf(endpoint,sizeof(endpoint),"[%s]:53",address);
    else snprintf(endpoint,sizeof(endpoint),"%s",address);
    if (!m_contains(system,endpoint)) ok=!plain_probe(endpoint);
  }
  json_object_put(system);
  return ok;
}
bool independent_dns(struct installation *i) {
  FILE *f=fopen("/var/ndnproxymain.conf","r");
  if (!f) return false;
  bool ok=probe_reserve_table(i,f);
  fclose(f);
  return ok;
}
bool auto_priority_eligible(struct installation *i) {
  return i->keenetic && !m_get(i->owner,"priority") &&
         m_bool(i->owner,"registration_only") && !m_bool(i->owner,"home_profile");
}
int enable_priority(struct installation *i, bool requested) {
  const char *reason=NULL;
  bool home=m_bool(i->owner,"home_profile");
  for (unsigned attempt=0;attempt<2;attempt++) {
    if (attempt) sleep(2);
    if (priority_prepare(i)) reason=i->m.error;
    else if (!home && registration_present(i)!=1) reason="нет действующей регистрации SmartDNS";
    else if (!independent_dns(i)) reason="не подтверждён независимый резервный DNS";
    else { reason=NULL; break; }
  }
  if (!reason && priority_identity(i)) reason=i->m.error;
  if (reason) {
    if (requested) {
      if (reason != i->m.error) m_error(&i->m,"%s",reason);
      return -1;
    }
    syslog(LOG_NOTICE,"Приоритет SmartDNS пропущен: %s",reason);
    fprintf(stderr,"Приоритет SmartDNS пропущен: %s. Сохранён прежний DNS.\n",
            reason);
    return 0;
  }
  if (m_get(i->owner,"priority")) m_flag(i->owner,"priority_restore_off",true);
  m_flag(i->owner,"priority",true);
  m_flag(i->owner,"auto_priority_pending",true);
  if (m_json_save(i->owner_path,i->owner)) return -1;
  if ((home || !register_plain(i,false)) && !priority_start(i) && priority_ready()) {
    J *finished=m_copy(i->owner);
    if (finished) {
      if (home) m_flag(finished,"priority_home_detach_pending",true);
      else m_flag(finished,"registration_only",false);
      json_object_object_del(finished,"auto_priority_pending");
      json_object_object_del(finished,"priority_restore_off");
      int commit=m_json_save(i->owner_path,finished);
      if (!commit) {
        json_object_put(i->owner);
        i->owner=finished;
        if (home && finish_home_conversion(i)) return -1;
        puts("Приоритет SmartDNS включён через локальный DoT.");
        return 0;
      }
      json_object_put(finished);
    }
  }
  if (undo_auto_priority(i)) return m_error(&i->m,"Не завершено восстановление DNS после перехода на DoT");
  if (requested) return m_error(&i->m,"Локальный DoT не подтверждён. Восстановлен обычный DNS.");
  fputs("Локальный DoT не подтверждён. Сохранён прежний DNS.\n",stderr);
  return 0;
}
int set_priority_choice(struct installation *i, bool enabled) {
  if (!owner_valid(i) || !m_bool(i->owner,"committed"))
    return m_error(&i->m,"Не найдена завершённая установка SmartDNS Manager");
  if (m_bool(i->owner,"auto_priority_pending") && undo_auto_priority(i)) return -1;
  if (m_bool(i->owner,"home_profile") ||
      (!m_bool(i->owner,"priority") && !m_bool(i->owner,"registration_only")))
    return m_error(&i->m,"Для переключения нужен обычный системный профиль с сохранённым штатным DNS");
  if (enabled == m_bool(i->owner,"priority")) {
    if (m_get(i->owner,"priority")) return 0;
    m_flag(i->owner,"priority",false);
    return m_json_save(i->owner_path,i->owner);
  }
  if (enabled) return enable_priority(i,true);
  /* Restore the plain registration before removing the managed DoT. */
  m_flag(i->owner,"priority_restore_off",true);
  m_flag(i->owner,"auto_priority_pending",true);
  if (m_json_save(i->owner_path,i->owner)) return -1;
  return undo_auto_priority(i);
}
