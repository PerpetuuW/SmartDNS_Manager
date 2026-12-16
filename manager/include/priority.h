/* SPDX-License-Identifier: MIT */
#ifndef SDM_PRIORITY_H
#define SDM_PRIORITY_H
#include "manager.h"
#include <string.h>
#define SDM_PRIORITY_INIT "/opt/etc/init.d/S55smartdns-priority"
#define SDM_PRIORITY_OWNER "/opt/var/lib/smartdns-manager-install/owner.json"
#define SDM_ISOLATION_ENABLED "/opt/etc/smartdns-manager/dns-isolation.enabled"
#define SDM_WRT_OWNER "/etc/smartdns-manager-install/owner.json"
#define SDM_WRT_STATE "/var/run/smartdns-dnsmasq.state"
#define SDM_WRT_ISOLATION "/etc/smartdns-manager/dns-isolation.enabled"
static inline const char *isolation_file(const struct manager *m) {
  if (!strcmp(m->platform,"OpenWrt") && !strcmp(m->dir,"/etc/smartdns-manager") &&
      !strcmp(m->init,"/etc/init.d/smartdns-dns")) return SDM_WRT_ISOLATION;
  if (!strcmp(m->platform,"Keenetic / Netcraze") && !strcmp(m->dir,"/opt/etc/smartdns-manager"))
    return SDM_ISOLATION_ENABLED;
  return NULL;
}
#define SDM_PRIORITY_PEM "/opt/var/lib/smartdns-manager-install/priority.pem"
#define SDM_PRIORITY_NAME "sdm-dot.home.arpa"
int m_ndm_command(struct manager *, const char *, struct buffer *);
#define SDM_PRIORITY_ENDPOINT "127.0.0.1:8853"
void m_priority_status(J *);
int m_priority_identity(char pin[45]);
int m_priority_preflight(struct manager *);
int m_priority_main(const char *);
#endif
