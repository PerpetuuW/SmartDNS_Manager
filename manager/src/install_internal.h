/* SPDX-License-Identifier: MIT */
#ifndef SDM_INSTALL_INTERNAL_H
#define SDM_INSTALL_INTERNAL_H

#include "manager.h"
#include "priority.h"
#include <arpa/inet.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <syslog.h>
#include <unistd.h>
struct installation {
  struct manager m;
  bool keenetic;
  char bin[4096], panel[4096], owner_path[4096], package[4096];
  J *owner;
  int lockfd;
  bool lock_held;
};
#define WRT_LOCAL "127.0.0.1#5354"
#define WRT_RELOAD "/var/run/smartdns-dnsmasq-reload"
#define WRT_LOCK "/var/lock/smartdns-manager-install.lock"

#define WRT_OWNER_DIR "/etc/smartdns-manager-install"
#define WRT_PACKAGE "smartdns_dhcp"
#define WRT_ALIAS WRT_OWNER_DIR "/" WRT_PACKAGE
#define HOME_PROFILE "SmartDNSManager"
struct home_state {
  char engine[81], kind[81], assignment[81];
  bool exists, upstream, foreign, referenced, modified, intercept;
};

/* install_keenetic.c */
int ndm(struct installation *i,const char *command,struct buffer *out);
int capture_dns(struct installation *i);
int providers(struct installation *i, bool enable);
int registration_present(struct installation *i);
int encrypted_dns(struct installation *i, bool restore);
int home_clients(struct installation *i, bool remove);
int home_prepare(struct installation *i, const char *lan);
int home_route(struct installation *i, bool install);
int register_plain(struct installation *i, bool install);

/* install_openwrt.c */
int wrt_set_priority(struct installation *i,bool enabled);
int wrt_route(struct installation *i, bool active);

/* install_priority.c */
int priority_start(struct installation *i);
int priority_stop(struct installation *i);
int priority_remove(struct installation *i);
int priority_prepare(struct installation *i);
int priority_identity(struct installation *i);
bool priority_ready(void);
int finish_home_conversion(struct installation *i);
int undo_auto_priority(struct installation *i);
bool independent_dns(struct installation *i);
bool auto_priority_eligible(struct installation *i);
int enable_priority(struct installation *i, bool requested);
int set_priority_choice(struct installation *i, bool enabled);

/* install_upgrade.c */
void upgrade_path(const struct installation *i, const char *name,
                         char path[4352]);
int upgrade_rollback(struct installation *i, const char *journal);
int upgrade_installation(struct installation *i, const char *journal);

/* install_recovery.c */
int route_dns(struct installation *i, bool install);
unsigned recovery_probe(const char *address);
int plain_probe(const char *address);
bool resolver_answers(const char *endpoint);
void bootstrap_config(struct installation *i, struct buffer *conf);
int verify_original_dns(struct installation *i);
int restore_original_dns(struct installation *i, bool verify);
int recover_changed_files(struct installation *i);
int recover_install(struct installation *i);

/* install.c */
int run_command(struct installation *i, const char *path, const char *a,
                       const char *b, const char *c, struct buffer *out);
int remove_tree(const char *path);
int copy_file(struct installation *i, const char *rel,
                     const char *destination);
int validate_files(struct installation *i, bool installed);
int cleanup(struct installation *i);
bool owner_valid(struct installation *i);

#endif
