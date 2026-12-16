/* SPDX-License-Identifier: MIT */
#include "install_internal.h"

/* Keep the original owner record and executables until the new services pass verification. */
void upgrade_path(const struct installation *i, const char *name,
                         char path[4352]) {
  size_t dir = (size_t)(strrchr(i->owner_path, '/') - i->owner_path);
  snprintf(path, 4352, "%.*s/upgrade/%s", (int)dir, i->owner_path, name);
}
static int upgrade_copy(const char *from, const char *to, bool executable) {
  size_t size;
  char *data = m_read(from, 24 << 20, &size);
  if (!data)
    return -1;
  int r = m_write(to, data, size);
  free(data);
  return r || (executable && chmod(to, 0755)) ? -1 : 0;
}
static int upgrade_finish(struct installation *i, const char *journal) {
  /* Removing the journal marks commit, or completion of rollback. */
  if (unlink(journal))
    return -1;
  char path[4352];
  upgrade_path(i, "", path);
  if (remove_tree(path))
    fprintf(stderr, "SmartDNS Manager: резервные файлы обновления остались в %s\n", path);
  return 0;
}
static int upgrade_stop(struct installation *i) {
  if (m_bool(i->owner,"priority") && priority_stop(i)) return -1;
  if (run_command(i, i->panel, "stop", NULL, NULL, NULL))
    return -1;
  return run_command(i, i->m.init, "stop", NULL, NULL, NULL);
}
static int upgrade_start(struct installation *i) {
  return run_command(i, i->m.init, "start", NULL, NULL, NULL) ||
         (m_bool(i->owner,"priority") && priority_start(i)) ||
         run_command(i, i->panel, "start", NULL, NULL, NULL);
}
int upgrade_rollback(struct installation *i, const char *journal) {
  const char *files[] = {i->bin, i->m.init, i->panel};
  const char *names[] = {"binary", "dns-service", "panel-service"};
  if (upgrade_stop(i))
    return -1;
  for (size_t n = 0; n < 3; ++n) {
    char path[4352];
    upgrade_path(i, names[n], path);
    if (upgrade_copy(path, files[n], true))
      return -1;
  }
  if (upgrade_copy(journal, i->owner_path, false) || upgrade_start(i))
    return -1;
  return upgrade_finish(i, journal);
}
static bool upgrade_files_match(J *installed, J *manifest, const char *const *files,
                                const char *const *package_files, size_t count) {
  for (size_t n = 0; n < count; ++n)
    if (strcmp(m_str(installed, files[n]), m_str(manifest, package_files[n])))
      return false;
  return true;
}
int upgrade_installation(struct installation *i, const char *journal) {
  if (!owner_valid(i) || !m_bool(i->owner, "committed"))
    return m_error(&i->m, "Не найдена завершённая установка SmartDNS 0.6.x");
  if (validate_files(i, true) || validate_files(i, false))
    return -1;
  const char *files[] = {i->bin, i->m.init, i->panel};
  const char *names[] = {"binary", "dns-service", "panel-service"};
  const char *package_files[] = {"bin/smartdns-manager", "services/smartdns-dns",
                                 "services/smartdns-manager"};
  char path[4352];
  snprintf(path, sizeof(path), "%s/manifest.json", i->package);
  J *manifest = m_json_file(path);
  if (!manifest)
    return m_error(&i->m, "Нет списка контрольных сумм пакета");
  if (!strcmp(m_str(i->owner, "version"), SMARTDNS_VERSION) &&
      upgrade_files_match(m_get(i->owner, "files"), manifest, files, package_files, 3)) {
    json_object_put(manifest);
    puts("SmartDNS Manager " SMARTDNS_VERSION " уже установлен.");
    return 0;
  }
  snprintf(i->m.address, sizeof(i->m.address), "%s", m_str(i->owner, "target"));
  char system[320];
  snprintf(system, sizeof(system), "%.*s:53",
           (int)(strrchr(i->m.address, ':') - i->m.address), i->m.address);
  /* Require the same working system DNS path after the update, if present before it. */
  const bool verify_system = !m_bool(i->owner,"priority") && !m_bool(i->owner,"wrt_shared") && !m_verify(&i->m, system);
  *i->m.error = 0;
  J *hashes = json_object_new_object();
  for (size_t n = 0; n < 3; ++n) {
    upgrade_path(i, names[n], path);
    if (upgrade_copy(files[n], path, false)) {
      json_object_put(hashes);
      json_object_put(manifest);
      return m_error(&i->m, "Не удалось создать резервную копию программы");
    }
    m_text(hashes, files[n], m_str(manifest, package_files[n]));
  }
  json_object_put(manifest);
  if (upgrade_copy(i->owner_path, journal, false)) {
    json_object_put(hashes);
    return m_error(&i->m, "Не удалось сохранить журнал обновления");
  }
  int failed = upgrade_stop(i);
  for (size_t n = 0; n < 3 && !failed; ++n)
    failed = copy_file(i, package_files[n], files[n]);
  m_add(i->owner, "files", hashes);
  m_text(i->owner, "version", SMARTDNS_VERSION);
  if (!failed && !upgrade_start(i) && !m_verify(&i->m, NULL) &&
      (!verify_system || !m_verify(&i->m, system)) &&
      !m_json_save(i->owner_path, i->owner) && !upgrade_finish(i, journal)) {
    puts("SmartDNS Manager обновлён до " SMARTDNS_VERSION ". Настройки и правила сохранены.");
    return 0;
  }
  char error[512];
  snprintf(error, sizeof(error), "%s", *i->m.error ? i->m.error : "ошибка замены или запуска служб");
  return m_error(&i->m, "Обновление отменено: %s. %s", error,
                 upgrade_rollback(i, journal) ?
                     "Повторите команду обновления для восстановления предыдущей версии" :
                     "Предыдущая версия восстановлена");
}
