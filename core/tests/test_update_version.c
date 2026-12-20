/* SPDX-License-Identifier: MIT */
#include <assert.h>
#include "../../manager/src/update.c"

int main(int argc,char **argv) {
  if (argc==2 || argc==3) {
    assert(!strcmp(argv[1],"--router-clock"));
    time_t at=argc==3 ? (time_t)strtoll(argv[2],NULL,10) : time(NULL);
    struct tm local;
    char text[64];
    assert(router_times(at,&local,0,NULL) && strftime(text,sizeof(text),"%Y-%m-%d %H:%M %z",&local));
    puts(text);
    return 0;
  }
  const char *ordered[] = {"0.10.1", "0.10.2-test.1", "0.10.2-test.2",
                           "0.10.2-test.10", "0.10.2", "0.10.3-test.1"};
  for (size_t i = 0; i < sizeof(ordered)/sizeof(*ordered); i++)
    for (size_t j = 0; j < sizeof(ordered)/sizeof(*ordered); j++)
      assert(newer(ordered[i], ordered[j]) == (i > j));
  assert(stable_version("0.10.2"));
  assert(!stable_version("0.10.2-test.1"));
  const char *invalid[] = {"0.10.2-test.0", "0.10.2-test.01", "0.10.2-test.",
                           "0.10.2-test.1x", "0.10.2-rc.1", "0.10.02", "0.10"};
  struct version parsed;
  for (size_t i = 0; i < sizeof(invalid)/sizeof(*invalid); i++)
    assert(!parse_version(invalid[i], &parsed));
  return 0;
}
