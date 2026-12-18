/* SPDX-License-Identifier: MIT */
#include <assert.h>
#include "../../manager/src/update.c"

int main(void) {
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
