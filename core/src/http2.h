/* SPDX-License-Identifier: MIT */
#pragma once
#include "transport.h"

enum { DOH_HTTP_ERROR = -2 };
int tls_io(struct upstream *, uint8_t *, int, bool, uint64_t);
int h2_exchange(struct upstream *, const uint8_t *, size_t, uint8_t *, size_t *, uint64_t);
void h2_free(SSL *);
