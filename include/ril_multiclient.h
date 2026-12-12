#pragma once
#include <stddef.h>
#include "legacy_ril_abi.h"

/* StartMulticlient 0x1db30: abstract stream socket "Multiclient" used by
 * libsecril-client (audio HAL call routing).  Requests are queued like
 * framework requests with a multiclient token. */
int ril_multiclient_start(const char *name);
/* Returns 1 and writes the reply when token belongs to a multiclient
 * request (RIL_onMultiClientRequestComplete 0x1dc0c), else 0. */
int ril_multiclient_complete(RIL_Token token, int error, const void *data,
                             size_t length);
/* Parse one length-stripped record {req, token, len, bytes}; on success
 * submits it.  Exposed for host tests. */
int ril_multiclient_handle_record(int fd, const unsigned char *record,
                                  size_t length);
