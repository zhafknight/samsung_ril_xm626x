#pragma once
#include <stddef.h>
#include <stdint.h>
/* RxMISC_ResTimeInfo/updateNitzTime: format a 10/05 notification payload as
 * the blob's 65-byte UNSOL_NITZ_TIME_RECEIVED string.  Returns 65, or 0 when
 * the notification produces no NITZ report. */
int ril_nitz_decode(const uint8_t *payload, size_t length, char *out, size_t capacity);
