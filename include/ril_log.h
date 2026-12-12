#pragma once
/* Minimal logcat bridge. liblog is resolved at runtime so the library keeps
 * libc as its only hard link-time dependency besides libdl. */
#ifdef __cplusplus
extern "C" {
#endif
enum { RLOG_D = 3, RLOG_I = 4, RLOG_W = 5, RLOG_E = 6 };
void ril_log(int prio, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
#ifdef __cplusplus
}
#endif
#define RLOGD_(...) ril_log(RLOG_D, __VA_ARGS__)
#define RLOGI_(...) ril_log(RLOG_I, __VA_ARGS__)
#define RLOGW_(...) ril_log(RLOG_W, __VA_ARGS__)
#define RLOGE_(...) ril_log(RLOG_E, __VA_ARGS__)
