#include "ril_log.h"

#include <dlfcn.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>

typedef int (*log_buf_write_fn)(int buf, int prio, const char *tag, const char *text);

static pthread_once_t g_once = PTHREAD_ONCE_INIT;
static log_buf_write_fn g_write;
static int g_stderr;

static void resolve(void) {
    void *handle = dlopen("liblog.so", RTLD_NOW | RTLD_LOCAL);
    if (handle) g_write = (log_buf_write_fn)dlsym(handle, "__android_log_buf_write");
    const char *env = getenv("RIL_RECON_LOG_STDERR");
    g_stderr = env && env[0] == '1';
}

void ril_log(int prio, const char *fmt, ...) {
    pthread_once(&g_once, resolve);
    if (!g_write && !g_stderr) return;
    char text[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(text, sizeof(text), fmt, ap);
    va_end(ap);
    /* LOG_ID_RADIO == 1, like the stock blob's RLOG* output. */
    if (g_write) g_write(1, prio, "RIL", text);
    if (g_stderr) fprintf(stderr, "RIL[%d] %s\n", prio, text);
}
