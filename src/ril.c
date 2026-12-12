#include "legacy_ril_abi.h"
#include "ril_request.h"
#include "ril_transport.h"
#include "ril_log.h"
#include "ril_multiclient.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>

static pthread_mutex_t g_init_lock = PTHREAD_MUTEX_INITIALIZER;
static int g_initialized;

/* Exported data object preserved for diagnostic/tool compatibility. */
__attribute__((visibility("default"))) unsigned int MAX_TIMEOUT[2] = {0x7fffffffu, 0};

static void onRequest(int request, void *data, size_t length, RIL_Token token) {
    RLOGD_("onRequest %d len=%zu token=%p", request, length, token);
    ril_request_submit(request, data, length, token);
}

static int onStateRequest(void) {
    return ril_request_radio_state();
}

static int supports(int request) {
    (void)request;
    return 1;
}

static void onCancel(RIL_Token token) {
    ril_request_cancel(token);
}

static const char *getVersion(void) {
    return "Samsung RIL(IPC) v2.0 (libsecril-xm6260, RIL v12)";
}

static const RIL_RadioFunctions kFunctions = {
    RECON_RIL_VERSION,
    onRequest,
    onStateRequest,
    supports,
    onCancel,
    getVersion
};

static void *modem_startup_thread(void *unused) {
    (void)unused;
    const char *skip_boot = getenv("RIL_RECON_SKIP_BOOT");
    if ((!skip_boot || strcmp(skip_boot, "1") != 0) &&
        ril_transport_boot_modem() < 0) {
        RLOGE_("modem boot wait failed; radio unavailable");
        ril_request_set_radio_state(RECON_RIL_RADIO_UNAVAILABLE);
    }
    if (ril_multiclient_start("Multiclient") < 0)
        RLOGE_("multiclient server not started");
    RLOGI_("starting IPC/RFS reader");
    if (ril_transport_start() < 0)
        ril_request_set_radio_state(RECON_RIL_RADIO_UNAVAILABLE);
    return NULL;
}

__attribute__((visibility("default")))
const RIL_RadioFunctions *RIL_Init(const RIL_Env *env, int argc, char **argv) {
    (void)argc;
    (void)argv;
    RLOGI_("RIL_Init: libsecril-xm6260 (RIL v%d)", RECON_RIL_VERSION);
    if (!env || !env->OnRequestComplete || !env->OnUnsolicitedResponse) return NULL;

    pthread_mutex_lock(&g_init_lock);
    int first = !g_initialized;
    if (first && ril_request_engine_init(env) == 0) g_initialized = 1;
    int ready = g_initialized;
    pthread_mutex_unlock(&g_init_lock);
    if (!ready) return NULL;

    /* Host builds stay detached from real devices. Android vendor builds start
     * modem boot wait + IPC/RFS reader asynchronously on a background thread so
     * RIL_Init() returns promptly to rild before RIL_register().
     */
    int start_modem = 0;
#ifdef __ANDROID__
    start_modem = 1;
#endif
    const char *enable = getenv("RIL_RECON_ENABLE_MODEM");
    const char *disable = getenv("RIL_RECON_DISABLE_MODEM");
    if (enable && strcmp(enable, "1") == 0) start_modem = 1;
    if (disable && strcmp(disable, "1") == 0) start_modem = 0;
    if (first && start_modem) {
        pthread_t startup_tid;
        if (pthread_create(&startup_tid, NULL, modem_startup_thread, NULL) == 0) {
            (void)pthread_detach(startup_tid);
        } else {
            RLOGE_("failed to spawn modem startup thread; running inline");
            modem_startup_thread(NULL);
        }
    }
    return &kFunctions;
}
