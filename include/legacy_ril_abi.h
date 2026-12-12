#pragma once
/* Confirm against the target historical AOSP telephony/ril.h before deployment.
 * Legacy RIL v7 exposed by original Samsung binary (ARM32, EABI5).
 * This file only models the RIL entrypoint callback ABI, not all RIL payloads.
 */
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef void *RIL_Token;
struct timeval;
typedef void (*RIL_TimedCallback)(void *);
typedef struct RIL_Env {
    void (*OnRequestComplete)(RIL_Token token, int err, void *response, size_t len);
    void (*OnUnsolicitedResponse)(int response, const void *data, size_t len);
    void (*RequestTimedCallback)(RIL_TimedCallback cb, void *param, const struct timeval *relative);
} RIL_Env;
typedef struct RIL_RadioFunctions {
    int version;
    void (*onRequest)(int request, void *data, size_t len, RIL_Token token);
    int (*onStateRequest)(void);
    int (*supports)(int request);
    void (*onCancel)(RIL_Token token);
    const char *(*getVersion)(void);
} RIL_RadioFunctions;
enum {
    RECON_RIL_VERSION = 7,
    RECON_RIL_RADIO_OFF = 0,
    RECON_RIL_RADIO_UNAVAILABLE = 1,
    RECON_RIL_RADIO_SIM_NOT_READY = 2,
    RECON_RIL_RADIO_SIM_LOCKED_OR_ABSENT = 3,
    RECON_RIL_RADIO_SIM_READY = 4,
    RECON_RIL_RADIO_RUIM_NOT_READY = 5,
    RECON_RIL_RADIO_RUIM_READY = 6
};
enum {
    RECON_RIL_E_SUCCESS = 0,
    RECON_RIL_E_RADIO_NOT_AVAILABLE = 1,
    RECON_RIL_E_GENERIC_FAILURE = 2,
    RECON_RIL_E_PASSWORD_INCORRECT = 3,
    RECON_RIL_E_SIM_PIN2 = 4,
    RECON_RIL_E_SIM_PUK2 = 5,
    RECON_RIL_E_REQUEST_NOT_SUPPORTED = 6,
    RECON_RIL_E_CANCELLED = 7,
    RECON_RIL_E_OP_NOT_ALLOWED_DURING_VOICE_CALL = 8,
    RECON_RIL_E_OP_NOT_ALLOWED_BEFORE_REG_TO_NW = 9,
    RECON_RIL_E_SMS_SEND_FAIL_RETRY = 10,
    RECON_RIL_E_SIM_ABSENT = 11
};
enum {
    RECON_RIL_UNSOL_RESPONSE_RADIO_STATE_CHANGED = 1000,
    RECON_RIL_UNSOL_RESPONSE_CALL_STATE_CHANGED = 1001,
    RECON_RIL_UNSOL_RESPONSE_VOICE_NETWORK_STATE_CHANGED = 1002,
    RECON_RIL_UNSOL_RESPONSE_NEW_SMS = 1003,
    RECON_RIL_UNSOL_RESPONSE_NEW_SMS_STATUS_REPORT = 1004,
    RECON_RIL_UNSOL_CALL_RING = 1018,
    RECON_RIL_UNSOL_NITZ_TIME_RECEIVED = 1008,
    RECON_RIL_UNSOL_SIGNAL_STRENGTH = 1009,
    RECON_RIL_UNSOL_STK_SESSION_END = 1012,
    RECON_RIL_UNSOL_STK_PROACTIVE_COMMAND = 1013,
    RECON_RIL_UNSOL_SIM_REFRESH = 1017,
    RECON_RIL_UNSOL_RESPONSE_DATA_CALL_LIST_CHANGED = 1010,
    RECON_RIL_UNSOL_SUPP_SVC_NOTIFICATION = 1011,
    RECON_RIL_UNSOL_RINGBACK_TONE = 1029,
    RECON_RIL_UNSOL_RELEASE_COMPLETE_MESSAGE = 11001,
    RECON_RIL_UNSOL_STK_CALL_CONTROL_RESULT = 11003
};
/* RIL_SuppSvcNotification (ril.h v7): 20 bytes on ARM32. */
typedef struct {
    int notificationType;
    int code;
    int index;
    int type;
    char *number;
} RECON_RIL_SuppSvcNotification;
__attribute__((visibility("default")))
const RIL_RadioFunctions *RIL_Init(const RIL_Env *env, int argc, char **argv);
#ifdef __cplusplus
}
#endif
