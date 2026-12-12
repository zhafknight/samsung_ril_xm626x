#pragma once
/* Native RIL v12 ABI matching AOSP hardware/ril/include/telephony/ril.h.
 * Compatible directly with stock LineageOS / AOSP libril (rild) with no shim.
 */
#include <stddef.h>
#include <stdint.h>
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
    void (*OnRequestAck)(RIL_Token token);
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
    RECON_RIL_VERSION = 12,
    /* Public RIL v12 radio states */
    RECON_RIL_RADIO_OFF = 0,
    RECON_RIL_RADIO_UNAVAILABLE = 1,
    RECON_RIL_RADIO_ON = 10,
    /* Internal Samsung/legacy SIM sub-states mapped to RADIO_ON externally */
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
    RECON_RIL_E_SIM_ABSENT = 11,
    RECON_RIL_E_INVALID_ARGUMENTS = 44
};

enum {
    RECON_RIL_UNSOL_RESPONSE_RADIO_STATE_CHANGED = 1000,
    RECON_RIL_UNSOL_RESPONSE_CALL_STATE_CHANGED = 1001,
    RECON_RIL_UNSOL_RESPONSE_VOICE_NETWORK_STATE_CHANGED = 1002,
    RECON_RIL_UNSOL_RESPONSE_NEW_SMS = 1003,
    RECON_RIL_UNSOL_RESPONSE_NEW_SMS_STATUS_REPORT = 1004,
    RECON_RIL_UNSOL_NITZ_TIME_RECEIVED = 1008,
    RECON_RIL_UNSOL_SIGNAL_STRENGTH = 1009,
    RECON_RIL_UNSOL_RESPONSE_DATA_CALL_LIST_CHANGED = 1010,
    RECON_RIL_UNSOL_SUPP_SVC_NOTIFICATION = 1011,
    RECON_RIL_UNSOL_STK_SESSION_END = 1012,
    RECON_RIL_UNSOL_STK_PROACTIVE_COMMAND = 1013,
    RECON_RIL_UNSOL_SIM_REFRESH = 1017,
    RECON_RIL_UNSOL_CALL_RING = 1018,
    RECON_RIL_UNSOL_RESPONSE_SIM_STATUS_CHANGED = 1019,
    RECON_RIL_UNSOL_RINGBACK_TONE = 1029,
    RECON_RIL_UNSOL_VOICE_RADIO_TECH_CHANGED = 1035,
    RECON_RIL_UNSOL_RELEASE_COMPLETE_MESSAGE = 11001,
    RECON_RIL_UNSOL_STK_CALL_CONTROL_RESULT = 11003
};

enum {
    RECON_RIL_RADIO_TECH_UNKNOWN = 0,
    RECON_RIL_RADIO_TECH_GPRS = 1,
    RECON_RIL_RADIO_TECH_EDGE = 2,
    RECON_RIL_RADIO_TECH_UMTS = 3,
    RECON_RIL_RADIO_TECH_HSDPA = 9,
    RECON_RIL_RADIO_TECH_HSUPA = 10,
    RECON_RIL_RADIO_TECH_HSPA = 11,
    RECON_RIL_RADIO_TECH_LTE = 14,
    RECON_RIL_RADIO_TECH_HSPAP = 15,
    RECON_RIL_RADIO_TECH_GSM = 16,
    RECON_RIL_RADIO_TECH_TD_SCDMA = 17
};

enum {
    RECON_RIL_CARD_MAX_APPS = 8,
    RECON_RIL_MAX_UUID_LENGTH = 64,
    RECON_RIL_RADIO_CAPABILITY_VERSION = 1,
    RECON_RIL_RC_PHASE_CONFIGURED = 0,
    RECON_RIL_RC_STATUS_SUCCESS = 1
};

enum {
    RECON_RIL_CELL_INFO_TYPE_NONE = 0,
    RECON_RIL_CELL_INFO_TYPE_GSM = 1,
    RECON_RIL_CELL_INFO_TYPE_CDMA = 2,
    RECON_RIL_CELL_INFO_TYPE_LTE = 3,
    RECON_RIL_CELL_INFO_TYPE_WCDMA = 4,
    RECON_RIL_CELL_INFO_TYPE_TD_SCDMA = 5
};

enum {
    RECON_RIL_TIMESTAMP_TYPE_UNKNOWN = 0,
    RECON_RIL_TIMESTAMP_TYPE_ANTENNA = 1,
    RECON_RIL_TIMESTAMP_TYPE_MODEM = 2,
    RECON_RIL_TIMESTAMP_TYPE_OEM_RIL = 3,
    RECON_RIL_TIMESTAMP_TYPE_JAVA_RIL = 4
};

/* RIL_SuppSvcNotification (ril.h): 20 bytes on ARM32. */
typedef struct {
    int notificationType;
    int code;
    int index;
    int type;
    char *number;
} RECON_RIL_SuppSvcNotification;

/* RIL_AppStatus / RIL_CardStatus_v6 (ril.h v12). */
typedef struct {
    int app_type;
    int app_state;
    int perso_substate;
    char *aid_ptr;
    char *app_label_ptr;
    int pin1_replaced;
    int pin1;
    int pin2;
} RECON_RIL_AppStatus;

typedef struct {
    int card_state;
    int universal_pin_state;
    int gsm_umts_subscription_app_index;
    int cdma_subscription_app_index;
    int ims_subscription_app_index;
    int num_applications;
    RECON_RIL_AppStatus applications[RECON_RIL_CARD_MAX_APPS];
} RECON_RIL_CardStatus_v6;

/* RIL_SimRefreshResponse_v7 (ril.h v12). */
typedef struct {
    int result;
    int ef_id;
    char *aid;
} RECON_RIL_SimRefreshResponse_v7;

/* RIL_SignalStrength_v10 (ril.h v12): 56 bytes (14 ints). */
typedef struct {
    int signalStrength;
    int bitErrorRate;
} RECON_RIL_GW_SignalStrength;

typedef struct {
    int signalStrength;
    int bitErrorRate;
    int timingAdvance;
} RECON_RIL_GSM_SignalStrength_v12;

typedef struct {
    int signalStrength;
    int bitErrorRate;
} RECON_RIL_SignalStrengthWcdma;

typedef struct {
    int dbm;
    int ecio;
} RECON_RIL_CDMA_SignalStrength;

typedef struct {
    int dbm;
    int ecio;
    int signalNoiseRatio;
} RECON_RIL_EVDO_SignalStrength;

typedef struct {
    int signalStrength;
    int rsrp;
    int rsrq;
    int rssnr;
    int cqi;
    int timingAdvance;
} RECON_RIL_LTE_SignalStrength_v8;

typedef struct {
    int rscp;
} RECON_RIL_TD_SCDMA_SignalStrength;

typedef struct {
    RECON_RIL_GW_SignalStrength GW_SignalStrength;
    RECON_RIL_CDMA_SignalStrength CDMA_SignalStrength;
    RECON_RIL_EVDO_SignalStrength EVDO_SignalStrength;
    RECON_RIL_LTE_SignalStrength_v8 LTE_SignalStrength;
    RECON_RIL_TD_SCDMA_SignalStrength TD_SCDMA_SignalStrength;
} RECON_RIL_SignalStrength_v10;

/* RIL_RadioCapability (ril.h v12): 84 bytes. */
typedef struct {
    int version;
    int session;
    int phase;
    int rat;
    char logicalModemUuid[RECON_RIL_MAX_UUID_LENGTH];
    int status;
} RECON_RIL_RadioCapability;

/* RIL_CellInfo_v12 (ril.h v12). */
typedef struct {
    int mcc;
    int mnc;
    int lac;
    int cid;
    int arfcn;
    uint8_t bsic;
} RECON_RIL_CellIdentityGsm_v12;

typedef struct {
    int mcc;
    int mnc;
    int lac;
    int cid;
    int psc;
    int uarfcn;
} RECON_RIL_CellIdentityWcdma_v12;

typedef struct {
    int networkId;
    int systemId;
    int basestationId;
    int longitude;
    int latitude;
} RECON_RIL_CellIdentityCdma;

typedef struct {
    int mcc;
    int mnc;
    int ci;
    int pci;
    int tac;
    int earfcn;
} RECON_RIL_CellIdentityLte_v12;

typedef struct {
    int mcc;
    int mnc;
    int lac;
    int cid;
    int cpid;
} RECON_RIL_CellIdentityTdscdma;

typedef struct {
    RECON_RIL_CellIdentityGsm_v12 cellIdentityGsm;
    RECON_RIL_GSM_SignalStrength_v12 signalStrengthGsm;
} RECON_RIL_CellInfoGsm_v12;

typedef struct {
    RECON_RIL_CellIdentityWcdma_v12 cellIdentityWcdma;
    RECON_RIL_SignalStrengthWcdma signalStrengthWcdma;
} RECON_RIL_CellInfoWcdma_v12;

typedef struct {
    RECON_RIL_CellIdentityCdma cellIdentityCdma;
    RECON_RIL_CDMA_SignalStrength signalStrengthCdma;
    RECON_RIL_EVDO_SignalStrength signalStrengthEvdo;
} RECON_RIL_CellInfoCdma;

typedef struct {
    RECON_RIL_CellIdentityLte_v12 cellIdentityLte;
    RECON_RIL_LTE_SignalStrength_v8 signalStrengthLte;
} RECON_RIL_CellInfoLte_v12;

typedef struct {
    RECON_RIL_CellIdentityTdscdma cellIdentityTdscdma;
    RECON_RIL_TD_SCDMA_SignalStrength signalStrengthTdscdma;
} RECON_RIL_CellInfoTdscdma;

typedef struct {
    int cellInfoType;
    int registered;
    int timeStampType;
    uint64_t timeStamp;
    union {
        RECON_RIL_CellInfoGsm_v12 gsm;
        RECON_RIL_CellInfoCdma cdma;
        RECON_RIL_CellInfoLte_v12 lte;
        RECON_RIL_CellInfoWcdma_v12 wcdma;
        RECON_RIL_CellInfoTdscdma tdscdma;
    } CellInfo;
} RECON_RIL_CellInfo_v12;

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
_Static_assert(sizeof(RECON_RIL_SignalStrength_v10) == 56,
               "RIL_SignalStrength_v10 must be 56 bytes");
_Static_assert(sizeof(RECON_RIL_RadioCapability) == 84,
               "RIL_RadioCapability must be 84 bytes");
_Static_assert(sizeof(RECON_RIL_CellInfo_v12) == 72,
               "RIL_CellInfo_v12 must be 72 bytes");
#endif

__attribute__((visibility("default")))
const RIL_RadioFunctions *RIL_Init(const RIL_Env *env, int argc, char **argv);
#ifdef __cplusplus
}
#endif
