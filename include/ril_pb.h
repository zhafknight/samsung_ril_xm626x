#pragma once
/* SIM phonebook (Samsung OEM requests 10007/10008/10009), reconstructed from
 * requestGetStorageInfo 0x687cc, requestGetPBEntry 0x689a8,
 * requestAccessPBEntry 0x68af4, TxPB_* 0x57460..0x5762c and
 * RxPB_* 0x57d60..0x5896c.  Addresses are ELF vaddrs. */
#include <stddef.h>
#include <stdint.h>
#include "sipc4.h"

/* FUN_0006874c: EF id -> IPC phonebook storage; 0x11 when unsupported.
 * EF_ADN 0x6f3a -> 10 (12 on a USIM, card type 2), EF_FDN 0x6f3b -> 3,
 * EF_MSISDN 0x6f40 -> 8, EF_SDN 0x6f49 -> 11. */
uint8_t ril_pb_storage(int file_id, uint8_t sim_card_type);

/* RxPB_ResPhoneBookEntriseInfo 0x57d60: caches the 6/04 reply (first
 * index, min/max index at context 0xea8/0xeac, 0xeb0/0xeb4). */
void ril_pb_observe(const struct sipc4_packet *packet);
/* requestGetPBEntry's empty-record retry range check (0xea8..0xeac). */
int ril_pb_index_in_range(int index);

/* Samsung phonebook-access request (requestAccessPBEntry, 17 words on
 * ARM32). */
struct ril_pb_access {
    int command;            /* 1 add, 2 delete, 3 edit */
    int file_id;
    int index;
    const uint8_t *alpha;   /* raw bytes */
    int alpha_dcs;
    int alpha_length;
    char *number;           /* edited in place like the blob (',' -> 'p') */
    const uint8_t *email;
    int email_length;
    const char *anr;
    const char *anr_b;
    const char *anr_c;
    const uint8_t *sne;
    int sne_length;
    int sne_dcs;
    int reserved;
    const char *pin2;
};

/* TxPB_PhoneBookAccess 0x5762c: 6/01 EXEC payload; returns its length or
 * 0 when it does not fit. */
size_t ril_pb_build_access(uint8_t storage, const struct ril_pb_access *access,
                           uint8_t *payload, size_t capacity);

/* RxPB_ResPhoneBookStorage 0x57de8: five ints. */
int ril_pb_decode_storage(const uint8_t *payload, size_t length, void *output,
                          size_t capacity, size_t *output_length);
/* RxPB_ResPhoneBookGetEntry 0x57e6c: Samsung 104-byte (ARM32) entry. */
int ril_pb_decode_entry(const uint8_t *payload, size_t length, void *output,
                        size_t capacity, size_t *output_length);

struct ril_pb_entry {
    int alpha_length[3];
    int alpha_dcs[3];
    char *alpha[3];         /* lowercase hex */
    int number_length[5];
    int number_type[5];
    char *number[5];
    int index;
    int next_index;
};
