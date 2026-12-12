#pragma once
#include <stddef.h>
#include <stdint.h>

enum ril_rfs_command {
    RIL_RFS_NV_READ = 1,
    RIL_RFS_NV_WRITE = 2,
    RIL_RFS_READ_FILE = 3,
    RIL_RFS_WRITE_FILE = 4,
    RIL_RFS_LSEEK_FILE = 5,
    RIL_RFS_CLOSE_FILE = 6,
    RIL_RFS_PUT_FILE = 7,
    RIL_RFS_GET_FILE = 8,
    RIL_RFS_RENAME_FILE = 9,
    RIL_RFS_GET_FILE_INFO = 10,
    RIL_RFS_DELETE_FILE = 11,
    RIL_RFS_MAKE_DIRECTORY = 12,
    RIL_RFS_REMOVE_DIRECTORY = 13,
    RIL_RFS_OPEN_DIRECTORY = 14,
    RIL_RFS_READ_DIRECTORY = 15,
    RIL_RFS_CLOSE_DIRECTORY = 16,
    RIL_RFS_OPEN_FILE = 17,
    RIL_RFS_FTRUNCATE_FILE = 18,
    RIL_RFS_GET_FILE_INFO_BY_HANDLE = 19,
    RIL_RFS_CREATE_FILE = 20,
    RIL_RFS_NV_WRITE_ALL = 21
};

struct ril_rfs_request {
    enum ril_rfs_command command;
    uint8_t sequence;
    const uint8_t *payload;
    size_t payload_length;
};

struct ril_rfs_dispatch_stats {
    unsigned long commands[22];
    unsigned long malformed;
    unsigned long unknown;
};

/* Parses and classifies the exact ipc_recv_rfs command byte at frame offset 4.
 * Returns 1 for a known command, 0 for an unknown command, and -1 for a
 * malformed frame. Filesystem/NV execution remains intentionally separate. */
int ril_rfs_dispatch(const uint8_t *frame, size_t length,
                     struct ril_rfs_request *request);
void ril_rfs_get_dispatch_stats(struct ril_rfs_dispatch_stats *out);
