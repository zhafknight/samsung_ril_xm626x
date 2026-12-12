#pragma once
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
/* Static analysis metadata only, not a claim that requests are implemented. */
struct ril_request_meta {
    int id;
    uint32_t original_handler_thumb;
    int group;
    const char *handler_name;
};
size_t ril_registry_count(void);
const struct ril_request_meta *ril_registry_find(int request_id);
const struct ril_request_meta *ril_registry_at(size_t index);
#ifdef __cplusplus
}
#endif
