#ifndef PC_CP_ARBITRATION_RUNTIME_H
#define PC_CP_ARBITRATION_RUNTIME_H
#include "cp_arbitration_policy.h"
struct precapture_arbitration_state {u32 owner,mask,suppress,fault;};
typedef void (*precapture_reference_notice)(void *,u32,u32,u32,u32);
struct precapture_arbitration_view {
    u32 owner,active,candidate,current;
    const u8 *table;u32 table_bytes;
    precapture_reference_notice notice;void *notice_context;
};
/* Called by the serialized native arbitration owner. Active must come from
 * the resolved controller, not from a UI setting. This function neither
 * installs a hook nor supplies source/lifetime or RAW-budget admission. */
int precapture_arbitration_step(struct precapture_arbitration_state *,
    const struct precapture_arbitration_view *,u32 *selected);
#endif
