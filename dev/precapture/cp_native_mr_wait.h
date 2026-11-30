#ifndef CP_NATIVE_MR_WAIT_H
#define CP_NATIVE_MR_WAIT_H
#include "cp_control_state.h"

/* Donor pending byte/callback/age layout, owned by the added controller.
 * This metadata is neither a capture queue nor a pixel/resource owner. */
struct pc_mr_wait {
    u8 pending,padding[3];
    u32 callback;
    unsigned short ticks,reserved;
};
struct pc_mr_latch {
    u8 pending,reserved;
    unsigned short requested;
};
void pc_mr_wait_register(struct pc_mr_wait *wait,u32 *forced,
    u32 callback,u32 native_precapturing);
void pc_native_mr_wait_register(struct pc_mr_wait *wait,u32 *forced,u32 callback);
void pc_mr_publish_first(const struct pc_mr_wait *wait,u8 *published,
    u32 blocked,u32 native_state,u32 result);
void pc_mr_publish_second(const struct pc_mr_wait *wait,u8 *published,u32 blocked);
void pc_native_mr_publish_first(const struct pc_mr_wait *wait,u8 *published,
    const u8 *parameter_owner,u32 result);
void pc_native_mr_publish_second(const struct pc_mr_wait *wait,u8 *published,
    const u8 *parameter_owner);
void pc_mr_latch_update(u32 enabled,u32 first,u32 second,u32 identifier,
    u32 source_gate,struct pc_mr_latch *latch,u32 native_capturing);
void pc_native_mr_latch_update(u32 enabled,u32 first,u32 second,u32 identifier,
    u32 source_gate,struct pc_mr_latch *latch);
u32 pc_mr_reflected(u32 enabled,u32 requested_identifier,u32 current_identifier,u32 detected_identifier);
void pc_mr_wait_update(u32 first_ready,u32 second_ready,u32 *forced,
    struct pc_mr_wait *wait,u8 *first_pending,u8 *second_pending,
    u32 native_capturing,u32 native_precapturing);
void pc_native_mr_wait_update(u32 first_ready,u32 second_ready,u32 *forced,
    struct pc_mr_wait *wait,u8 *first_pending,u8 *second_pending);
#endif
