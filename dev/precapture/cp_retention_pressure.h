#ifndef PC_RETENTION_PRESSURE_H
#define PC_RETENTION_PRESSURE_H
#include "cp_control_state.h"

/* Same units as the donor's Frame+68B8/+68BC, not bytes of RAM.
 * Thresholds are caller inputs until the original default producer is bound.
 * Unmeasured snapshots use the donor constructor's FFFFFFFF value. */
struct pc_retention_pressure {
    u32 cap_free,raw_free;
    u8 cap_min,raw_min;
};
/* C2 queue layout and native dequeue. Caller owns the retention task.
 * No allocation, pixel copy, new queue, or synthetic completion. */
void pc_retention_prune(u32 *queue,const struct pc_retention_pressure *);
/* Donor RawMemManager count projection AFTER native accounting. Unknown
 * kinds preserve the caller's output exactly as original 4BE908 does. */
void pc_retention_raw_remaining(u32 kind,u32 first,u32 second,u32 capacity,
                               u32 extra,u32 *remaining);
/* Equivalent of donor's per-kind DMM live-entry counter, sampled only by
 * the serialized DMM response handler. No allocation/reference changes. */
u32 pc_retention_allocated_count(const volatile u8 *pool,u32 slots,u32 kind);
#endif
