#ifndef CP_NATIVE_MR_MODE_H
#define CP_NATIVE_MR_MODE_H
#include "cp_control_state.h"

/* Services preserve the native queue boundary. register_wait must register
 * the callback with MR wait; that callback enqueues the reason2 clear job.
 * reply_cached belongs to the clear job, never request/queue admission. */
struct pc_mr_mode_ops {
    void (*register_wait)(u32 callback);
    void (*set_event)(u32 mask);
    void (*clear_event)(u32 mask);
    void (*reply_cached)(void);
};
void pc_mr_mode_begin(u32 reason,u8 *pending,u32 *mode_mask,u32 callback,
    const struct pc_mr_mode_ops *ops);
void pc_mr_mode_clear(u32 reason,u8 *pending,u32 *mode_mask,
    const struct pc_mr_mode_ops *ops);
#endif
