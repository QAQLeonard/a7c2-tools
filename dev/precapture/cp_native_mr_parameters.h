#ifndef CP_NATIVE_MR_PARAMETERS_H
#define CP_NATIVE_MR_PARAMETERS_H
#include "cp_native_mr_wait.h"
#include "cp_native_mr_buffers.h"

/* All added fields are controller owned. latched_enabled/requested must
 * come from the MR parameter/latch producer, not a fabricated ready value. */
struct pc_mr_parameter_state {
    struct pc_mr_buffer_flags published;
    struct pc_mr_wait wait;
    struct pc_mr_latch identifier;
    u32 latched_enabled,forced;
};
int pc_native_mr_parameter_wait(struct pc_mr_parameter_state *state);
#endif
