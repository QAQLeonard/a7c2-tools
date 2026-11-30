#ifndef PC_NATIVE_RETENTION_CONFIG_H
#define PC_NATIVE_RETENTION_CONFIG_H
#include "cp_control_state.h"
struct pc_native_config_lease {
    u32 generation,previous_policy,previous_limit,duration_ms;
};
_Static_assert(sizeof(struct pc_native_config_lease)==16,"Native configuration lease");
/* Internal owner-task boundary. No native debug/source input is written.
 * The same configuration decision is used by the late native callback. */
__attribute__((visibility("hidden")))
int precapture_native_config_apply(struct pc_native_config_lease *,u32 *,u32,u32);
__attribute__((visibility("hidden")))
u32 precapture_native_queue_reconfigure(struct pc_native_config_lease *,u32 *);
#endif
