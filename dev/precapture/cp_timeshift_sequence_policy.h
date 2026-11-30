#ifndef PC_CP_TIMESHIFT_SEQUENCE_POLICY_H
#define PC_CP_TIMESHIFT_SEQUENCE_POLICY_H
#include "cp_control_state.h"
/* Semantic choices, not Frame classes, native parameter overrides or native
 * descriptor indexes. Binding the special wait route requires its own audit. */
enum pc_timeshift_route {
    PC_TS_NONE,PC_TS_FIRST_SINGLE,PC_TS_NEXT_SINGLE,
    PC_TS_FIRST_MULTI,PC_TS_NEXT_MULTI,PC_TS_SPECIAL_MULTI
};
/* profile is the native getter's proven1..3 result. */
u32 precapture_timeshift_marker_route(u32,u32,u32);
u32 precapture_timeshift_C2_marker_route(u32,u32,u32);
enum pc_timeshift_end_action { PC_TS_NORMAL_END=1u,PC_TS_PRE_END=2u };
u32 precapture_timeshift_end_actions(u32,u32,u32);
int precapture_native_pre_cap_stage(u32);
void precapture_native_pre_cap_end(u32);
__attribute__((visibility("hidden"))) void precapture_native_timeshift_notify(u32,u32,u32);
/* Explicit hidden declarations match other cross-unit module callbacks:
 * ARM PIC can form their addresses without a runtime-relocated GOT slot. */
__attribute__((visibility("hidden"))) int precapture_native_first_single_sequence(u32);
__attribute__((visibility("hidden"))) int precapture_native_first_multi_sequence(u32);
__attribute__((visibility("hidden"))) int precapture_native_special_sequence(u32);
#endif
