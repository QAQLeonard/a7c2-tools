#include "cp_timeshift_sequence_policy.h"
/* alpha1 II 4ca840..4ca858 and its marker2 table f2f780.
 * C2 currently uses one fixed row at483508 and misses the first/next and
 * auxiliary-input decisions. The original getter supplies profile1..3. */
static u32 marker_route(u32 profile,u32 counter,u32 auxiliary,u32 count){
    if(!counter)return profile==1u?PC_TS_FIRST_SINGLE:PC_TS_FIRST_MULTI;
    if(auxiliary-1u<count)return profile==3u?PC_TS_SPECIAL_MULTI:PC_TS_NONE;
    return profile==1u?PC_TS_NEXT_SINGLE:PC_TS_NEXT_MULTI;
}
u32 precapture_timeshift_marker_route(u32 profile,u32 counter,u32 auxiliary){
    return marker_route(profile,counter,auxiliary,32u);
}
/* Actual C2 integration uses its own qualified1..16 category, not the
 * donor-only1..32 comparison retained above for native donor verification. */
u32 precapture_timeshift_C2_marker_route(u32 profile,u32 counter,u32 auxiliary){
    return marker_route(profile,counter,auxiliary,16u);
}
/* alpha1 II 4bd2b8..4bd2c8 snapshots normal-end eligibility BEFORE cleanup;
 * 4bd33e..4bd346 reads the pre-capture flag again AFTER cleanup. Preserve
 * both observations, including a changed flag that permits both actions. */
u32 precapture_timeshift_end_actions(u32 kind,u32 early_flag,u32 late_flag){
    return ((!kind&&!early_flag)?PC_TS_NORMAL_END:0u)|(late_flag?PC_TS_PRE_END:0u);
}
