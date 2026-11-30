#include "cp_native_mr_parameters.h"
typedef __UINTPTR_TYPE__ P;

/* Original935492..9354DE consumer, C2 native fields from their original
 * producers. A1 work164/224 -> C2 work15C/20C; provider input2E writes
 * A1 owner11D9 /C2 owner109D. Preserve comparison order and zero test. */
int pc_native_mr_parameter_wait(struct pc_mr_parameter_state *state){
    const u8 *(*parameter_owner)(void)=(void*)(P)0x877adbu;
    const u8 *(*work_image)(void)=(void*)(P)0x877a09u;
    const u8 *(*control_image)(void)=(void*)(P)0x877a13u;
    const u8 *owner=parameter_owner();
    const u8 *work=work_image();
    const u8 *control=control_image();
    u32 reflected=pc_mr_reflected(state->latched_enabled,state->identifier.requested,
        owner[0x244],owner[0x940]);
    u32 parameters_ready=*(const unsigned short*)(work+0x15c)==
        *(const unsigned short*)(work+0x20c);
    if(!parameters_ready)parameters_ready=owner[0x109d]==0u;
    u8 *first=pc_mr_native_image_flag(&state->published,PC_MR_CONTROL_IMAGE,(u32)(P)control);
    u8 *second=pc_mr_native_image_flag(&state->published,PC_MR_WORK_IMAGE,(u32)(P)work);
    if(!first||!second)return -22;
    pc_native_mr_wait_update(parameters_ready,reflected,&state->forced,&state->wait,first,second);
    return 0;
}
