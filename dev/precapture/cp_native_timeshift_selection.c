#include "cp_native_timeshift_auxiliary.h"
#include "cp_timeshift_sequence_policy.h"
#include "cp_flight_recorder.h"
typedef __UINTPTR_TYPE__ P;
extern struct pc_parameter_bindings *precapture_feature_parameters(void);

static void native_resource_error(void *frame,int status){
    if(status){
        /* Original C2 first resource failures487422/487CF0 use native bit1.
         * 475858 initialized617C before constructor b0c506; no later ctor
         * store clears it. Failure reaches the original stage error getter. */
        void (*error)(void*,u32)=(void*)(P)0xb19b83u;
        error(frame,1u);
    }
}
u32 pc_native_timeshift_construct(void *frame){
    u32 predicate;
    int status=pc_timeshift_construct_auxiliary(precapture_feature_parameters(),frame,&predicate);
    native_resource_error(frame,status);
    precapture_flight_record(PC_FLIGHT_AUX_CONSTRUCTOR,(u32)(P)frame,
        *(const u32*)((const u8*)frame+0x208),predicate,(u32)status);
    return predicate;
}
void pc_native_timeshift_store(u32 value,void *frame){
    int status=pc_timeshift_publish_auxiliary(precapture_feature_parameters(),frame,value);
    native_resource_error(frame,status);
    precapture_flight_record(PC_FLIGHT_AUX_STORE,(u32)(P)frame,value,
        *(const u32*)((const u8*)frame+0x9c0),(u32)status);
}
/* Called only at marker2/kind0's table load4833D0. Original getter already
 * supplied profile; Frame/output remain native R5/R8. Preserve C2's base
 * descriptor index in native trace/property; logical special route is also
 * recorded separately. Its five ordinary leaves use base8, not multi13.
 * The original initializer b1446a and selector48346a use20-byte entries. */
u32 pc_native_timeshift_select(u32 profile,const void *frame,u32 *out){
    if(!profile)return 0; /* Original CMP/BNE zero diagnostic, not a new guard. */
    u32 route=precapture_timeshift_C2_marker_route(profile,
        *(const u32*)((const u8*)frame+0x208),*(const u32*)((const u8*)frame+0x9c0));
    u32 index=0;P callback=0;
    switch(route){
    case PC_TS_FIRST_SINGLE:index=6;callback=(P)precapture_native_first_single_sequence;break;
    case PC_TS_NEXT_SINGLE:index=8;break;
    case PC_TS_FIRST_MULTI:index=11;callback=(P)precapture_native_first_multi_sequence;break;
    case PC_TS_NEXT_MULTI:index=13;break;
    case PC_TS_SPECIAL_MULTI:index=8;callback=(P)precapture_native_special_sequence;break;
    }
    precapture_flight_record(PC_FLIGHT_TIMESHIFT_SEQUENCE,(u32)(P)frame,profile,route,index);
    if(!route)return 0; /* Rejoin original native selector diagnostic. */
    void (*trace)(const void*,u32,u32)=(void*)(P)0xb1a5cbu;
    void (*property)(const void*,u32,u32)=(void*)(P)0x4a6b51u;
    trace(frame,0,index);property(frame,0,index);
    const u32 *original=(const void*)(P)(0x1a4f334u+20u*index);
    for(u32 i=0;i<5;i++)out[i]=original[i];
    if(callback)out[2]=(u32)callback;
    return (u32)(P)original;
}
