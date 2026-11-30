#include "cp_native_retention_config.h"
#include "cp_flight_recorder.h"
#include "cp_queue_configuration_policy.h"
typedef __UINTPTR_TYPE__ P;
u32 precapture_native_queue_reconfigure(struct pc_native_config_lease *s,u32 *q){
    const volatile u8 *debug=(const void*)(P)0x1a533a4u;
    u32 (*original)(u32*)=(void*)(P)0xb11d33u;
    precapture_flight_record(PC_FLIGHT_QUEUE_CONFIG_BEGIN,s->duration_ms,q[7],
        debug[0xf0]|((u32)debug[0xf2]<<8)|((u32)debug[0xf3]<<16),s->generation);
    if(!s->duration_ms){
        u32 result=original(q);
        precapture_flight_record(PC_FLIGHT_QUEUE_CONFIG,0,q[5],q[6],s->generation);
        return result;
    }
    int status=precapture_queue_configuration_policy(q,s->duration_ms,debug[0xf0],debug[0xf2],debug[0xf3]);
    if(status<0)return original(q); /* retain the native busy assertion */
    precapture_flight_record(PC_FLIGHT_QUEUE_CONFIG,s->duration_ms,q[5],q[6],s->generation);
    return (u32)(P)q;
}
int precapture_native_config_apply(struct pc_native_config_lease *s,u32 *q,u32 generation,u32 duration){
    if(!generation||duration>1000u)return -22;
    if(q[0]!=0xe75730u||q[4]!=0x1a444f4u)return -22;
    if(q[3]||q[7]||q[1]!=(u32)(P)(q+1)||q[2]!=(u32)(P)(q+1))return -16;
    if(generation<s->generation)return -116;
    if(generation==s->generation)return duration==s->duration_ms?1:-116;
    if(duration&&!s->duration_ms){s->previous_policy=q[5];s->previous_limit=q[6];}
    u32 changed=duration||s->duration_ms;
    s->generation=generation;s->duration_ms=duration;
    if(changed){
        precapture_native_queue_reconfigure(s,q);
        if(!duration)s->previous_policy=s->previous_limit=0;
    }
    return 1;
}
