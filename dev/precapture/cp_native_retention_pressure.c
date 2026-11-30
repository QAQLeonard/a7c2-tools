#include "cp_runtime.h"
#include "cp_parameter_bindings.h"
#include "cp_retention_pressure.h"
#include "retention_native_profile.h"
typedef __UINTPTR_TYPE__ P;
extern struct precapture_runtime *precapture_feature_runtime(void);
extern struct pc_parameter_bindings *precapture_feature_parameters(void);
extern void pc_native_retention_original_prune(u32 *);

/* Donor CB3850..CB3856 fills reply+4 with the current live count. C2 has
 * no counter/getter, so derive that same count from its native metadata
 * while executing in the original DMM serialized response handler. */
void pc_native_retention_dmm_reply(u32 kind,u8 *reply){
    const volatile u8 *pool=*(const volatile u8 *const*)(P)0x1a8c558u;
    *(unsigned short*)(reply+4u)=(unsigned short)pc_retention_allocated_count(pool,1023u,kind);
}
static u32 extended_descriptor(u32 caller){
    return caller==0xb0cec3u||caller==0xb0cf9du;
}
/* The native caller's saved R4 is Frame. Keep the original40-byte stack
 * descriptor and unwind layout; extra scalar uses existing Frame metadata. */
int pc_native_retention_allocate(u32 kind,u32 count,u32 flags,u8 *info,void *frame,u32 caller){
    int (*original)(u32,u32,u32,void*)=(void*)(P)0x4a9941u;
    int status=original(kind,count,flags,info);
    if(!status&&extended_descriptor(caller))
        pc_parameter_store_allocated_count(precapture_feature_parameters(),frame,
            *(const unsigned short*)(info+4u));
    return status;
}
void pc_native_retention_prepared_publish(u32 index,const u8 *info){
    pc_parameter_prepared_count_store(precapture_feature_parameters(),index,
        *(const unsigned short*)(info+4u));
}
u32 pc_native_retention_take_prepared(u8 *descriptor,u32 kind,u32 index,u32 caller,void *frame){
    u32 (*original)(void*,u32,u32)=(void*)(P)0x47878du;
    if(extended_descriptor(caller))pc_parameter_store_allocated_count(precapture_feature_parameters(),frame,0xffffu);
    u32 result=original(descriptor,kind,index);
    if(*(const u32*)descriptor!=0xffffffffu){
        u32 value=pc_parameter_prepared_count_take(precapture_feature_parameters(),index);
        if(extended_descriptor(caller))pc_parameter_store_allocated_count(precapture_feature_parameters(),frame,value);
    }
    return result;
}

/* C2 4753C2 is the same history update preceding the donor's extra
 * 4BBC24 CapID query. R6 is the freshly constructed Frame at both sites.
 * Reuse the native D009 implementation, not an AP sender or new thread. */
u32 pc_native_retention_history(void *frame){
    u32 (*history)(void)=(void*)(P)0xb11acfu;
    u32 result=history();
    u32 marker=*(const u32*)((const u8*)frame+0x66e8u);
    if(precapture_feature_runtime()->state.control.enabled&&(marker|1u)==3u&&
       pc_parameter_header_enabled(precapture_feature_parameters(),(u8*)frame+0x20u)){
        u32 (*cap_free)(void)=(void*)(P)0xae2ccdu;
        u32 value=cap_free();
        pc_parameter_store_pressure(precapture_feature_parameters(),frame,0u,value);
    }
    return result;
}

/* Count was sampled by DMM, carried either directly or through the native
 * prepared entry, then consumed after exactly one original accounting call. */
u32 pc_native_retention_raw_account_extra(u32 event,u32 kind,void *frame,u32 extra){
    u32 (*account)(u32,u32)=(void*)(P)0x477df9u;
    u32 result=account(event,kind);
    if(precapture_feature_runtime()->state.control.enabled&&extra!=0xffffu){
        const volatile u32 *manager=(const void*)(P)0x1a3f380u;
        u32 remaining=0xffffffffu;
        pc_retention_raw_remaining(kind,manager[7],manager[8],manager[9],extra,&remaining);
        pc_parameter_store_pressure(precapture_feature_parameters(),frame,1u,remaining);
    }
    return result;
}
u32 pc_native_retention_raw_account(u32 event,u32 kind,void *frame){
    return pc_native_retention_raw_account_extra(event,kind,frame,0u);
}
u32 pc_native_retention_raw_account_second(u32 event,u32 kind,void *frame){
    u32 count=pc_parameter_allocated_count(precapture_feature_parameters(),frame);
    return pc_native_retention_raw_account_extra(event,kind,frame,count);
}
void pc_native_retention_prune(u32 *queue);

/* Explicit threshold export remains useful for original-instruction cases.
 * The production window below uses the original donor settings defaults. */
__attribute__((visibility("default")))
void cp_precapture_retention_prune(u32 *queue,u32 cap_min,u32 raw_min){
    if(precapture_feature_runtime()->state.control.enabled){
        struct pc_retention_pressure input={0xffffffffu,0xffffffffu,(u8)cap_min,(u8)raw_min};
        if(queue[3]&&!queue[5]){
            u32 holder=*(const u32*)(P)(queue[2]+8u);
            if(holder){
                u32 values[2];
                pc_parameter_read_pressure(precapture_feature_parameters(),
                    (const void*)(P)*(const u32*)(P)holder,values);
                input.cap_free=values[0];input.raw_free=values[1];
            }
        }
        pc_retention_prune(queue,&input);
    }else{
        pc_native_retention_original_prune(queue);
    }
}
void pc_native_retention_prune(u32 *queue){
    cp_precapture_retention_prune(queue,PC_RETENTION_CAP_MIN,PC_RETENTION_RAW_MIN);
}
