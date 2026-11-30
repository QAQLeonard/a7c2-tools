/* Native call/store companions. Original C2 copies and completion stores
 * execute before the donor-only metadata is propagated or published. */
#include "cp_runtime.h"
#include "cp_native_mr_runtime.h"
typedef __UINTPTR_TYPE__ P;
extern struct precapture_runtime *precapture_feature_runtime(void);
extern struct pc_native_mr_runtime *precapture_feature_mr(void);

static u32 active(void){
    struct pc_native_mr_runtime *s=precapture_feature_mr();
    return precapture_feature_runtime()->state.control.enabled||
        s->parameters.wait.callback||s->mode_pending;
}
static int parameter_slot(u32 image){
    for(u32 i=0;i<3u;i++)if(image==0x200b5a0u+i*0x7e8u)return (int)i;
    return -1;
}
void pc_mr_gateway_reply(const u8 *reply,u32 bytes,u32 origin,const u8 *request){
    if(active())pc_native_mr_request_reply(reply,bytes,origin,request);
    else{
        void (*original)(const u8*,u32,u32)=(void*)(P)0x8daa15u;
        original(reply,bytes,origin);
    }
}
u32 pc_mr_gateway_applied(void *context,void *owner){
    u32 (*original)(void*,void*)=(void*)(P)0x8a421bu;
    u32 result=original(context,owner);
    /* OFF applications also clear the owned enable snapshot. Skipping
     * those would leave a stale requested identifier on the next cycle. */
    pc_native_mr_parameter_applied(precapture_feature_mr(),
        precapture_feature_runtime()->state.control.enabled);
    return result;
}
void *pc_mr_gateway_copy(void *destination,const void *source,u32 bytes){
    void *(*original)(void*,const void*,u32)=(void*)(P)0x61e60cu;
    void *result=original(destination,source,bytes);
    if(active()&&(bytes==0x7e8u||bytes==0x3d4u))
        pc_mr_native_image_copy(&precapture_feature_mr()->parameters.published,
            bytes==0x7e8u?PC_MR_CONTROL_IMAGE:PC_MR_WORK_IMAGE,
            (u32)(P)destination,(u32)(P)source,bytes);
    return result;
}
void pc_mr_gateway_first_result(u32 image,u32 result,u8 *diagnostic){
    diagnostic[0x7a8]=(u8)result;
    int slot=parameter_slot(image);
    if(active()&&slot>=0)precapture_feature_mr()->first_result[slot]=(u8)result;
}
void pc_mr_gateway_first_complete(const u8 *owner,u8 *image,u32 result){
    image[0x7e6]=(u8)result;
    if(!active())return;
    struct pc_native_mr_runtime *s=precapture_feature_mr();
    int slot=parameter_slot((u32)(P)image);
    u8 *flag=pc_mr_native_image_flag(&s->parameters.published,
        PC_MR_CONTROL_IMAGE,(u32)(P)image);
    if(slot>=0&&flag)pc_native_mr_publish_first(&s->parameters.wait,flag,owner,
        s->first_result[slot]);
}
void pc_mr_gateway_second_complete(const u8 *owner,u32 image,u8 *diagnostic,u32 result){
    diagnostic[0xb69]=(u8)result;
    if(!active())return;
    struct pc_mr_parameter_state *p=&precapture_feature_mr()->parameters;
    u8 *flag=pc_mr_native_image_flag(&p->published,PC_MR_WORK_IMAGE,image);
    if(flag)pc_native_mr_publish_second(&p->wait,flag,owner);
}
void pc_mr_gateway_mode_clear(u32 reason){
    if(active())pc_native_mr_mode_clear(reason);
    else{
        /* Original B0DA58..B0DA74, whose prefix is the hooked window. */
        volatile u32 *mask=(void*)(P)0x1a3ab00u;
        if(*mask){
            void (*clear)(u32)=(void*)(P)0xae263bu;
            clear(0x10000u);*mask=0;
        }
    }
}
/* Donor352450..35246C lies between the optional mode3 update and the
 * predicate at352474. C2 has the same surrounding calls at32A828/32A830;
 * its live parameter owner is FP, with native A/B/current fields. */
u32 pc_mr_gateway_latch(u32 value,const u8 *owner){
    /* The original helper itself gates the capture getter. Its OFF path
     * must still clear the previous identifier for the next transaction. */
    pc_native_mr_parameter_latch(&precapture_feature_mr()->parameters,owner);
    u32 (*original)(u32)=(void*)(P)0x8cbb45u;
    return original(value);
}
/* Donor935492..9354DE waits BEFORE907B96; C2 counterpart8A0E7A is called
 * at8C7860. The assembly tail preserves all existing register/stack args. */
void pc_mr_gateway_cycle(void){
    if(active())pc_native_mr_parameter_wait(&precapture_feature_mr()->parameters);
}
