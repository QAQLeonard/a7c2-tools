/* Native registration and per-object vtable publication. Original methods
 * remain authoritative; bridge code/state are retained until CP shutdown. */
#include "cp_precapture_native_bridge.h"
#include "precapture_native_profile.h"
#include "cp_flight_recorder.h"
typedef __UINTPTR_TYPE__ P;
__attribute__((visibility("hidden"))) int cp_precapture_queue(const u8*,const u8*);
__attribute__((visibility("hidden"))) int cp_precapture_replay(const u8*,const u32*);
__attribute__((visibility("hidden"))) int cp_precapture_button(const u8*);
static void flight_s1_context(u32 event,u32 after){
#if PRECAPTURE_FLIGHT_RECORDER
    const volatile u8 *master=(const void*)(P)0x165a720u;
    precapture_flight_record(PC_FLIGHT_S1_CONTEXT,event|(after<<16),
        *(const volatile u8*)(P)0x1733bbcu,
        *(const volatile u32*)(master+0x138),*(const volatile u32*)(master+0x128));
#else
    (void)event;(void)after;
#endif
}
static int s1_dispatch(struct pc_native_proxy *proxy,const u32 *event){
    if(!proxy->kind){
        int diagnostic=precapture_flight_private_message((const u8*)(event-1));
        if(diagnostic)return diagnostic;
        int consumed=cp_precapture_queue((const u8*)(P)S1_ROOT,(const u8*)(event-1));
        if(consumed)return consumed;
    }
    const u32 *original=(const void*)(P)proxy->original;
    int(*call)(void*,const u32*)=(void*)(P)*(const u32*)(P)original[0];
    u32 button_event=!proxy->kind&&event[0]>=0x100u&&event[0]<=0x103u;
    if(button_event)precapture_flight_record(PC_FLIGHT_S1_BEFORE,event[0],0,0,0);
    if(button_event)flight_s1_context(event[0],0);
    int result=call((void*)original,event);
    if(button_event)flight_s1_context(event[0],1);
    if(button_event)precapture_flight_record(PC_FLIGHT_S1_AFTER,event[0],0,(u32)result,0);
    if(!proxy->kind)cp_precapture_button((const u8*)(P)0x1a52c14u);
    return result;
}
static void destroy(struct pc_native_proxy *proxy){
    const u32 *table=(void*)(P)*(const u32*)(P)proxy->original;
    void(*call)(void*)=(void*)(P)table[1];call((void*)(P)proxy->original);
}
static void delete_proxy(struct pc_native_proxy *proxy){
    const u32 *table=(void*)(P)*(const u32*)(P)proxy->original;
    void(*call)(void*)=(void*)(P)table[2];call((void*)(P)proxy->original);
}
static int replay(u32 slot,const u8 *controller,const u32 *event){
    int consumed=cp_precapture_replay(controller,event);
    if(consumed)return consumed;
    int(*call)(const u8*,const u32*)=(void*)(P)controller_methods[slot+2u];
    int result=call(controller,event);
    /* A busy S1 owner can commit the button mask during deferred replay,
     * after its outer dispatcher already returned. Observe that commit too.
     * The backend's requested state suppresses duplicate edges. */
    cp_precapture_button(controller);
    return result;
}
static int replay5(const u8 *controller,const u32 *event){return replay(5,controller,event);}
static int replay7(const u8 *controller,const u32 *event){return replay(7,controller,event);}
int precapture_native_bridge_attach(void){
    struct pc_native_bridge *b=precapture_feature_bridge();
    volatile u32 *root=(void*)(P)S1_ROOT;
    volatile u32 *controller=(void*)(P)0x1a52c14u;
    if(b->attached)return -16;
    for(u32 i=0;i<sizeof(native_configure_code);i++)
        if(((const volatile u8*)(P)0xb11d32u)[i]!=native_configure_code[i])return -116;
    if(root[1]!=S1_OBJECT0||root[2]!=S1_OBJECT1||*controller!=0xe77b40u)return -116;
    for(u32 i=0;i<15;i++)if(((const u32*)(P)0xe77b38u)[i]!=controller_methods[i])return -116;
    for(u32 i=0;i<4;i++)if(((const u32*)(P)(S1_REGISTER&~1u))[i]!=register_prefix[i])return -116;
    if(*(const u32*)(P)S1_OBJECT0!=S1_VTABLE0||*(const u32*)(P)S1_OBJECT1!=S1_VTABLE1)return -116;
    int owner=precapture_target_validate_owner(&b->owner,(const u8*)(P)S1_OBJECT0,
        (const u8*)(P)0x165a720u,(void*)(P)0x1a52b34u);
    if(owner!=1)return owner;
    b->proxy_vtable[0]=(u32)(P)s1_dispatch;b->proxy_vtable[1]=(u32)(P)destroy;b->proxy_vtable[2]=(u32)(P)delete_proxy;
    for(u32 i=0;i<15;i++)b->controller_vtable[i]=controller_methods[i];
    b->controller_vtable[7]=(u32)(P)replay5;b->controller_vtable[9]=(u32)(P)replay7;
    const u32 objects[2]={S1_OBJECT0,S1_OBJECT1};
    for(u32 i=0;i<2;i++){
        b->proxies[i].vtable=b->proxy_vtable;b->proxies[i].original=objects[i];b->proxies[i].kind=i;
    }
    u32 expected=0xe77b40u;
    if(!__atomic_compare_exchange_n(controller,&expected,(u32)(P)(b->controller_vtable+2),0,__ATOMIC_RELEASE,__ATOMIC_RELAXED))return -116;
    int diagnostic=precapture_flight_attach_frames();
    if(diagnostic){
        expected=(u32)(P)(b->controller_vtable+2);
        __atomic_compare_exchange_n(controller,&expected,0xe77b40u,0,__ATOMIC_RELEASE,__ATOMIC_RELAXED);
        return diagnostic;
    }
    void(*bind)(void*,u32,const void*)=(void*)(P)S1_REGISTER;
    for(u32 i=0;i<2;i++)bind((void*)root,i,b->proxies+i);
    b->attached=1;
    return 0;
}
int precapture_native_bridge_detach(void){
    struct pc_native_bridge *b=precapture_feature_bridge();
    volatile u32 *root=(void*)(P)S1_ROOT;
    if(!b->attached)return -16;
    for(u32 i=0;i<2;i++)if(root[i+1]!=(u32)(P)(b->proxies+i))return -116;
    int diagnostic=precapture_flight_detach_frames();if(diagnostic)return diagnostic;
    u32 expected=(u32)(P)(b->controller_vtable+2);
    if(!__atomic_compare_exchange_n((u32*)(P)0x1a52c14u,&expected,0xe77b40u,0,__ATOMIC_RELEASE,__ATOMIC_RELAXED))return -116;
    void(*bind)(void*,u32,const void*)=(void*)(P)S1_REGISTER;
    for(u32 i=0;i<2;i++)bind((void*)root,i,(void*)(P)b->proxies[i].original);
    b->attached=0;
    return 0;
}
