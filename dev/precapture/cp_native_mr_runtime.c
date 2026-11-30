#include "cp_native_mr_runtime.h"
#include "cp_native_mr_mode.h"
typedef __UINTPTR_TYPE__ P;
extern struct pc_native_mr_runtime *precapture_feature_mr(void);

void pc_native_mr_initialize(struct pc_native_mr_runtime *state){
    u8 *bytes=(void*)state;
    for(u32 i=0;i<sizeof(*state);i++)bytes[i]=0u;
    /* The identifier's FFFF sentinel is not zero. */
    state->parameters.identifier.requested=0xffffu;
}

static void enqueue(u32 callback){
    void *(*owner)(void)=(void*)(P)0xb0d85bu;
    int (*queue)(void*,const u32*,u32,u32)=(void*)(P)0x50ff1du;
    /* C2's existing frozen member invoke b1685a consumes this descriptor.
     * Native queue copies all five words plus the two integer arguments;
     * no stack descriptor or request pointer is retained after enqueue. */
    u32 job[5]={0xb1685bu,0u,callback,0u,0u};
    queue(owner(),job,2u,0u);
}
static void ready(void){
    /* Donor BA1A58 queues BA1AAE; notification is not clear execution. */
    enqueue((u32)(P)pc_native_mr_mode_clear);
}
static void register_wait(u32 callback){
    struct pc_mr_parameter_state *p=&precapture_feature_mr()->parameters;
    pc_native_mr_wait_register(&p->wait,&p->forced,callback);
}
static void set_event(u32 mask){
    void (*native)(u32)=(void*)(P)0xae25e3u;native(mask);
}
static void clear_event(u32 mask){
    void (*native)(u32)=(void*)(P)0xae263bu;native(mask);
}
static void reply_cached(void){
    struct pc_native_mr_runtime *s=precapture_feature_mr();
    void (*reply)(const u8*,u32,u32)=(void*)(P)0x8daa15u;
    reply(s->reply,sizeof(s->reply),s->reply_origin);
}
static void operations(volatile struct pc_mr_mode_ops *ops){
    /* Materialize relocated code addresses in the caller's stack. A const
     * function-pointer aggregate introduces runtime R_ARM_RELATIVE entries,
     * which the independently loaded controller deliberately does not use. */
    ops->register_wait=register_wait;
    ops->set_event=set_event;
    ops->clear_event=clear_event;
    ops->reply_cached=reply_cached;
}
void pc_native_mr_mode_begin(u32 reason){
    struct pc_native_mr_runtime *s=precapture_feature_mr();
    struct pc_mr_mode_ops ops;operations(&ops);
    pc_mr_mode_begin(reason,&s->mode_pending,(u32*)(P)0x1a3ab00u,
        (u32)(P)ready,&ops);
}
void pc_native_mr_mode_clear(u32 reason){
    struct pc_native_mr_runtime *s=precapture_feature_mr();
    struct pc_mr_mode_ops ops;operations(&ops);
    pc_mr_mode_clear(reason,&s->mode_pending,(u32*)(P)0x1a3ab00u,&ops);
}
void pc_native_mr_request_reply(const u8 *reply,u32 bytes,u32 origin,
    const u8 *request){
    struct pc_native_mr_runtime *s=precapture_feature_mr();
    u32 (*length)(const u8*)=(void*)(P)0xbec28fu;
    /* Older AP requests are16 bytes. The added forced byte is only read
     * when the original request-length accessor includes it. */
    u32 request_bytes=length(request);
    s->input_forced=request_bytes>=20u?request[16]:0u;
    for(u32 i=0;i<sizeof(s->reply);i++)s->reply[i]=reply[i];
    s->reply_origin=origin;
    u32 mode=*(const u32*)(P)(0x165a720u+0x138u);
    if(mode==1u||mode==0x1au){
        enqueue((u32)(P)pc_native_mr_mode_begin);
    }else{
        void (*native_reply)(const u8*,u32,u32)=(void*)(P)0x8daa15u;
        native_reply(reply,bytes,origin);
    }
}

/* Original90C680..90C69C then351B86..351BAC. Preserve the conditional
 * activity/getter order; forced input belongs to this parameter application,
 * and the pending reset predicate is Capturing || !Precapturing. */
void pc_native_mr_parameter_applied(struct pc_native_mr_runtime *state,
    u32 latched_enabled){
    struct pc_mr_parameter_state *p=&state->parameters;
    u32 (*precapturing)(void)=(void*)(P)0xb08869u;
    u32 (*capturing)(void)=(void*)(P)0xb0885du;
    p->latched_enabled=latched_enabled;
    if(precapturing()==1u&&p->wait.callback)p->forced=state->input_forced;
    if(!p->wait.callback){
        if(capturing()||!precapturing())p->wait.pending=0u;
    }
}
/* Original352450..35246C: first=B, second=A, identifier=264 and the
 * source gate is the current registered callback, not control.enabled.
 * The C2 prefix A/B and identifier244 are native producer inputs. */
void pc_native_mr_parameter_latch(struct pc_mr_parameter_state *state,
    const u8 *owner){
    pc_native_mr_latch_update(state->latched_enabled,owner[0xb],owner[0xa],
        owner[0x244],state->wait.callback,&state->identifier);
}
