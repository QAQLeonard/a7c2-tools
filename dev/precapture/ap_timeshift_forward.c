#include "ap_timeshift_forward.h"
typedef __UINTPTR_TYPE__ P;

/* A1 native101F/1020/1021 listener paths and1022 bookkeeping/listener; C2
 * retains all four registrations and their business queue methods. Use
 * C2's own slots/guards, original one-byte empty payload and ownership.
 * No Frame identity, image reference, mode or synthetic completion changes. */
int pc_ap_timeshift_forward_listener(const struct pc_ap_timeshift_forward *api,const pc_ap_u8 *message){
    pc_ap_u32 kind=(pc_ap_u32)message[2]|((pc_ap_u32)message[3]<<8);
    if(message[0]!=4u||kind-0x101fu>=4u)return 0;
    if(kind==0x1022u){
        const struct pc_ap_timeshift_end_main *end=&api->end_main;
        void *guard=end->guard;
        end->enter(guard);
        *end->pending=0;
        end->notify_waiters(end->condition);
        end->leave(&guard);
        pc_ap_u32 *event=api->allocate(sizeof(*event));
        *event=end->infra_code;
        end->post_infra(event);
    }
    const struct pc_ap_timeshift_listener *listener=api->listeners+(kind-0x101fu);
    void *payload=api->allocate(1u),*guard=listener->guard;
    api->enter(guard);
    void *callback=*listener->slot;
    if(callback){
        const P *vtable=*(const P *const *)callback;
        void (*notify)(void*,void*)=(void*)vtable[0];
        notify(callback,payload);
    }else api->release(payload);
    api->leave(&guard);
    return (int)(kind-0x101fu+1u);
}
