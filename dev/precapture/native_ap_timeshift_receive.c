/* Companion to the existing NODELETE menu module. A single original import
 * word changes; no executable firmware text, new arena or receive task.
 * Raw messages remain owned by the original FW receive loop. */
#define _GNU_SOURCE
#include <stdint.h>
#include <string.h>
#include <dlfcn.h>
#include <sys/mman.h>
#include "ap_timeshift_forward.h"
#include "ap_timeshift_receive_profile.h"

typedef uintptr_t (*free_message_fn)(uint32_t,void *);
static struct pc_ap_timeshift_forward forwarding;
static uintptr_t original_free;
static uintptr_t ap_base;
static unsigned installed,forwarded[4];
extern int precapture_ap_page_permissions(uintptr_t);

static uintptr_t free_message(uint32_t queue,void *message){
    free_message_fn original=(void*)__atomic_load_n(&original_free,__ATOMIC_ACQUIRE);
    uintptr_t caller=(uintptr_t)__builtin_return_address(0);
    if(caller==ap_base+AP_TIMESHIFT_FREE_CALL_RETURN){
        uint32_t (*origin)(const void*)=(void*)(ap_base+AP_TIMESHIFT_MESSAGE_ORIGIN);
        uint32_t source=origin(message);
        if(source==0x90030001u||source==0x90040193u||source==0x8102021fu||source==0x90bf0274u){
            /* Read only before original_free. Matching metadata notification
             * does not imply an image was saved or a pixel reference returned. */
            unsigned handled=(unsigned)pc_ap_timeshift_forward_listener(&forwarding,message);
            if(handled)__atomic_fetch_add(forwarded+handled-1u,1u,__ATOMIC_RELAXED);
        }
    }
    return original(queue,message);
}

int precapture_ap_timeshift_install(uintptr_t base){
    if(__atomic_load_n(&installed,__ATOMIC_ACQUIRE))return -16;
    uintptr_t *slot=(void*)(base+AP_TIMESHIFT_FREE_SLOT);
    /* One source contract at installation, not a per-notification scan. */
    if(memcmp((const void*)(base+AP_TIMESHIFT_FREE_PLT),ap_timeshift_free_plt,16)||
       memcmp((const void*)(base+AP_TIMESHIFT_FREE_CALL),ap_timeshift_free_call,20))return -116;
    uintptr_t current=__atomic_load_n(slot,__ATOMIC_ACQUIRE),target=current;
    if(current==base+AP_TIMESHIFT_LAZY_PLT){
        Dl_info info;
        if(!dladdr((const void*)(base+AP_TIMESHIFT_FREE_PLT),&info))return -95;
        void *scope=dlopen(info.dli_fname,RTLD_LAZY|RTLD_NOLOAD);
        if(!scope)return -95;
        target=(uintptr_t)dlsym(scope,"osal_free_msg");dlclose(scope);
        if(!target)return -95;
        /* A concurrent native call may resolve this slot; capture its actual
         * value once for compare/exchange, never overwrite another module. */
        uintptr_t resolved=__atomic_load_n(slot,__ATOMIC_ACQUIRE);
        if(resolved!=current&&resolved!=target)return -16;
        current=resolved;
    }
    ap_base=base;
    forwarding.allocate=(void*)(base+AP_TIMESHIFT_ALLOCATE);
    forwarding.release=(void*)(base+AP_TIMESHIFT_RELEASE);
    forwarding.enter=(void*)(base+AP_TIMESHIFT_ENTER);
    forwarding.leave=(void*)(base+AP_TIMESHIFT_LEAVE);
    for(unsigned i=0;i<4;i++){
        forwarding.listeners[i].guard=(void*)(base+ap_timeshift_guards[i]);
        forwarding.listeners[i].slot=(void*)(base+ap_timeshift_slots[i]);
    }
    forwarding.end_main.guard=(void*)(base+AP_TIMESHIFT_CAPTURE_GUARD);
    forwarding.end_main.pending=(void*)(base+AP_TIMESHIFT_CAPTURE_PENDING);
    forwarding.end_main.condition=(void*)(base+AP_TIMESHIFT_CAPTURE_CONDITION);
    forwarding.end_main.enter=(void*)(base+AP_TIMESHIFT_CAPTURE_ENTER);
    forwarding.end_main.leave=(void*)(base+AP_TIMESHIFT_CAPTURE_LEAVE);
    forwarding.end_main.notify_waiters=(void*)(base+AP_TIMESHIFT_CAPTURE_NOTIFY);
    forwarding.end_main.post_infra=(void*)(base+AP_TIMESHIFT_INFRA_POST);
    forwarding.end_main.infra_code=AP_TIMESHIFT_INFRA_END_MAIN;
    __atomic_store_n(&original_free,target,__ATOMIC_RELEASE);
    uintptr_t page=(uintptr_t)slot&~(uintptr_t)4095;
    int permissions=precapture_ap_page_permissions(page);if(permissions<0)return -5;
    if(mprotect((void*)page,4096,permissions|PROT_WRITE))return -5;
    int changed=__atomic_compare_exchange_n(slot,&current,(uintptr_t)free_message,0,__ATOMIC_RELEASE,__ATOMIC_RELAXED);
    if(changed)__atomic_store_n(&installed,1u,__ATOMIC_RELEASE);
    if(mprotect((void*)page,4096,permissions))return -117;
    return changed?0:-16;
}
void precapture_ap_timeshift_snapshot(unsigned *out){
    out[0]=__atomic_load_n(&installed,__ATOMIC_ACQUIRE);
    for(unsigned i=0;i<4;i++)out[i+1]=__atomic_load_n(forwarded+i,__ATOMIC_RELAXED);
}
