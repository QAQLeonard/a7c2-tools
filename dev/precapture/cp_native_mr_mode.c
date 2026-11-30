#include "cp_native_mr_mode.h"

/* Original BA1A00. Registration can call back synchronously; read the mode
 * mask AFTER registration, just as the original does. Enqueueing the clear
 * callback is not execution of the clear job or permission to send a reply. */
void pc_mr_mode_begin(u32 reason,u8 *pending,u32 *mode_mask,u32 callback,
    const struct pc_mr_mode_ops *ops){
    if(reason==2u){
        *pending=1u;
        ops->register_wait(callback);
    }
    u32 previous=*mode_mask;
    if(previous)reason|=previous;
    else ops->set_event(0x10000u);
    *mode_mask=reason;
}

/* Original BA1AAE. A non-MR completion preserves the MR reason while its
 * queued clear is pending. MR clear removes only its own reason and sends
 * the cached reply after the native mask/event changes. */
void pc_mr_mode_clear(u32 reason,u8 *pending,u32 *mode_mask,
    const struct pc_mr_mode_ops *ops){
    if(reason==2u){
        *pending=0u;
        u32 remaining=*mode_mask&~2u;
        *mode_mask=remaining;
        if(!remaining)ops->clear_event(0x10000u);
        ops->reply_cached();
    }else{
        u32 remaining=2u;
        if(!*pending){
            ops->clear_event(0x10000u);
            remaining=0u;
        }
        *mode_mask=remaining;
    }
}
