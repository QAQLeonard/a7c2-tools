#include "cp_native_mr_wait.h"
typedef __UINTPTR_TYPE__ P;

/* Original34d88c /34bba6 publication suffixes. The added flags belong to
 * controller metadata: donor control7EA/work40D exceed the corresponding
 * C2 native7E8/3D4 copy lengths. Do not overwrite an unrelated C2 byte. */
void pc_mr_publish_first(const struct pc_mr_wait *wait,u8 *published,
    u32 blocked,u32 native_state,u32 result){
    if(!blocked&&wait->callback)*published=(u8)(native_state==5u?result:1u);
}
void pc_mr_publish_second(const struct pc_mr_wait *wait,u8 *published,u32 blocked){
    if(!blocked&&wait->callback)*published=1u;
}

/* Parameter-owner guard: donor916FC8 /931020..36 -> C2 8AD0E4 /
 * 8C37A8..BE initialize and invalidate DB4 /D3B respectively. Keep the
 * original getter conditional on both the guard and registered callback. */
void pc_native_mr_publish_first(const struct pc_mr_wait *wait,u8 *published,
    const u8 *parameter_owner,u32 result){
    if(parameter_owner[0xd3b]||!wait->callback)return;
    u32 (*native_state)(void)=(void*)(P)0xa96df7u;
    pc_mr_publish_first(wait,published,0u,native_state(),result);
}
void pc_native_mr_publish_second(const struct pc_mr_wait *wait,u8 *published,
    const u8 *parameter_owner){
    pc_mr_publish_second(wait,published,parameter_owner[0xd3b]);
}

/* Original935b0e: inactive-cache registration calls back synchronously.
 * Preserve callback/reentry effects except the two fields explicitly reset
 * after return. Never borrow a native capture-completion callback slot. */
void pc_mr_wait_register(struct pc_mr_wait *wait,u32 *forced,
    u32 callback,u32 native_precapturing){
    if(native_precapturing==1u){
        wait->pending=1u;
        wait->callback=callback;
    }else{
        wait->pending=0u;
        ((void (*)(void))(P)callback)();
        *forced=0u;
        wait->ticks=0u;
    }
}

void pc_native_mr_wait_register(struct pc_mr_wait *wait,u32 *forced,u32 callback){
    u32 (*cache_active)(void)=(void*)(P)0xb08869u;
    pc_mr_wait_register(wait,forced,callback,cache_active());
}

/* Original90c6ae request-identifier latch. Keep the requested identifier and
 * latch byte in controller-owned metadata instead of borrowing donor BSS. */
static void latch_update(u32 enabled,u32 first,u32 second,u32 identifier,
    u32 source_gate,struct pc_mr_latch *latch,u32 native_capturing,u32 read_native){
    if(enabled==1u&&source_gate){
        if(read_native){
            u32 (*capturing)(void)=(void*)(P)0xb0885du;
            native_capturing=capturing();
        }
        if(native_capturing||latch->requested!=0xffffu)return;
        if(first)latch->pending=1u;
        if(second!=1u||latch->pending!=1u)return;
        latch->requested=(unsigned short)identifier;
    }else latch->requested=0xffffu;
    latch->pending=0u;
}

void pc_mr_latch_update(u32 enabled,u32 first,u32 second,u32 identifier,
    u32 source_gate,struct pc_mr_latch *latch,u32 native_capturing){
    latch_update(enabled,first,second,identifier,source_gate,latch,native_capturing,0u);
}

void pc_native_mr_latch_update(u32 enabled,u32 first,u32 second,u32 identifier,
    u32 source_gate,struct pc_mr_latch *latch){
    latch_update(enabled,first,second,identifier,source_gate,latch,0u,1u);
}

/* Original90a314 wrapper and93a420 cyclic-identifier test. The requested
 * identifier is a native16-bit value; only its low byte participates after
 * the exactFFFF sentinel check. Input fields must come from native callers. */
u32 pc_mr_reflected(u32 enabled,u32 requested_identifier,u32 current_identifier,u32 detected_identifier){
    if(enabled!=1u)return 1u;
    if(requested_identifier==0xffffu)return 0u;
    u32 requested=(u8)requested_identifier;
    if(current_identifier>=requested&&current_identifier>detected_identifier)
        return detected_identifier>=requested;
    if(current_identifier>detected_identifier&&current_identifier<requested)return 1u;
    return current_identifier<requested&&current_identifier<=detected_identifier&&detected_identifier>=requested;
}

/* Original alpha1 II90a336..90a3f8 callback decision. The native caller's
 * readiness values and pending-byte addresses must be bound independently.
 * In particular, native_precapturing is NOT control.enabled. Counter wrap,
 * the native60-update deadline and callback-before-clear ordering are kept.
 * Native diagnostic snapshots are outside this decision component. */
static void update(u32 first_ready,u32 second_ready,u32 *forced,
    struct pc_mr_wait *wait,u8 *first_pending,u8 *second_pending,
    u32 native_capturing,u32 native_precapturing,u32 read_native){
    if(wait->callback){
        u32 expired=0;
        if(*first_pending){
            wait->ticks=(unsigned short)(wait->ticks+1u);
            expired=wait->ticks>0x3bu;
        }
        u32 ready=*first_pending&&first_ready&&second_ready&&*second_pending;
        if(!ready){
            /* Keep the donor's read point and order: Capturing first, and
             * precapture activity only when Capturing returned zero. */
            if(read_native){
                u32 (*capturing)(void)=(void*)(P)0xb0885du;
                native_capturing=capturing();
                if(!native_capturing){
                    u32 (*cache_active)(void)=(void*)(P)0xb08869u;
                    native_precapturing=cache_active();
                }
            }
            if(!expired&&(native_capturing||native_precapturing==1u)&&*forced!=1u)return;
        }
        void (*callback)(void)=(void*)(P)wait->callback;
        callback();
        wait->callback=0;
        *first_pending=0;
        *second_pending=0;
    }
    *forced=0;
    wait->ticks=0;
}

void pc_mr_wait_update(u32 first_ready,u32 second_ready,u32 *forced,
    struct pc_mr_wait *wait,u8 *first_pending,u8 *second_pending,
    u32 native_capturing,u32 native_precapturing){
    update(first_ready,second_ready,forced,wait,first_pending,second_pending,
        native_capturing,native_precapturing,0u);
}

/* For C2's original cache construct/resume/end lifecycle, its existing LV
 * activity flag has the lifetime of the donor's separate precapture flag.
 * Keep the C2 display flag producers unchanged; do not alias Capturing to
 * precapturing or replace activity with the controller's enable setting. */
void pc_native_mr_wait_update(u32 first_ready,u32 second_ready,u32 *forced,
    struct pc_mr_wait *wait,u8 *first_pending,u8 *second_pending){
    update(first_ready,second_ready,forced,wait,first_pending,second_pending,0u,0u,1u);
}
