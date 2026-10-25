#include "cp_raw_probe.h"
#ifndef PRECAPTURE_RAW_PROBE_STATE
#error "Source-bound ordinary RAW probe state address required"
#endif
typedef __UINTPTR_TYPE__ probe_ptr;

__attribute__((visibility("default")))
void precapture_raw_probe_frame(u32 handle) {
    volatile struct pc_raw_probe_state *s=(void *)(probe_ptr)PRECAPTURE_RAW_PROBE_STATE;
    if(s->magic!=PC_RAW_PROBE_MAGIC||s->phase!=PC_PROBE_ARMED)return;
    __asm__ volatile("dmb sy" ::: "memory");
    u32 nonce=s->nonce;
    if(!nonce)return;
    s->phase=PC_PROBE_RUNNING;s->handle=handle;
    struct pc_raw_lease *lease=0;
    int status=precapture_raw_context();
    if(status)goto finished;
    void *(*allocate)(u32)=(void *)(probe_ptr)0x618aecu;
    lease=allocate(sizeof(*lease));
    s->lease=(u32)(probe_ptr)lease;
    if(!lease){status=-12;goto finished;}
    /* hold writes every remaining control/descriptor field before use. */
    lease->phase=PC_RAW_EMPTY;
    status=precapture_raw_hold(lease,nonce,1u,handle);
    if(!status)status=precapture_raw_drop(lease,nonce,1u);
finished:
    s->status=(u32)status;
    __asm__ volatile("dmb sy" ::: "memory");
    s->phase=status?PC_PROBE_FAILED:PC_PROBE_FINISHED;
    /* Preserve the uncertain call's state and caller frame. An unknown lock
     * or ownership outcome must not return to ordinary shooting or retry. */
    _Static_assert(PC_RAW_HELD==1&&PC_RAW_UNKNOWN==3&&PC_RAW_EMPTY==0&&PC_RAW_DROPPED==2,"lease phase parity");
    if(lease&&(lease->phase&1u))
        for(;;)__asm__ volatile("wfe" ::: "memory");
}
