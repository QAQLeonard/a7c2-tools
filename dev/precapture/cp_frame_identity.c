#include "cp_frame_identity.h"
#ifndef PRECAPTURE_ID_STATE
#error "Exact source-bound journal address required"
#endif
typedef __UINTPTR_TYPE__ id_ptr;
_Static_assert(PRECAPTURE_ID_STATE==0x1209fa0u,"exact accepted source journal");
void precapture_identity_prepare(void) {
    volatile struct pc_identity_state *s=(void*)(id_ptr)PRECAPTURE_ID_STATE;
    if(s->phase||!s->nonce)return;
    const volatile unsigned short *p=(void*)(id_ptr)0x497be6u;
    s->call_word=(u32)p[0]|(u32)p[1]<<16;
    s->frame=s->call_word;s->handle=0; /* ARM reports the loaded call word. */
}
void precapture_identity_capture(u32 ignored,const unsigned char *frame) {
    (void)ignored;
    volatile struct pc_identity_state *s=(void*)(id_ptr)PRECAPTURE_ID_STATE;
    if(s->magic!=PC_ID_MAGIC||!s->nonce)return;
    u32 expected=1;
    if(!__atomic_compare_exchange_n(&s->phase,&expected,2,0,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED))return;
    /* Frame belongs to the ORIGINAL still-processing caller and stays in its
     * callee-saved R4 across its original metadata writer. The assembly bridge
     * obtains that saved R4 without adding a text-tail instruction or touching
     * the frame. Its lifetime is the current original call only.
     */
    const volatile u32 *count=(const volatile u32 *)(frame+0x208);
    const volatile u32 *handle=(const volatile u32 *)(frame+0x5adc);
    u32 before=*count,observed=*handle,after=*count;
    s->frame=before;s->handle=observed;
    __atomic_store_n(&s->phase,before==after?3u:4u,__ATOMIC_RELEASE);
}
