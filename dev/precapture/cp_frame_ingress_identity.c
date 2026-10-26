#include "cp_frame_identity.h"
#ifndef PRECAPTURE_ID_STATE
#error "Exact source-bound journal address required"
#endif
typedef __UINTPTR_TYPE__ ingress_ptr;
_Static_assert(PRECAPTURE_ID_STATE==0x1209fa0u,"exact accepted source journal");

void precapture_identity_prepare(void) {
    volatile struct pc_identity_state *s=(void*)(ingress_ptr)PRECAPTURE_ID_STATE;
    if(s->phase||!s->nonce)return;
    const volatile unsigned short *p=(void*)(ingress_ptr)0x49aeb2u;
    s->call_word=(u32)p[0]|(u32)p[1]<<16;
    s->frame=s->call_word;s->handle=0;
}

/* Observe the actual original getter RETURN, before later Frame processing.
 * The assembly bridge obtains the original caller's R4 from its save slot.
 * This reads bounded metadata only; it never follows descriptors or pixels.
 */
void precapture_identity_capture(u32 handle,const unsigned char *frame) {
    volatile struct pc_identity_state *s=(void*)(ingress_ptr)PRECAPTURE_ID_STATE;
    if(s->magic!=0x37545250u||!s->nonce)return;
    u32 expected=1;
    if(!__atomic_compare_exchange_n(&s->phase,&expected,2,0,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED))return;
    const volatile u32 *counter=(const volatile u32*)(frame+0x208);
    u32 before=*counter,kind=0xffffffu,valid=0;
    const volatile u32 *root=(void*)(ingress_ptr)0x1a8c558u;
    if(*root==0x22a4760u&&!(handle&0xffff0000u)&&(handle&0x8000u)&&(handle&1023u)!=1023u) {
        const volatile unsigned char *p=(void*)(ingress_ptr)(0x22a4760u+(handle&1023u)*64u);
        u32 sequence=*(const volatile u32*)(p+4),generation=(handle>>10)&31u;
        if(p[8]&&p[11]==generation&&sequence!=0xffffffffu) {
            u32 observed=*(const volatile u32*)p;
            if(p[8]&&p[11]==generation&&*(const volatile u32*)(p+4)==sequence&&observed<=0xffffffu) {
                kind=observed;valid=1;
            }
        }
    }
    u32 after=*counter;
    s->frame=before;s->handle=handle;
    __atomic_store_n(&s->phase,(kind<<8)|((before==after&&valid)?3u:4u),__ATOMIC_RELEASE);
}
