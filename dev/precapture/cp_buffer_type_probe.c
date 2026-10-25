#include "cp_buffer_type_probe.h"
#ifndef PRECAPTURE_TYPE_STATE
#error "Source-bound type observation state required"
#endif
typedef __UINTPTR_TYPE__ type_ptr;
_Static_assert(PRECAPTURE_TYPE_STATE==0x1209fa0u,"exact journal location");
static u32 word(const volatile unsigned char *p) { return *(const volatile u32 *)p; }

__attribute__((visibility("default")))
void precapture_type_prepare(void) {
    volatile struct pc_type_state *s=(void *)(type_ptr)PRECAPTURE_TYPE_STATE;
    if(s->phase||!s->nonce)return;
    /* This Thumb call is halfword aligned. Never issue an unaligned word load. */
    const volatile unsigned short *code=(void *)(type_ptr)0x49aeb2u;
    s->call_word=(u32)code[0]|(u32)code[1]<<16;s->kind=s->handle=0;
}

__attribute__((visibility("default")))
void precapture_type_record(u32 handle) {
    volatile struct pc_type_state *s=(void *)(type_ptr)PRECAPTURE_TYPE_STATE;
    if(s->magic!=PC_TYPE_MAGIC||s->phase!=1u)return;
    __asm__ volatile("dmb sy" ::: "memory");
    if(!s->nonce)return;
    s->phase=2;s->handle=handle;
    u32 kind=0xffffffffu;
    const volatile u32 *base=(void *)(type_ptr)0x1a8c558u;
    if(*base==0x22a4760u&&!(handle&0xffff0000u)&&(handle&0x8000u)&&
       (handle&1023u)!=1023u) {
        const volatile unsigned char *p=(void *)(type_ptr)(0x22a4760u+(handle&1023u)*64u);
        u32 generation=(handle>>10)&31u,sequence=word(p+4);
        if(p[8]&&p[11]==generation&&sequence!=0xffffffffu) {
            u32 observed=word(p);
            if(p[8]&&p[11]==generation&&word(p+4)==sequence)kind=observed;
        }
    }
    s->kind=kind;
    __asm__ volatile("dmb sy" ::: "memory");
    s->phase=((kind<=0xffffffu?kind:0xffffffu)<<8)|3u;
}
