#include "cp_raw_ingress.h"
#ifndef PRECAPTURE_INGRESS_STATE
#error "Source-bound ingress state required"
#endif
typedef __UINTPTR_TYPE__ ingress_ptr;
_Static_assert(PRECAPTURE_INGRESS_STATE==0x1209fa0u,"exact journal location");
#define POST_SELECTOR_CALL 0x49ae78u

__attribute__((visibility("default")))
void precapture_ingress_prepare(void) {
    volatile struct pc_ingress_state *s=(void *)(ingress_ptr)PRECAPTURE_INGRESS_STATE;
    if(s->phase!=PC_INGRESS_OFF||!s->nonce)return;
    /* One aligned,known mapped text word;no address comes from the request. */
    s->call_word=*(const volatile u32 *)(ingress_ptr)POST_SELECTOR_CALL;
    s->selector=0;s->reserved=0;
}

__attribute__((visibility("default")))
void precapture_ingress_record(u32 selector) {
    volatile struct pc_ingress_state *s=(void *)(ingress_ptr)PRECAPTURE_INGRESS_STATE;
    if(s->magic!=PC_INGRESS_MAGIC||s->phase!=PC_INGRESS_ARMED)return;
    __asm__ volatile("dmb sy" ::: "memory");
    if(!s->nonce)return;
    s->selector=selector;
    __asm__ volatile("dmb sy" ::: "memory");
    s->phase=PC_INGRESS_SEEN;
}
