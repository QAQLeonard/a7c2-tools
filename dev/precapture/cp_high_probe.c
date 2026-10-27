/* Called only after the resident loader rechecks the entire copied image.
 * Explicit admission enables entry routing, never shooting. Configuration is
 * still OFF and must be initialized by the original serialized S1 queue. */
#include "cp_runtime.h"
#include "high_module_format.h"
#include "cp_lifetime_trace.h"
void precapture_high_probe(volatile u8 *message,volatile u32 *ready,u32 expected) {
    struct precapture_runtime *r=(void *)0x1209fa0u;
    struct precapture_runtime *valid=precapture_target_runtime_resolve(r,0x58389855u);
    volatile u32 *words=(void *)(message+8);
    if(message[0]==0xe3u) {
        message[1]=0x67;
        words[0]=valid?r->magic:PC_HIGH_PROBE_SIGNATURE;
        words[1]=PC_HIGH_RUNTIME_ABI;words[2]=valid?r->source_tag:0;
        return;
    }
    u32 empty=1;
    const volatile u8 *raw=(void *)r;
    for(u32 i=0;i<96;i++)if(raw[i])empty=0;
    u32 off=valid&&!r->state.control.enabled&&!r->state.control.stage&&
        !r->state.requested&&!r->state.cancel_sent&&!r->state.fault;
    u32 nonce=words[1];
    u32 allowed=words[0]==PC_HIGH_ADMISSION_REQUEST&&nonce&&(empty||off);
    if(allowed&&*ready==expected) {
        precapture_lifetime_initialize(nonce);
        *ready=expected^PC_HIGH_ADMISSION_MARKER;
    } else allowed=0; /* A repeated admission never resets live observations. */
    message[1]=0x68;
    words[0]=allowed;words[1]=PC_HIGH_RUNTIME_ABI;words[2]=*ready;
}
