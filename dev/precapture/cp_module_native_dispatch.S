.syntax unified
#include "cp_native_mr_sites.h"
.thumb
.text
.align 2
.global cp_module_native_dispatch
.type cp_module_native_dispatch,%function
.thumb_func
cp_module_native_dispatch:
    push.w {r2,r3,r12,lr}
    ldr r3,root_word
    ldr r3,[r3]
    cbz r3,absent
    /* Slot0 root is published only after its state/callback admission.
     * Reuse its existing typed parameter dispatcher at byte104. */
    ldr r3,[r3,#8]
    ldr.w r12,[r3,#104]
    str.w r12,[sp,#12]
    pop.w {r2,r3,r12,pc}
absent:
    pop.w {r2,r3,r12,lr}
#if PRECAPTURE_MR_NATIVE_GATEWAYS
    /* Only dispatch infrastructure lives here. All MR policy/state remains
     * in the controller. Preserve arguments and APSR for inline stores. */
    push.w {r0,r1,r2,r3,r12,lr}
    mrs r0,apsr
    push {r0,r1}
    adr r1,mr_fallbacks
mr_lookup:
    ldm r1!,{r2,r3}
    cmp r2,#0
    beq mr_not_found
    cmp r2,lr
    bne mr_lookup
    cmp r3,#0
    bpl mr_absolute
    adr r0,mr_fallbacks
    add r3,r0
    adds r3,#1
mr_absolute:
    str r3,[sp,#28]
    pop {r0,r1}
    msr APSR_nzcvq,r0
    pop.w {r0,r1,r2,r3,r12,pc}
mr_not_found:
    pop {r0,r1}
    msr APSR_nzcvq,r0
    pop.w {r0,r1,r2,r3,r12,lr}
#endif
    push {r0,r2}
    mov r0,lr
    ldr r2,constructor_return
    cmp r0,r2
    beq constructor
    ldr r2,auxiliary_return
    cmp r0,r2
    pop {r0,r2}
    beq auxiliary
    /* Original marker2 load at4833D0 lies between CMP and BNE. Restore
     * the original comparison before returning to its diagnostic branch. */
    cmp r0,#0
    ldr.w r4,[r1,r0,lsl #2]
    bx lr
constructor:
    pop {r0,r2}
    ldr.w r0,[r4,#0x208]
    bx lr
auxiliary:
    str.w r0,[r4,#0x9c0]
    bx lr
#if PRECAPTURE_MR_NATIVE_GATEWAYS
mr_first_result_fallback:
    strb.w r6,[r8,#0x7a8]
    bx lr
mr_first_complete_fallback:
    strb.w r0,[r4,#0x7e6]
    bx lr
mr_second_complete_fallback:
    strb.w r1,[r0,#0xb69]
    bx lr
mr_mode_clear_fallback:
    add r7,sp,#8
    movw r4,#0xab00
    bx lr
retention_dmm_reply_fallback:
    ldrh r2,[r5,#0xc]
    ldr r1,[r5,#4]
    bx lr
retention_prepared_publish_fallback:
    strb r3,[r1,#8]
    ldrb r3,[r6]
    bx lr
retention_prune_fallback:
    add r7,sp,#0xc
    str fp,[sp,#-4]!
    ldr pc,retention_prune_resume
.align 2
retention_prune_resume:.word 0x47a305
.align 2
mr_fallbacks:
    .word 0x32a835,0x8cbb45
    .word 0x8c7865,0x8a0e7b
    .word 0xc1af5f,retention_dmm_reply_fallback-mr_fallbacks
    .word 0x47827d,0x4a9941
    .word 0x4781eb,0x47878d
    .word 0x478b63,retention_prepared_publish_fallback-mr_fallbacks
    .word 0xb0cef9,0x477df9
    .word 0x47a303,retention_prune_fallback-mr_fallbacks
    .word 0x4753c7,0xb11acf
    .word 0xb0cfd1,0x477df9
    .word PC_MR_REPLY_RETURN,0x8daa15
    .word PC_MR_APPLIED_RETURN,0x8a421b
    .word PC_MR_WORK_COMMIT_RETURN,0x61e60c
    .word PC_MR_CONTROL_COMMIT_RETURN,0x61e60c
    .word PC_MR_WORK_READER_RETURN,0x61e60c
    .word PC_MR_CONTROL_READER_RETURN,0x61e60c
    .word PC_MR_FIRST_RESULT_RETURN,mr_first_result_fallback-mr_fallbacks
    .word PC_MR_FIRST_COMPLETE_RETURN,mr_first_complete_fallback-mr_fallbacks
    .word PC_MR_SECOND_COMPLETE_RETURN,mr_second_complete_fallback-mr_fallbacks
    .word PC_MR_MODE_CLEAR_RETURN,mr_mode_clear_fallback-mr_fallbacks
    .word 0,0
#endif
.align 2
root_word:.word 0x1209fdc
constructor_return:.word 0xb0c50b
auxiliary_return:.word 0xb19c07
.size cp_module_native_dispatch,.-cp_module_native_dispatch
