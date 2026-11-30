/* Fixed-resident adapters. Original Thumb continuations retain their
 * stack frame, capture-job packing and final return value. */
.syntax unified
.arm
.text
.global cp_resident_display_acquire
.type cp_resident_display_acquire,%function
cp_resident_display_acquire:
    mov r1,r4
    b pc_native_display_acquire
.size cp_resident_display_acquire,.-cp_resident_display_acquire

.global cp_resident_display_complete
.type cp_resident_display_complete,%function
cp_resident_display_complete:
    push {r4,r6,r7,lr}
    add r7,sp,#8
    sub sp,sp,#0x18
    mov r4,r0
    bl pc_native_display_complete
    ldr r12,=0xb15eb3
    bx r12
.size cp_resident_display_complete,.-cp_resident_display_complete

/* Retain the old 28-byte slot. The larger view handler has its own fixed
 * section; the existing native forwarder calls that section directly. */
.space 28
.section .text.cp_resident_display_cleanup_view,"ax",%progbits
.align 2
.global cp_resident_display_cleanup_view
.type cp_resident_display_cleanup_view,%function
cp_resident_display_cleanup_view:
    /* Stage tables4839F4/483AAC pass holder in R0. Keep it across the
     * original temporary-object constructor, as A1 4E0E88 does. */
    push {r4,r6,r7,lr}
    add r7,sp,#8
    sub sp,sp,#0x98
    mov r4,r0
    mov r0,sp
    ldr r12,=0xb1ea09
    blx r12
    push {r0,r1,r2,r3,r12,lr}
    ldr r0,[r4]
    bl pc_native_display_cleanup
    pop {r0,r1,r2,r3,r12,lr}
    ldr r12,=0x499065
    bx r12
.size cp_resident_display_cleanup_view,.-cp_resident_display_cleanup_view
.ltorg
.text

.global cp_resident_display_cleanup_processed
.type cp_resident_display_cleanup_processed,%function
cp_resident_display_cleanup_processed:
    push {r0,r1,r2,r3,r12,lr}
    mrs r12,apsr
    push {r12,lr}
    /* Original498C62 retains Frame+5B40 in R10. R5 became the processing
     * result at498CE6 and is no longer Frame at this hook. */
    ldr r0,=0x5b40
    sub r0,r10,r0
    bl pc_native_display_cleanup
    pop {r12,lr}
    msr APSR_nzcvq,r12
    pop {r0,r1,r2,r3,r12,lr}
    ldrb r0,[r8,#0x31]
    bx lr
.size cp_resident_display_cleanup_processed,.-cp_resident_display_cleanup_processed

.global cp_resident_display_cleanup_error
.type cp_resident_display_cleanup_error,%function
cp_resident_display_cleanup_error:
    mov r0,r6
    bl pc_native_display_cleanup
    mov r0,#0
    pop {r11}
    pop {r4,r5,r6,r7,pc}
.size cp_resident_display_cleanup_error,.-cp_resident_display_cleanup_error
.ltorg
/* Preserve the old group's literal-pool extent as well as its functions. */
.word 0x49905f
