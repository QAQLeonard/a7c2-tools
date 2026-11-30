.syntax unified
#include "cp_native_mr_sites.h"
.arm
.text
.global cp_precapture_frame_parameter_native
.hidden cp_precapture_frame_parameter_native
.type cp_precapture_frame_parameter_native,%function
cp_precapture_frame_parameter_native:
    mov r1,r4
    mov r2,lr
    b pc_native_frame_parameter
.size cp_precapture_frame_parameter_native,.-cp_precapture_frame_parameter_native

.global cp_precapture_parameter_dispatch_native
.hidden cp_precapture_parameter_dispatch_native
.type cp_precapture_parameter_dispatch_native,%function
cp_precapture_parameter_dispatch_native:
    /* Test native identities before the legacy typed dispatcher. Inline
     * stores need all original registers and flags, unlike ordinary BLs. */
    push {r0,r1,r2,r3,r12,lr}
    mrs r12,apsr
    push {r12,lr}
    ldr r12,=0x32a835
    cmp lr,r12
    beq mr_latch
    ldr r12,=0x8c7865
    cmp lr,r12
    beq mr_cycle
    ldr r12,=0xc1af5f
    cmp lr,r12
    beq retention_dmm_reply
    ldr r12,=0x47827d
    cmp lr,r12
    beq retention_allocate
    ldr r12,=0x4781eb
    cmp lr,r12
    beq retention_take_prepared
    ldr r12,=0x478b63
    cmp lr,r12
    beq retention_prepared_publish
    ldr r12,=0xb0cef9
    cmp lr,r12
    beq retention_raw_extra
    ldr r12,=0x47a303
    cmp lr,r12
    beq retention_prune
    ldr r12,=0x4753c7
    cmp lr,r12
    beq retention_cap_snapshot
    ldr r12,=0xb0cfd1
    cmp lr,r12
    beq retention_raw_snapshot
    ldr r12,=PC_MR_REPLY_RETURN
    cmp lr,r12
    beq mr_reply
    ldr r12,=PC_MR_APPLIED_RETURN
    cmp lr,r12
    beq mr_applied
    ldr r12,=PC_MR_WORK_COMMIT_RETURN
    cmp lr,r12
    beq mr_copy
    ldr r12,=PC_MR_CONTROL_COMMIT_RETURN
    cmp lr,r12
    beq mr_copy
    ldr r12,=PC_MR_WORK_READER_RETURN
    cmp lr,r12
    beq mr_copy
    ldr r12,=PC_MR_CONTROL_READER_RETURN
    cmp lr,r12
    beq mr_copy
    ldr r12,=PC_MR_FIRST_RESULT_RETURN
    cmp lr,r12
    beq mr_first_result
    ldr r12,=PC_MR_FIRST_COMPLETE_RETURN
    cmp lr,r12
    beq mr_first_complete
    ldr r12,=PC_MR_SECOND_COMPLETE_RETURN
    cmp lr,r12
    beq mr_second_complete
    ldr r12,=PC_MR_MODE_CLEAR_RETURN
    cmp lr,r12
    beq mr_mode_clear
    pop {r12,lr}
    msr APSR_nzcvq,r12
    pop {r0,r1,r2,r3,r12,lr}
    /* These replace native loads/stores, so preserve incoming IP before
     * inspecting their direct-BL return identities. Existing call adapters
     * retain their original ABI below. */
    push {r12,lr}
    ldr r12,=0xb0c50b
    cmp lr,r12
    beq timeshift_constructor
    ldr r12,=0xb19c07
    cmp lr,r12
    beq timeshift_store
    ldr r12,=0x4833d5
    cmp lr,r12
    beq timeshift_select
    pop {r12,lr}
    ldr r12,=0x476a4d
    cmp lr,r12
    beq mode_end_snapshot
    ldr r12,=0x476aa9
    cmp lr,r12
    beq mode_end_notifications
    ldr r12,=0xb0c46d
    cmp lr,r12
    beq header_copy
    ldr r12,=0x8b8043
    cmp lr,r12
    beq type_parameter
    /* Both original initializer calls: fifth argument is counter pointer,
     * at original SP+4. Only the missing OR-enable in R1 is supplied. */
    push {r0,r1,r2,r3,r12,lr}
    ldr r0,[sp,#28]
    sub r0,r0,#0x1e8
    mov r1,r2
    bl pc_native_processing_parameter
    cmp r0,#0
    movne r0,#0
    strne r0,[sp,#4]
    pop {r0,r1,r2,r3,r12,lr}
    ldr r12,=0x8b5587
    bx r12
timeshift_constructor:
    pop {r12,lr}
    push {r0,r1,r2,r3,r12,lr}
    mov r0,r4
    bl pc_native_timeshift_construct
    str r0,[sp]
    pop {r0,r1,r2,r3,r12,pc}
timeshift_store:
    pop {r12,lr}
    push {r0,r1,r2,r3,r12,lr}
    mov r1,r4
    bl pc_native_timeshift_store
    pop {r0,r1,r2,r3,r12,pc}
timeshift_select:
    pop {r12,lr}
    push {r0,r1,r2,r3,r12,lr}
    mov r1,r5
    mov r2,r8
    bl pc_native_timeshift_select
    cmp r0,#0
    strne r0,[sp]
    pop {r0,r1,r2,r3,r12,lr}
    moveq r4,#0
    ldreq pc,=0x4833d7
    ldr pc,=0x48347f
mode_end_snapshot:
    push {r0,r1,r2,r3,r12,lr}
    mov r0,r5
    bl pc_native_mode_end_snapshot
    mov r10,r0
    pop {r0,r1,r2,r3,r12,pc}
mode_end_notifications:
    push {r0,r1,r2,r3,r12,lr}
    sub sp,sp,#8
    str r8,[sp]
    mov r0,r10
    mov r1,r5
    mov r2,r6
    mov r3,r9
    bl pc_native_mode_end_notifications
    add sp,sp,#8
    pop {r0,r1,r2,r3,r12,lr}
    ldr r12,=0x476b27
    bx r12
header_copy:
    push {r0,r1,r2,r3,r12,lr}
    bl pc_native_header_parameter
    pop {r0,r1,r2,r3,r12,lr}
    ldr r12,=0x4714ad
    bx r12
type_parameter:
    push {r0,r1,r2,r3,r12,lr}
    sub sp,sp,#8
    ldr r12,[sp,#40]
    str r12,[sp]
    mov r1,r0
    mov r0,r6
    /* R2 and R3 remain the native secondary/context arguments. */
    bl pc_native_type_parameter
    str r0,[sp,#24]
    add sp,sp,#8
    pop {r0,r1,r2,r3,r12,lr}
    /* Exact original 351a48 prefix frame, including R7 and 128-byte locals. */
    push {r4,r5,r7,lr}
    add r7,sp,#8
    sub sp,sp,#0x80
    str r12,[sp,#0x7c]
    ldr r12,[r7,#0x10]
    ldr r5,[r7,#8]
    cmp r12,#0
    movne r4,#4
    bne type_tail
    cmp r0,#0
    beq type_secondary
    mov r4,#3
    cmp r1,#0
    moveq r4,#2
    b type_tail
type_secondary:
    cmp r2,#0
    movne r4,#1
    bne type_tail
    mov r4,#0
    cmp r3,#0
    moveq r4,#1
type_tail:
    ldr r12,[sp,#0x7c]
    cmp r12,#0
    subne r4,r12,#1
    /* The native profile4 diagnostic branch still reads IP (special).
     * Loading PC interworks without consuming a live native register. */
    ldr r12,[r7,#0x10]
    ldr pc,=0x351a79
mr_reply:
    pop {r12,lr}
    msr APSR_nzcvq,r12
    pop {r0,r1,r2,r3,r12,lr}
    mov r3,r4
    b pc_mr_gateway_reply
mr_latch:
    pop {r12,lr}
    msr APSR_nzcvq,r12
    pop {r0,r1,r2,r3,r12,lr}
    mov r1,r11
    b pc_mr_gateway_latch
mr_cycle:
    pop {r12,lr}
    msr APSR_nzcvq,r12
    pop {r0,r1,r2,r3,r12,lr}
    push {r0,r1,r2,r3,r12,lr}
    bl pc_mr_gateway_cycle
    pop {r0,r1,r2,r3,r12,lr}
    ldr r12,=0x8a0e7b
    bx r12
retention_cap_snapshot:
    pop {r12,lr}
    msr APSR_nzcvq,r12
    pop {r0,r1,r2,r3,r12,lr}
    mov r0,r6
    b pc_native_retention_history
retention_raw_snapshot:
    pop {r12,lr}
    msr APSR_nzcvq,r12
    pop {r0,r1,r2,r3,r12,lr}
    mov r2,r4
    b pc_native_retention_raw_account
retention_dmm_reply:
    ldr r0,[r5,#0x10]
    mov r1,r10
    bl pc_native_retention_dmm_reply
    pop {r12,lr}
    msr APSR_nzcvq,r12
    pop {r0,r1,r2,r3,r12,lr}
    ldrh r2,[r5,#0xc]
    ldr r1,[r5,#4]
    bx lr
retention_prepared_publish:
    /* Original prepare-query result is SP+18, before the dispatch saves32B. */
    add r1,sp,#0x38
    bl pc_native_retention_prepared_publish
    pop {r12,lr}
    msr APSR_nzcvq,r12
    pop {r0,r1,r2,r3,r12,lr}
    strb r3,[r1,#8]
    ldrb r3,[r6]
    bx lr
retention_allocate:
    pop {r12,lr}
    msr APSR_nzcvq,r12
    pop {r0,r1,r2,r3,r12,lr}
    /* Native47819C frame: d8 locals +12 saved high +20 saved low.
     * Its caller's saved LR is original SP+f4, Frame R4 is SP+e4. */
    push {r4,lr}
    ldr r4,[sp,#0xec]
    ldr r12,[sp,#0xfc]
    push {r4,r12}
    bl pc_native_retention_allocate
    add sp,sp,#8
    pop {r4,pc}
retention_take_prepared:
    pop {r12,lr}
    msr APSR_nzcvq,r12
    pop {r0,r1,r2,r3,r12,lr}
    ldr r3,[sp,#0xf4]
    push {r4,lr}
    ldr r4,[sp,#0xec]
    push {r4,r12}
    bl pc_native_retention_take_prepared
    add sp,sp,#8
    pop {r4,pc}
retention_raw_extra:
    pop {r12,lr}
    msr APSR_nzcvq,r12
    pop {r0,r1,r2,r3,r12,lr}
    mov r2,r4
    b pc_native_retention_raw_account_second
retention_prune:
    pop {r12,lr}
    msr APSR_nzcvq,r12
    pop {r0,r1,r2,r3,r12,lr}
    /* Original PUSH at47A2FC already owns the caller's return. */
    pop {r4,r5,r6,r7,lr}
    b pc_native_retention_prune
mr_applied:
    pop {r12,lr}
    msr APSR_nzcvq,r12
    pop {r0,r1,r2,r3,r12,lr}
    b pc_mr_gateway_applied
mr_copy:
    pop {r12,lr}
    msr APSR_nzcvq,r12
    pop {r0,r1,r2,r3,r12,lr}
    b pc_mr_gateway_copy
mr_first_result:
    mov r0,r4
    mov r1,r6
    mov r2,r8
    bl pc_mr_gateway_first_result
    b mr_store_return
mr_first_complete:
    mov r2,r0
    mov r0,r5
    mov r1,r4
    bl pc_mr_gateway_first_complete
    b mr_store_return
mr_second_complete:
    mov r2,r0
    mov r3,r1
    mov r0,r11
    mov r1,r8
    bl pc_mr_gateway_second_complete
    b mr_store_return
mr_mode_clear:
    bl pc_mr_gateway_mode_clear
    pop {r12,lr}
    msr APSR_nzcvq,r12
    pop {r0,r1,r2,r3,r12,lr}
    /* Its original PUSH at B0DA58 already saved the caller's return. */
    ldr pc,=0xb0da75
mr_store_return:
    pop {r12,lr}
    msr APSR_nzcvq,r12
    pop {r0,r1,r2,r3,r12,pc}
.size cp_precapture_parameter_dispatch_native,.-cp_precapture_parameter_dispatch_native

/* Original C2 prune, after its now-hooked prologue. This is the disabled
 * path, with the same saved registers and original return as before. */
.arm
.global pc_native_retention_original_prune
.hidden pc_native_retention_original_prune
.type pc_native_retention_original_prune,%function
pc_native_retention_original_prune:
    push {r4,r5,r6,r7,lr}
    add r7,sp,#0xc
    str fp,[sp,#-4]!
    ldr pc,=0x47a305
.size pc_native_retention_original_prune,.-pc_native_retention_original_prune
