/* Existing lifetime observation, in the fixed ARM resident code section.
 * Preserve original arguments/flags and tail-forward each native operation.
 */
.syntax unified
.arm
.text
.global cp_resident_capture_lifetime
.type cp_resident_capture_lifetime,%function
cp_resident_capture_lifetime:
    push {r0,r1,r2,r3,r12,lr}
    mrs r12,apsr
    push {r12,lr}
    ldr r0,[r1]
    mov r1,#0
    bl precapture_lifetime_capture
    pop {r12,lr}
    msr APSR_nzcvq,r12
    pop {r0,r1,r2,r3,r12,lr}
    ldr r12,=0x479fc9
    bx r12
.size cp_resident_capture_lifetime,.-cp_resident_capture_lifetime
.global cp_resident_saved_lifetime
.type cp_resident_saved_lifetime,%function
cp_resident_saved_lifetime:
    push {r0,r1,r2,r3,r12,lr}
    mrs r12,apsr
    push {r12,lr}
    ldr r0,[r0]
    mov r1,#1
    bl precapture_lifetime_capture
    pop {r12,lr}
    msr APSR_nzcvq,r12
    pop {r0,r1,r2,r3,r12,lr}
    ldr r12,=0x485d29
    bx r12
.size cp_resident_saved_lifetime,.-cp_resident_saved_lifetime
.global cp_resident_drop_lifetime
.type cp_resident_drop_lifetime,%function
cp_resident_drop_lifetime:
    b precapture_lifetime_drop
.size cp_resident_drop_lifetime,.-cp_resident_drop_lifetime
.global precapture_lifetime_original_drop
.hidden precapture_lifetime_original_drop
.type precapture_lifetime_original_drop,%function
precapture_lifetime_original_drop:
    push {r4,r5,r6,r7,lr}
    add r7,sp,#12
    ldr r12,=0xc1ebdb
    bx r12
.size precapture_lifetime_original_drop,.-precapture_lifetime_original_drop
