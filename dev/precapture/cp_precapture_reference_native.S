/* Called only by the qualified recording-reference window at4b555a.
 * Original S1 registers carry pressed/sequence/timestamp. The queue adapter
 * retains C2's request/duplicate/history ordering and adds donor notices in
 * the actual native async callback, never at enqueue time. */
.syntax unified
.arm
.text
.global cp_precapture_reference_native
.hidden cp_precapture_reference_native
.type cp_precapture_reference_native,%function
cp_precapture_reference_native:
    push {r0,r1,r2,r3,r12,lr}
    /* Preserve C2's original subtype13 exclusion. PreCap and MainCap
     * notifications are separate; the latter must not open on half press. */
    cmp r9,#13
    beq 2f
    ldr r0,=0x1a533a4
    ldrb r0,[r0,#0xf1]
    mov r1,r6
    ldr r2,[r5,#0xc]
    ldrb r2,[r2,#0x2d]
    bl cp_precapture_reference
    tst r0,#1
    beq 2f
    ldr r0,[r5,#0xc]
    mov r1,r8
    cmp r6,#0
    beq 1f
    mov r2,r10
    bl precapture_native_record_request_start
    b 2f
1:
    bl precapture_native_record_request_stop
2:
    pop {r0,r1,r2,r3,r12,pc}
.size cp_precapture_reference_native,.-cp_precapture_reference_native
