/* Replace only original4A9CF0's LDRB result with the software admission
 * predicate. Preserve the physical snapshot byte and the original mode
 * checks, register scene, stack and flags at4A9CF4. */
.syntax unified
.arm
.text
.align 2
.global cp_resident_classification_gate
.type cp_resident_classification_gate,%function
cp_resident_classification_gate:
    push {r0,r2,r3,r4,r12,lr}
    mrs r4,apsr
    push {r4,lr}
    mov r0,r10
    ldrb r1,[r0,#0xa0d]
    bl pc_native_timeshift_classification
    mov r1,r0
    pop {r4,lr}
    msr APSR_nzcvq,r4
    pop {r0,r2,r3,r4,r12,lr}
    ldr pc,=0x4a9cf5
.size cp_resident_classification_gate,.-cp_resident_classification_gate

/* Share the existing twelve-byte BOOT profile slot with the RAW descriptor
 * queries. The original callers carry Frame in R4, R10 or R5; the existing
 * profile caller retains its ABI. Do not extend the slot into S1 at112380. */
.align 2
.global cp_resident_sensor_gate
.type cp_resident_sensor_gate,%function
cp_resident_sensor_gate:
    push {r0,r12}
    mrs r0,apsr
    ldr r12,=0x4913ab
    cmp lr,r12
    beq .Lquery_r4
    ldr r12,=0x491885
    cmp lr,r12
    beq .Lquery_r10
    ldr r12,=0x4947a5
    cmp lr,r12
    beq .Lquery_r4
    ldr r12,=0x497257
    cmp lr,r12
    beq .Lquery_r5
    b .Lsensor_profile
.Lquery_r4:
    msr APSR_nzcvq,r0
    pop {r0,r12}
    mov r12,r4
    b .Lframe_query
.Lquery_r10:
    msr APSR_nzcvq,r0
    pop {r0,r12}
    mov r12,r10
    b .Lframe_query
.Lquery_r5:
    msr APSR_nzcvq,r0
    pop {r0,r12}
    mov r12,r5
    b .Lframe_query
.Lsensor_profile:
    msr APSR_nzcvq,r0
    pop {r0,r12}
    b cp_resident_sensor_profile
.Lframe_query:
    push {r4-r8,lr}
    mov r4,r12
    mov r5,r0
    mov r6,r1
    mov r7,r2
    mov r8,r3
    cmp r5,#4
    bne .Lnative_query
    ldrb r0,[r4,#0xa0d]
    cmp r0,#0
    bne .Lnative_query
    mov r0,r4
    mov r1,#0
    bl pc_native_timeshift_classification
    cmp r0,#0
    movne r5,#0
.Lnative_query:
    mov r0,r5
    mov r1,r6
    mov r2,r7
    mov r3,r8
    ldr r12,=0x4a8e49
    blx r12
    pop {r4-r8,pc}
.size cp_resident_sensor_gate,.-cp_resident_sensor_gate
