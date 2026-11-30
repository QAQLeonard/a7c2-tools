.syntax unified
.arm
.section .text.cp_resident_s2_release_initialize,"ax",%progbits
.align 2
/* C2 S2 reserves20 bytes. Only SP+0..8 are written before475FAA.
 * SP+19 is consumed here before native job packing reuses SP+16..19.
 * Its initialized lifetime is exactly this S2 invocation. */
.global cp_resident_s2_release_initialize
.type cp_resident_s2_release_initialize,%function
cp_resident_s2_release_initialize:
    sub sp,sp,#0x14
    push {r0,r1,r2,r3,r12,lr}
    mov r12,#0
    strb r12,[sp,#43]
    pop {r0,r1,r2,r3,r12,lr}
    ldr r5,[r0]
    ldr r12,=0x475da5
    bx r12
.size cp_resident_s2_release_initialize,.-cp_resident_s2_release_initialize
.ltorg

.section .text.cp_resident_s2_release_early,"ax",%progbits
.align 2
.global cp_resident_s2_release_early
.type cp_resident_s2_release_early,%function
cp_resident_s2_release_early:
    push {r2,r3,r4,r6,r7,r8,r9,r10,r11,lr}
    mov r3,r1
    mov r1,r0
    mov r0,r5
    mov r2,r8
    bl pc_native_s2_release_early
    strb r1,[sp,#59]
    pop {r2,r3,r4,r6,r7,r8,r9,r10,r11,lr}
    bx lr
.size cp_resident_s2_release_early,.-cp_resident_s2_release_early
.ltorg

.section .text.cp_resident_s2_release_late,"ax",%progbits
.align 2
.global cp_resident_s2_release_late
.type cp_resident_s2_release_late,%function
cp_resident_s2_release_late:
    push {r0,r1,r2,r3,r12,lr}
    ldrb r1,[sp,#43]
    mov r0,r5
    bl pc_native_s2_release_late
    pop {r0,r1,r2,r3,r12,lr}
    movw r0,#0xab08
    ldr r12,=0x475faf
    bx r12
.size cp_resident_s2_release_late,.-cp_resident_s2_release_late
.ltorg
