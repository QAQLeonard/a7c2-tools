.syntax unified
.thumb

/* C2 shutter-encoding bridge at the original primary call.
 * C2 publishes its effective ordinary shutter through 40B1 (0/1),
 * whereas A1's primary decision consumes the 40CE encoding (1/2).
 * Derive that decision input from 40B1; the inactive C2 40CE is unrelated.
 * Only a mode1/marker2 Frame carrying its own enabled snapshot and native
 * 40B1 electronic state may take the primary branch used by A1 prequeue.
 * This converts only the pre-capture decision input, not the sensor's
 * hardware capability. Never store a replacement 40CE value or model flag.
 */
.section .text.cp_resident_primary_parameter,"ax",%progbits
.align 2
.global cp_resident_primary_parameter
.hidden cp_resident_primary_parameter
.type cp_resident_primary_parameter,%function
.thumb_func
cp_resident_primary_parameter:
    push.w {r0,r1,r2,r3,r12,lr}
    ldr.w r1,[r6,#0x1f0]
    cmp r1,#1
    bne .Loriginal
    movw r1,#0x66c8
    ldr r1,[r6,r1]
    cmp r1,#2
    bne .Loriginal
    ldr.w r1,[r0,#0x4c8]
    cmp r1,#1
    bne .Loriginal
    /* A private header exists only after the constructor attached its
     * own node. Ordinary/unbound Frames must not call the sidecar lock. */
    ldr r1,[r6,#-24]
    movw r2,#0x4510
    movt r2,#0x270
    cmp r1,r2
    bne .Loriginal
    movw r1,#0x4b4a
    movt r1,#0x1aa
    ldrh r1,[r1,#4]
    cbnz r1,.Loriginal
    movw r12,#0x0424
    movt r12,#0x270
    blx r12                     /* existing precapture_feature_parameters */
    mov r1,r6
    movw r12,#0x3f08
    movt r12,#0x270
    blx r12                     /* existing pc_parameter_header_enabled */
    cbz r0,.Loriginal
    pop.w {r0,r1,r2,r3,r12,lr}
    /* Reproduce the original producer's frame and argument setup, then
     * enter its shutter comparison with a converted input. The native
     * comparison, primary-result branch, tail and epilogue all run.
     * Restoring SP first preserves the original fifth argument at R7+8. */
    push {r4,r5,r6,r7,lr}
    add r7,sp,#12
    push.w {r8,r9,r10,r11}
    sub sp,sp,#4
    movw r6,#0x4b4a
    mov r4,r0
    mov r5,r3
    mov r10,r2
    mov r8,r1
    movt r6,#0x1aa
    /* AP 352BDE4 resolves ordinary/interval settings into 40B1=0/1.
     * Translate that resolved value to mechanical1/electronic2 locally.
     * Resume after the 40CE load, before the original comparisons; no
     * global setting, Frame header, bank, SDK or class field is patched. */
    ldr.w r0,[r4,#0x4c8]
    adds r0,r0,#1
    movw r12,#0xabf7
    movt r12,#0x8c
    bx r12
.Loriginal:
    pop.w {r0,r1,r2,r3,r12,lr}
    movw r12,#0xabd5
    movt r12,#0x8c
    bx r12
.size cp_resident_primary_parameter,.-cp_resident_primary_parameter
