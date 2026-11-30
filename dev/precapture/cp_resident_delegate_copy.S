.syntax unified
.thumb

/* A native constructor copies five delegate words. The sidecar wrapper at
 * 02704510 belongs to its source Frame, so copy its saved native four words;
 * the fifth native word and every other live register remain unchanged.
 * Addresses are pinned by fixed-sections/layout.json. No allocation occurs. */
.macro native_delegate_words
    push.w {r0,r12}
    mrs r0,apsr
    ldm.w r9,{r1,r2,r3,r5,r6}
    movw r12,#0x4510
    movt r12,#0x270
    cmp r1,r12
    bne 1f
    add.w r12,r3,#40
    ldm.w r12,{r1,r2,r3,r5}
1:  msr APSR_nzcvq,r0
    pop.w {r0,r12}
.endm

.section .text.cp_resident_delegate_copy_A,"ax",%progbits
.align 2
.global cp_resident_delegate_copy_A
.hidden cp_resident_delegate_copy_A
.type cp_resident_delegate_copy_A,%function
.thumb_func
cp_resident_delegate_copy_A:
    native_delegate_words
    add.w r0,r11,#8
    ldr.w pc,.Lreturn_A
.size cp_resident_delegate_copy_A,.-cp_resident_delegate_copy_A

.section .text.cp_resident_delegate_copy_B,"ax",%progbits
.align 2
.global cp_resident_delegate_copy_B
.hidden cp_resident_delegate_copy_B
.type cp_resident_delegate_copy_B,%function
.thumb_func
cp_resident_delegate_copy_B:
    native_delegate_words
    add.w r0,r4,#8
    stm r0!,{r1,r2,r3,r5,r6}
    ldr.w pc,.Lreturn_B
.size cp_resident_delegate_copy_B,.-cp_resident_delegate_copy_B

.section .rodata.pc_delegate_copy_returns,"a",%progbits
.align 2
.Lreturn_A: .word 0x473b89
.Lreturn_B: .word 0x473cb9
