.syntax unified
.thumb
.text
.global precapture_hook_capture_lifetime
.type precapture_hook_capture_lifetime,%function
.thumb_func
precapture_hook_capture_lifetime:
    push {r0,r1,r2,r3,r12,lr}
    mrs r12,apsr
    push {r12,lr}
    ldr r0,[r1]
    movs r1,#0
    bl precapture_lifetime_capture
    pop {r12,lr}
    msr APSR_nzcvq,r12
    pop {r0,r1,r2,r3,r12,lr}
    ldr pc,=0x479fc9
.size precapture_hook_capture_lifetime,.-precapture_hook_capture_lifetime
.global precapture_hook_saved_lifetime
.type precapture_hook_saved_lifetime,%function
.thumb_func
precapture_hook_saved_lifetime:
    push {r0,r1,r2,r3,r12,lr}
    mrs r12,apsr
    push {r12,lr}
    ldr r0,[r0]
    movs r1,#1
    bl precapture_lifetime_capture
    pop {r12,lr}
    msr APSR_nzcvq,r12
    pop {r0,r1,r2,r3,r12,lr}
    ldr pc,=0x485d29
.size precapture_hook_saved_lifetime,.-precapture_hook_saved_lifetime
.global precapture_hook_drop_lifetime
.type precapture_hook_drop_lifetime,%function
.thumb_func
precapture_hook_drop_lifetime:
    b.w precapture_lifetime_drop
.size precapture_hook_drop_lifetime,.-precapture_hook_drop_lifetime
.global precapture_lifetime_original_drop
.type precapture_lifetime_original_drop,%function
.thumb_func
precapture_lifetime_original_drop:
    push {r4,r5,r6,r7,lr}
    add r7,sp,#12
    ldr pc,=0xc1ebdb
.size precapture_lifetime_original_drop,.-precapture_lifetime_original_drop
