/* Origin-accessor call in the qualified native CAP loop. Ordinary messages
 * tail-call the original accessor; private40f0 returns to the original free. */
.syntax unified
.arm
.text
.global cp_precapture_release_native
.hidden cp_precapture_release_native
.type cp_precapture_release_native,%function
cp_precapture_release_native:
    push {r0,r1,r2,r3,r12,lr}
#if PRECAPTURE_FLIGHT_RECORDER
    bl precapture_flight_native_message
    ldr r0,[sp]
#endif
    ldrh r1,[r0,#2]
    movw r2,#0x40f0
    cmp r1,r2
    beq 1f
    pop {r0,r1,r2,r3,r12,lr}
    ldr r12,=0xbec02b
    bx r12
1:
    bl precapture_release_native_message
    pop {r0,r1,r2,r3,r12,lr}
    ldr r12,=0x459385
    bx r12
.size cp_precapture_release_native,.-cp_precapture_release_native
