/* Two stable ARM entries: original candidate selection and C2's legacy
 * reference notice. Native callers supply the original owner in R5. */
.syntax unified
.arm
.text
.global cp_precapture_arbitration_native
.hidden cp_precapture_arbitration_native
.type cp_precapture_arbitration_native,%function
cp_precapture_arbitration_native:
    b 1f
    b cp_precapture_legacy_notice
1:
    push {r1,r2,r3,r4,r12,lr}
    mov r1,r5
    bl cp_precapture_select_native
    pop {r1,r2,r3,r4,r12,pc}
.size cp_precapture_arbitration_native,.-cp_precapture_arbitration_native
