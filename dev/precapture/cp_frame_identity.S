.syntax unified
.thumb
.section .text
.global precapture_identity_record
.type precapture_identity_record,%function
.thumb_func
precapture_identity_record:
    /* Existing source-qualified wrapper saved original caller R4 at SP+24.
     * R4 inside that wrapper now holds the original APSR for restoration.
     * This bridge is part of the owned rodata payload,not extra tail code.
     */
    ldr r1,[sp,#24]
    b.w precapture_identity_capture
.size precapture_identity_record,.-precapture_identity_record
.section .note.GNU-stack,"",%progbits
