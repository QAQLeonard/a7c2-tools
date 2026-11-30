#ifndef CP_NATIVE_MR_BUFFERS_H
#define CP_NATIVE_MR_BUFFERS_H
#include "cp_control_state.h"

enum pc_mr_image_kind { PC_MR_CONTROL_IMAGE=0, PC_MR_WORK_IMAGE=1 };
/* Three native parameter slots, two committed slots and one reader image.
 * Only the two added donor MR bytes live here. Native layouts/strides stay
 * unchanged; ordinary completion flags remain in the original images. */
#define PC_MR_IMAGE_SLOTS 6u
struct pc_mr_buffer_flags {u8 flags[2][PC_MR_IMAGE_SLOTS];};
u8 *pc_mr_native_image_flag(struct pc_mr_buffer_flags *state,u32 kind,u32 address);
int pc_mr_native_image_copy(struct pc_mr_buffer_flags *state,u32 kind,
    u32 destination,u32 source,u32 native_bytes);
int pc_mr_native_images_clear(struct pc_mr_buffer_flags *state,
    u32 control_image,u32 work_image);
#endif
