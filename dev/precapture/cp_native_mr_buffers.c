#include "cp_native_mr_buffers.h"

/* Bindings from original C2 getters8771FC/8771AE,876F8E/876F84 and
 * 877A12/877A08. Selector strides and original commit/reader copy lengths
 * are7E8/3D4. Do not import donor7EC/424 or use another object's7BE/40D. */
static int image_index(u32 kind,u32 address){
    u32 first,committed,reader,stride;
    if(kind==PC_MR_CONTROL_IMAGE){
        first=0x200b5a0u;committed=0x1868ae0u;reader=0x2013da8u;stride=0x7e8u;
    }else if(kind==PC_MR_WORK_IMAGE){
        first=0x1869ab4u;committed=0x1868330u;reader=0x186bf24u;stride=0x3d4u;
    }else return -1;
    for(u32 i=0;i<3u;i++)if(address==first+i*stride)return (int)i;
    for(u32 i=0;i<2u;i++)if(address==committed+i*stride)return (int)(i+3u);
    return address==reader?5:-1;
}
u8 *pc_mr_native_image_flag(struct pc_mr_buffer_flags *state,u32 kind,u32 address){
    int index=image_index(kind,address);
    return index<0?(void*)0:&state->flags[kind][index];
}
int pc_mr_native_image_copy(struct pc_mr_buffer_flags *state,u32 kind,
    u32 destination,u32 source,u32 native_bytes){
    if(kind>PC_MR_WORK_IMAGE)return -22;
    /* Partial native writes are NOT full-image commits and must not copy
     * the new MR byte. The control reader's low-mask1 path only copies its
     * original7E6 byte; it never reaches a full native memcpy. */
    if(native_bytes!=(kind==PC_MR_CONTROL_IMAGE?0x7e8u:0x3d4u))return 0;
    u8 *to=pc_mr_native_image_flag(state,kind,destination);
    u8 *from=pc_mr_native_image_flag(state,kind,source);
    if(!to||!from)return -22;
    *to=*from;return 0;
}
int pc_mr_native_images_clear(struct pc_mr_buffer_flags *state,
    u32 control_image,u32 work_image){
    u8 *first=pc_mr_native_image_flag(state,PC_MR_CONTROL_IMAGE,control_image);
    u8 *second=pc_mr_native_image_flag(state,PC_MR_WORK_IMAGE,work_image);
    if(!first||!second)return -22;
    *first=0;*second=0;return 0;
}
