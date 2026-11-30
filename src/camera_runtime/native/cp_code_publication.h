#ifndef CAMERA_CP_CODE_PUBLICATION_H
#define CAMERA_CP_CODE_PUBLICATION_H
#include "cp_heap_region.h"
enum cp_code_phase {CP_CODE_EMPTY,CP_CODE_WRITING,CP_CODE_CLEANING,CP_CODE_MAPPING,
    CP_CODE_TLB,CP_CODE_INSTRUCTION,CP_CODE_READY,CP_CODE_DRAINING,CP_CODE_RESTORING,
    CP_CODE_RELEASED,CP_CODE_FAULT};
struct cp_code_mapping {hr_u32 physical,flags;};
struct cp_code_operations {
    const struct cp_heap_operations *heap;
    int (*mapping)(hr_u32,struct cp_code_mapping *);
    void (*clean)(hr_u32,hr_u32);
    int (*protect)(hr_u32,hr_u32,hr_u32);
    int (*tlb)(hr_u32,hr_u32,hr_u32);
    int (*instructions)(hr_u32,hr_u32,hr_u32);
};
struct cp_code_publication {
    struct cp_heap_region *lease;
    const struct cp_code_operations *operations;
    hr_u32 nonce,payload_bytes,page_bytes,copied,core_mask,physical,data_flags,phase,references;
    int error;
};
/* Serialized owner task only; other callbacks acquire/return references via
 * that task. The separately allocated lease must contain full owned pages.
 * This manager never modifies a camera/image resource or publishes RWX. */
int cp_code_begin(struct cp_code_publication *,struct cp_heap_region *,const struct cp_code_operations *,
    hr_u32 nonce,hr_u32 payload_bytes,hr_u32 core_mask);
int cp_code_write(struct cp_code_publication *,hr_u32 offset,const void *,hr_u32 bytes);
int cp_code_seal(struct cp_code_publication *);
int cp_code_enter(struct cp_code_publication *,hr_u32 export_offset,hr_u32 *entry);
int cp_code_leave(struct cp_code_publication *);
int cp_code_drain(struct cp_code_publication *);
int cp_code_release(struct cp_code_publication *);
#endif
