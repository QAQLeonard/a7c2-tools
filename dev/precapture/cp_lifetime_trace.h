#ifndef PC_CP_LIFETIME_TRACE_H
#define PC_CP_LIFETIME_TRACE_H
#include "cp_control_state.h"
#define PC_CP_LIFETIME_BASE 0x1b87c00u
#define PC_CP_LIFETIME_BYTES 1024u
#define PC_CP_LIFETIME_MAGIC 0x314c4350u
#define PC_CP_LIFETIME_CAPACITY 24u
#define PC_CP_LIFETIME_QUERY 0x31544c51u
#define PC_CP_LIFETIME_REPLY 0x31544c52u
enum pc_cp_lifetime_phase {PC_CP_LIFE_CAPTURED=1,PC_CP_LIFE_REFERENCE_REMAINS,
    PC_CP_LIFE_FINAL_REFERENCE_RETURNED,PC_CP_LIFE_UNKNOWN};
struct pc_cp_lifetime_record {u32 serial,handle,sequence,kind,frame,frame_count,identity;
    u32 pre_owners_pins;int native_status;u32 phase;};
struct pc_cp_lifetime {u32 magic,nonce,lock,fault,count,serial,reserved[2];
    struct pc_cp_lifetime_record records[PC_CP_LIFETIME_CAPACITY];u32 padding[8];};
_Static_assert(sizeof(struct pc_cp_lifetime)==1024,"owned CP lifetime region");
void precapture_lifetime_initialize(u32 nonce);
void precapture_lifetime_capture(const u8 *frame);
int precapture_lifetime_drop(u32 handle);
int precapture_lifetime_query(const u8 *,u32,u32);
#endif
