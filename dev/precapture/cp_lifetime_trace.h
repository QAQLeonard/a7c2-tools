#ifndef PC_CP_LIFETIME_TRACE_H
#define PC_CP_LIFETIME_TRACE_H
#include "cp_control_state.h"
#define PC_CP_LIFETIME_BASE 0x1b87da0u
#define PC_CP_LIFETIME_BYTES 608u
#define PC_CP_LIFETIME_MAGIC 0x314c4350u
#define PC_CP_LIFETIME_CAPACITY 16u
#define PC_CP_LIFETIME_QUERY 0x32544c51u
#define PC_CP_LIFETIME_ACK 0x32544c41u
#define PC_CP_LIFETIME_REPLY 0x32544c52u
#define PC_CP_LIFETIME_SUMMARY 0x32534c43u
enum pc_cp_lifetime_intent {PC_CP_INTENT_UNKNOWN,PC_CP_INTENT_DISCARD,PC_CP_INTENT_SAVE};
enum pc_cp_lifetime_phase {PC_CP_LIFE_CAPTURED=1,PC_CP_LIFE_REFERENCE_REMAINS,
    PC_CP_LIFE_FINAL_REFERENCE_RETURNED,PC_CP_LIFE_UNKNOWN};
struct pc_cp_lifetime_record {u32 serial,handle,sequence,kind,save_intent,frame_count,reference_count;
    u32 pre_owners_pins;int native_status;u32 phase;};
struct pc_cp_lifetime_entry {u32 serial,handle,sequence,kind,frame_count,reference_count,owners_intent;int native_status;u32 phase;};
struct pc_cp_lifetime {u32 magic,nonce,lock,fault,count,serial,discarded,end_serial;
    struct pc_cp_lifetime_entry records[PC_CP_LIFETIME_CAPACITY];};
_Static_assert(sizeof(struct pc_cp_lifetime)==608,"owned CP lifetime region");
void precapture_lifetime_initialize(u32 nonce);
void precapture_lifetime_capture(const u8 *frame,u32 classify);
int precapture_lifetime_drop(u32 handle);
int precapture_lifetime_query(const u8 *,u32,u32);
#endif
