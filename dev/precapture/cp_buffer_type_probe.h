/* Read-only metadata observation after the selector0 getter. No RAW lease. */
#ifndef PRECAPTURE_BUFFER_TYPE_PROBE_H
#define PRECAPTURE_BUFFER_TYPE_PROBE_H
#include "cp_control_state.h"
#define PC_TYPE_MAGIC 0x33545250u
/* Finished phase packs the bounded24-bit kind above its low8-bit phase. */
struct pc_type_state { u32 magic,phase,nonce,handle,call_word,kind; };
_Static_assert(sizeof(struct pc_type_state)==24,"buffer-type trace ABI");
void precapture_type_prepare(void);
void precapture_type_record(u32 handle);
#endif
