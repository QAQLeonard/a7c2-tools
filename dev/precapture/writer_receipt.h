/* Correlate observed original MPR submissions and AP notifications.
 * The binding MUST establish that the original MPR RawInfo belongs to the
 * pending retained frame. This component cannot derive a CP lease from a
 * RawInfo pointer,issue a write,certify durability or release a native object.
 */
#ifndef PRECAPTURE_WRITER_RECEIPT_H
#define PRECAPTURE_WRITER_RECEIPT_H
#include "capture_workflow.h"
#define PC_WRITER_HISTORY 512u
#define PC_WRITER_MAGIC 0x31525750u
#define PC_WRITER_EARLY 16u
#define PC_WRITER_RECORDSTILL_OUT_TAG 0x1du
#define PC_WRITER_FINISHED_EVENT 0x100cu
#define PC_WRITER_COUNTDOWN_EVENT 0x100du
enum pc_writer_phase {PC_WRITER_IDLE,PC_WRITER_RESERVED,PC_WRITER_BOUND,
    PC_WRITER_ACKED,PC_WRITER_UNKNOWN};
struct pc_writer_key {u32 media,record;};
struct pc_writer_event {struct pc_writer_key key;u32 error;};
/* result is the ORIGINAL MPR recordStillOutParam,not AP's normalized result.
 * Its first word is the native object tag0x1d;api_status is separate.
 */
struct pc_writer_binding {int api_status;u32 reserved;wf_tick raw_info;u8 result[40];};
/* Snapshots copied from the actual native MPR input and selected live RawInfo.
 * Original CP39e9a6/a05410 -> Liro/AP conversion puts Frame5adc at RawInfo120.
 * The pending lease must still OWN that handle;the native key's five-bit
 * generation is not a substitute for the controller's lifetime/generation.
 */
struct pc_writer_native_input {wf_tick raw_info;u8 request[0x150],raw[0x150];};
_Static_assert(sizeof(struct pc_writer_native_input)==680,"native RAW input ABI");
struct pc_writer_view {u32 phase,generation,ticket,lease,handle,keys,ack_mask,history_count;};
struct pc_writer {
    u32 magic,phase,generation,ticket,lease,handle,raw_slot,key_count,ack_mask,history_count;
    wf_tick raw_info;
    struct pc_writer_key keys[4],history[PC_WRITER_HISTORY];
    u32 early_count,raw_key;
    struct pc_writer_event early[PC_WRITER_EARLY];
};
int precapture_writer_reserve(struct pc_writer *,const struct wf_action *,const u8 *,u32);
int precapture_writer_reserve_native(struct pc_writer *,const struct wf_action *,
    const struct pc_writer_native_input *,u32);
int precapture_writer_bind(struct pc_writer *,const struct pc_writer_binding *);
int precapture_writer_notify(struct pc_writer *,const u8 *,u32);
/* event is the ORIGINAL dispatcher/slot identity,not payload[0]. Only a
 * qualified Finished source may acknowledge;Countdown never completes save.
 */
int precapture_writer_notify_event(struct pc_writer *,u32 event,const u8 *,u32);
int precapture_writer_check_completion(struct pc_writer *,const struct wf_completion *);
int precapture_writer_commit(struct pc_writer *,const struct wf_completion *);
int precapture_writer_view(const struct pc_writer *,struct pc_writer_view *);
_Static_assert(sizeof(struct pc_writer_binding)==56,"writer binding ABI");
_Static_assert(sizeof(struct pc_writer_view)==32,"writer view ABI");
_Static_assert(sizeof(struct pc_writer)==4376,"writer state ABI");
#endif
