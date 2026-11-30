/* Observation only: never owns/frees CP pixels or acknowledges controller
 * completion. Tickets are process-lifetime,not the native five-bit epoch. */
#ifndef PC_NATIVE_TRACE_H
#define PC_NATIVE_TRACE_H
#include "cp_control_state.h"
#include "writer_receipt.h"
#include "cp_lifetime_trace.h"
#define PC_TRACE_CAPACITY 64u
#define PC_TRACE_QUEUE_CAPACITY 32u
struct pc_trace_packet {u32 kind;int status;u8 body[88];};
struct pc_trace_slot {u32 sequence;struct pc_trace_packet packet;};
struct pc_trace_record {
    u32 ticket,raw_count,raw_keys[2],key_count,ack_mask,error,returned;
    wf_tick raw_info[2];struct pc_writer_key keys[4];
    u32 cp_serial[2],cp_sequence[2],cp_frame_count[2],cp_reference_count[2],cp_final_mask,complete,cp_ack_mask;
};
struct pc_trace_view {u32 abi,fault,enqueue,dequeue,record_count,finished,unmatched,completed;
    wf_tick nonce;u32 cp_total,cp_discarded,cp_end_serial,cp_unresolved,cp_acknowledged,terminal,retired_records,retired_files;};
struct pc_trace {
    u32 ready,enqueue,dequeue,fault,count,finished,unmatched,retired_records;
    wf_tick nonce;
    struct pc_trace_slot slots[PC_TRACE_QUEUE_CAPACITY];
    struct pc_trace_record records[PC_TRACE_CAPACITY];
    u32 cp_total,cp_discarded,cp_end_serial,cp_unresolved,cp_acknowledged,retired_files;
    wf_tick rejected_raw;
};
int pc_trace_begin(struct pc_trace *,wf_tick);
int pc_trace_record_reserve(struct pc_trace *,const u8 *,u32 *);
int pc_trace_record_return(struct pc_trace *,u32,int,const u8 *);
int pc_trace_finish_reserve(struct pc_trace *,const u8 *,u32 *);
int pc_trace_publish(struct pc_trace *,u32);
int pc_trace_pump(struct pc_trace *);
int pc_trace_lifetime(struct pc_trace *,const struct pc_cp_lifetime_record *);
int pc_trace_acknowledge(struct pc_trace *,u32 serial);
int pc_trace_snapshot(const struct pc_trace *,struct pc_trace_view *,struct pc_trace_record *,u32);
#endif
