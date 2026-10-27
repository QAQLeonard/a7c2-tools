#ifndef PRECAPTURE_RECEIPT_EVENT_QUEUE_H
#define PRECAPTURE_RECEIPT_EVENT_QUEUE_H
#include "cp_control_state.h"
#define PC_RECEIPT_CAPACITY 16u
struct pc_receipt_slot {u32 sequence;u8 payload[88];u32 reserved;};
struct pc_receipt_queue {u32 ready,enqueue,dequeue,fault;struct pc_receipt_slot slot[PC_RECEIPT_CAPACITY];};
_Static_assert(sizeof(struct pc_receipt_queue)==1552,"native receipt journal ABI");
int pc_receipt_queue_begin(struct pc_receipt_queue *);
int pc_receipt_queue_reserve(struct pc_receipt_queue *,const u8 *,u32 *);
int pc_receipt_queue_publish(struct pc_receipt_queue *,u32);
int pc_receipt_queue_peek(struct pc_receipt_queue *,u8 *);
void pc_receipt_queue_pop(struct pc_receipt_queue *);
int pc_receipt_queue_fault(struct pc_receipt_queue *,u32);
int precapture_module_finish_reserve(const u8 *,u32 *);
int precapture_module_finish_publish(u32);
__UINTPTR_TYPE__ precapture_module_finish_original(void);
#endif
