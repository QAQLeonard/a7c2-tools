#include "receipt_event_queue.h"
#define PC_Q_PREFIX pc_receipt_queue_
#define PC_Q_TYPE struct pc_receipt_queue
#define PC_Q_SLOT struct pc_receipt_slot
#define PC_Q_CAPACITY PC_RECEIPT_CAPACITY
#define PC_Q_BYTES 88u
#include "bounded_event_queue.inc"
