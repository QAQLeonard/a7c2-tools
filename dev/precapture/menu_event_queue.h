/* Bounded process-lifetime menu journal;not a camera message transport.
 * Multiple producers reserve before original delivery,publish after return.
 * One module-serialized consumer never passes an unpublished earlier event.
 * Unknown/overflow/sequence exhaustion retain storage until process exit.
 */
#ifndef PRECAPTURE_MENU_EVENT_QUEUE_H
#define PRECAPTURE_MENU_EVENT_QUEUE_H
#include "cp_control_state.h"
#define PC_MENU_CAPACITY 16u
struct pc_menu_slot {u32 sequence;u8 payload[8];u32 reserved;};
struct pc_menu_queue {u32 ready,enqueue,dequeue,fault;struct pc_menu_slot slot[PC_MENU_CAPACITY];};
struct pc_menu_queue_view {u32 ready,enqueue,dequeue,fault;};
_Static_assert(sizeof(struct pc_menu_queue)==272,"menu queue storage ABI");
int pc_menu_queue_begin(struct pc_menu_queue *);
int pc_menu_queue_reserve(struct pc_menu_queue *,const u8 *,u32 *);
int pc_menu_queue_publish(struct pc_menu_queue *,u32);
int pc_menu_queue_peek(struct pc_menu_queue *,u8 *);
void pc_menu_queue_pop(struct pc_menu_queue *);
int pc_menu_queue_fault(struct pc_menu_queue *,u32);
/* Private callback helpers;not new dynamic exports. */
int precapture_module_menu_reserve(const u8 *,u32 *);
int precapture_module_menu_publish(u32);
#endif
