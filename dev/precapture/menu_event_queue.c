#include "menu_event_queue.h"
#define PC_Q_PREFIX pc_menu_queue_
#define PC_Q_TYPE struct pc_menu_queue
#define PC_Q_SLOT struct pc_menu_slot
#define PC_Q_CAPACITY PC_MENU_CAPACITY
#define PC_Q_BYTES 8u
#include "bounded_event_queue.inc"
