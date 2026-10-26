#include "menu_event_queue.h"
#define LOAD(p) __atomic_load_n((p),__ATOMIC_ACQUIRE)
#define STORE(p,v) __atomic_store_n((p),(v),__ATOMIC_RELEASE)
int pc_menu_queue_fault(struct pc_menu_queue *q,u32 reason) {
    u32 zero=0;
    __atomic_compare_exchange_n(&q->fault,&zero,reason,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE);
    return -5;
}
int pc_menu_queue_begin(struct pc_menu_queue *q) {
    const volatile u8 *p=(const volatile u8 *)q;
    for(u32 i=0;i<sizeof(*q);i++)if(p[i])return -16;
    for(u32 i=0;i<PC_MENU_CAPACITY;i++)q->slot[i].sequence=i;
    STORE(&q->ready,1);return 1;
}
int pc_menu_queue_reserve(struct pc_menu_queue *q,const u8 *p,u32 *ticket) {
    if(!p||!ticket||LOAD(&q->ready)!=1)return -22;
    if(LOAD(&q->fault))return -5;
    u32 pos=LOAD(&q->enqueue);
    for(u32 tries=0;tries<32;tries++) {
        if(pos>=0x7ffffff0u)return pc_menu_queue_fault(q,3);
        struct pc_menu_slot *s=&q->slot[pos%PC_MENU_CAPACITY];
        u32 sequence=LOAD(&s->sequence);
        if(sequence==pos) {
            if(!__atomic_compare_exchange_n(&q->enqueue,&pos,pos+1,0,
                __ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))continue;
            for(u32 i=0;i<8;i++)s->payload[i]=p[i];
            *ticket=pos;return 1;
        }
        if((int)(sequence-pos)<0) {
            pc_menu_queue_fault(q,1);return -28;
        }
        pos=LOAD(&q->enqueue);
    }
    return pc_menu_queue_fault(q,2);
}
int pc_menu_queue_publish(struct pc_menu_queue *q,u32 ticket) {
    if(LOAD(&q->ready)!=1||ticket>=LOAD(&q->enqueue)||ticket<LOAD(&q->dequeue))
        return pc_menu_queue_fault(q,4);
    struct pc_menu_slot *s=&q->slot[ticket%PC_MENU_CAPACITY];
    u32 expected=ticket;
    if(!__atomic_compare_exchange_n(&s->sequence,&expected,ticket+1,0,
        __ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))return pc_menu_queue_fault(q,4);
    return LOAD(&q->fault)?-5:1;
}
int pc_menu_queue_peek(struct pc_menu_queue *q,u8 *p) {
    if(LOAD(&q->ready)!=1)return 0;
    if(LOAD(&q->fault))return -5;
    u32 pos=LOAD(&q->dequeue);
    struct pc_menu_slot *s=&q->slot[pos%PC_MENU_CAPACITY];
    if(LOAD(&s->sequence)!=pos+1)return 0;
    for(u32 i=0;i<8;i++)p[i]=s->payload[i];
    return 1;
}
void pc_menu_queue_pop(struct pc_menu_queue *q) {
    u32 pos=LOAD(&q->dequeue);
    STORE(&q->slot[pos%PC_MENU_CAPACITY].sequence,pos+PC_MENU_CAPACITY);
    STORE(&q->dequeue,pos+1);
}
