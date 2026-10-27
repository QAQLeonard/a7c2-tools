/* Shared bounded reserve/publish queue implementation. Instantiated for
 * menu snapshots and complete native receipts;no device or thread operation.
 */
#define PC_Q_JOIN_INNER(a,b) a##b
#define PC_Q_JOIN(a,b) PC_Q_JOIN_INNER(a,b)
#define PC_Q_FN(name) PC_Q_JOIN(PC_Q_PREFIX,name)
#define LOAD(p) __atomic_load_n((p),__ATOMIC_ACQUIRE)
#define STORE(p,v) __atomic_store_n((p),(v),__ATOMIC_RELEASE)
int PC_Q_FN(fault)(PC_Q_TYPE *q,u32 reason) {
    u32 zero=0;
    __atomic_compare_exchange_n(&q->fault,&zero,reason,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE);
    return -5;
}
int PC_Q_FN(begin)(PC_Q_TYPE *q) {
    const volatile u8 *p=(const volatile u8 *)q;
    for(u32 i=0;i<sizeof(*q);i++)if(p[i])return -16;
    for(u32 i=0;i<PC_Q_CAPACITY;i++)q->slot[i].sequence=i;
    STORE(&q->ready,1);return 1;
}
int PC_Q_FN(reserve)(PC_Q_TYPE *q,const u8 *p,u32 *ticket) {
    if(!p||!ticket||LOAD(&q->ready)!=1)return -22;
    if(LOAD(&q->fault))return -5;
    u32 pos=LOAD(&q->enqueue);
    for(u32 tries=0;tries<32;tries++) {
        if(pos>=0x7ffffff0u)return PC_Q_FN(fault)(q,3);
        PC_Q_SLOT *s=&q->slot[pos%PC_Q_CAPACITY];
        u32 sequence=LOAD(&s->sequence);
        if(sequence==pos) {
            if(!__atomic_compare_exchange_n(&q->enqueue,&pos,pos+1,0,
                __ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))continue;
            for(u32 i=0;i<PC_Q_BYTES;i++)s->payload[i]=p[i];
            *ticket=pos;return 1;
        }
        if((int)(sequence-pos)<0) {
            PC_Q_FN(fault)(q,1);return -28;
        }
        pos=LOAD(&q->enqueue);
    }
    return PC_Q_FN(fault)(q,2);
}
int PC_Q_FN(publish)(PC_Q_TYPE *q,u32 ticket) {
    if(LOAD(&q->ready)!=1||ticket>=LOAD(&q->enqueue)||ticket<LOAD(&q->dequeue))
        return PC_Q_FN(fault)(q,4);
    PC_Q_SLOT *s=&q->slot[ticket%PC_Q_CAPACITY];
    u32 expected=ticket;
    if(!__atomic_compare_exchange_n(&s->sequence,&expected,ticket+1,0,
        __ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))return PC_Q_FN(fault)(q,4);
    return LOAD(&q->fault)?-5:1;
}
int PC_Q_FN(peek)(PC_Q_TYPE *q,u8 *p) {
    if(LOAD(&q->ready)!=1)return 0;
    if(LOAD(&q->fault))return -5;
    u32 pos=LOAD(&q->dequeue);
    PC_Q_SLOT *s=&q->slot[pos%PC_Q_CAPACITY];
    if(LOAD(&s->sequence)!=pos+1)return 0;
    for(u32 i=0;i<PC_Q_BYTES;i++)p[i]=s->payload[i];
    return 1;
}
void PC_Q_FN(pop)(PC_Q_TYPE *q) {
    u32 pos=LOAD(&q->dequeue);
    STORE(&q->slot[pos%PC_Q_CAPACITY].sequence,pos+PC_Q_CAPACITY);
    STORE(&q->dequeue,pos+1);
}
