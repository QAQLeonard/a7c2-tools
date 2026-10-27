/* Passive original Frame/RAW-resource observations. Does not acquire,unpin,
 * free or retry references. Its only native call is the displaced original
 * drop,exactly once. Final-reference return is separate from SD durability
 * and from the backing allocator's internal success/notifier contract. */
#include "cp_lifetime_trace.h"
#include "cp_runtime.h"
typedef __UINTPTR_TYPE__ ptr;
__attribute__((section(".pc_lifetime"),used))
static struct pc_cp_lifetime trace;
extern int precapture_lifetime_original_drop(u32);
__attribute__((noinline)) static int lock(void){u32 zero=0;return __atomic_compare_exchange_n(&trace.lock,&zero,1,0,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED);}
__attribute__((noinline)) static void unlock(void){__atomic_store_n(&trace.lock,0,__ATOMIC_RELEASE);}
__attribute__((noinline)) static void fault(u32 why){u32 zero=0;__atomic_compare_exchange_n(&trace.fault,&zero,why,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE);}
static u32 word(const volatile u8 *p,u32 at){return *(const volatile u32 *)(p+at);}
static volatile u8 *node(u32 handle){
    if((handle&0xffff0000u)||!(handle&0x8000u)||(handle&1023u)==1023u)return 0;
    if(*(const volatile u32 *)(ptr)0x1a8c558u!=0x22a4760u)return 0;
    volatile u8 *p=(void *)(ptr)(0x22a4760u+64u*(handle&1023u));
    return p[11]==((handle>>10)&31u)?p:0;
}
void precapture_lifetime_initialize(u32 nonce){
    volatile u8 *p=(void *)&trace;for(u32 i=0;i<sizeof(trace);i++)p[i]=0;
    trace.nonce=nonce;__atomic_store_n(&trace.magic,PC_CP_LIFETIME_MAGIC,__ATOMIC_RELEASE);
}
void precapture_lifetime_capture(const u8 *frame){
    const volatile struct precapture_runtime *r=(void *)(ptr)0x1209fa0u;
    if(!frame||__atomic_load_n(&trace.magic,__ATOMIC_ACQUIRE)!=PC_CP_LIFETIME_MAGIC||
       r->magic!=PRECAPTURE_RUNTIME_MAGIC||r->source_tag!=PRECAPTURE_RUNTIME_ACCEPTED_TAG||
       (!r->state.control.enabled&&!r->state.control.stage&&!r->state.cancel_sent&&!r->retention.duration_ms))return;
    u32 handle=word(frame,0x5adc);volatile u8 *p=node(handle);if(!p)return;
    u32 seq=word(p,4),kind=word(p,0),count=word(frame,0x208),identity=word(frame,0x5bec);
    if(!p[8]||seq==0xffffffffu)return;
    if(!lock()){fault(1);return;}
    for(u32 i=0;i<trace.count;i++)if(trace.records[i].handle==handle){
        struct pc_cp_lifetime_record *old=&trace.records[i];
        if(old->sequence!=seq||old->kind!=kind||old->frame_count!=count||old->identity!=identity)fault(2);
        unlock();return;
    }
    if(trace.count==PC_CP_LIFETIME_CAPACITY||trace.serial==0xffffffffu){fault(3);unlock();return;}
    struct pc_cp_lifetime_record *row=&trace.records[trace.count++];
    row->serial=++trace.serial;row->handle=handle;row->sequence=seq;row->kind=kind;
    row->frame=(u32)(ptr)frame;row->frame_count=count;row->identity=identity;
    row->pre_owners_pins=p[8]|(u32)p[9]<<8;row->native_status=0;row->phase=PC_CP_LIFE_CAPTURED;
    if(word(p,4)!=seq||word(p,0)!=kind||!p[8]||p[11]!=((handle>>10)&31u))fault(4);
    unlock();
}
int precapture_lifetime_drop(u32 handle){
    u32 index=PC_CP_LIFETIME_CAPACITY,serial=0,seq=0,kind=0,before=0,type=0,flags=0;
    volatile u8 *p=node(handle);
    if(p&&__atomic_load_n(&trace.magic,__ATOMIC_ACQUIRE)==PC_CP_LIFETIME_MAGIC){
        seq=word(p,4);kind=word(p,0);before=p[8]|(u32)p[9]<<8;
        type=*(const volatile unsigned short *)(p+12);flags=p[10];
        if(lock()){
            for(u32 i=0;i<trace.count;i++)if(trace.records[i].handle==handle&&
                trace.records[i].sequence==seq&&trace.records[i].kind==kind){index=i;serial=trace.records[i].serial;break;}
            unlock();
        }else fault(1);
    }
    int status=precapture_lifetime_original_drop(handle);
    if(index==PC_CP_LIFETIME_CAPACITY)return status;
    if(!lock()){fault(1);return status;}
    struct pc_cp_lifetime_record *row=&trace.records[index];
    if(row->serial!=serial){fault(5);unlock();return status;}
    row->pre_owners_pins=before;row->native_status=status;
    if(status){row->phase=PC_CP_LIFE_UNKNOWN;fault(6);}
    else {
        volatile u8 *after=node(handle);
        if(!after||word(after,4)!=seq||word(after,0)!=kind){row->phase=PC_CP_LIFE_UNKNOWN;fault(4);}
        else if(before==1&&type==1&&!flags&&after[8]==0&&after[9]==0&&
            *(const volatile unsigned short *)(after+12)==0)
            row->phase=PC_CP_LIFE_FINAL_REFERENCE_RETURNED;
        else row->phase=PC_CP_LIFE_REFERENCE_REMAINS;
    }
    unlock();return status;
}
int precapture_lifetime_query(const u8 *p,u32 bytes,u32 origin){
    /* runtime_queue already qualifies the native type/command/reserved byte.
     * Keep context,source and trace-marker admission local to this helper. */
    if(!p||bytes!=20||origin!=0x80020002u||
       !word(p,4)||word(p,8)!=PC_CP_LIFETIME_QUERY)return -22;
    u32 reply[18]={0x41720001u,word(p,4),PC_CP_LIFETIME_REPLY,word(p,12),0x58389855u,0,0,word(p,16)};
    if(__atomic_load_n(&trace.magic,__ATOMIC_ACQUIRE)!=PC_CP_LIFETIME_MAGIC||word(p,12)!=trace.nonce)
        reply[6]=0x80000001u;
    else if(!lock())reply[6]=0x80000010u;
    else {
        reply[5]=trace.count;reply[6]=__atomic_load_n(&trace.fault,__ATOMIC_ACQUIRE);
        if(word(p,16)<trace.count){
            const u32 *row=(const u32 *)&trace.records[word(p,16)];for(u32 i=0;i<10;i++)reply[8+i]=row[i];
        }
        unlock();
    }
    int (*native_reply)(const void *,u32,u32)=(void *)(ptr)0x8daa15u;
    return native_reply(reply,sizeof(reply),origin)?-5:1;
}
