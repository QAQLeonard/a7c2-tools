/* Metadata only. Native resource drop executes once;terminal-row ACK does
 * not free a RAW resource. Discards retire only after the real last drop. */
#include "cp_lifetime_trace.h"
#include "cp_runtime.h"
typedef __UINTPTR_TYPE__ ptr;
#ifdef PRECAPTURE_FIXED_RESIDENT
extern struct pc_cp_lifetime *precapture_feature_lifetime(void);
extern struct precapture_runtime *precapture_feature_runtime(void);
#define trace (*precapture_feature_lifetime())
#else
__attribute__((section(".pc_lifetime"),used)) static struct pc_cp_lifetime trace;
#endif
extern int precapture_lifetime_original_drop(u32);
extern u32 pc_parameter_native_enter(void);
extern void pc_parameter_native_leave(u32);
/* Share the original Frame metadata critical section. A query racing a
 * capture/drop is ordinary serialization, not a permanent lifetime fault.
 * The existing lock word holds only the context token; native drop and
 * reply callbacks remain outside this section. */
__attribute__((noinline)) static void lock(void){trace.lock=pc_parameter_native_enter()+1u;}
__attribute__((noinline)) static void unlock(void){u32 token=trace.lock-1u;trace.lock=0;pc_parameter_native_leave(token);}
__attribute__((noinline)) static void fault(u32 why){u32 zero=0;__atomic_compare_exchange_n(&trace.fault,&zero,why,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE);}
static u32 word(const volatile u8 *p,u32 at){return *(const volatile u32 *)(p+at);}
__attribute__((noinline)) static volatile u8 *node(u32 handle){
    if((handle&0xffff0000u)||!(handle&0x8000u)||(handle&1023u)==1023u||*(const volatile u32 *)(ptr)0x1a8c558u!=0x22a4760u)return 0;
    volatile u8 *p=(void *)(ptr)(0x22a4760u+64u*(handle&1023u));return p[11]==((handle>>10)&31u)?p:0;
}
__attribute__((noinline)) static void erase(u32 index){
    --trace.count;volatile u32 *dst=(void *)&trace.records[index];const volatile u32 *src=(void *)&trace.records[trace.count];
    for(u32 i=0;i<9;i++)dst[i]=src[i];
}
__attribute__((noinline)) static void export(u32 *out,const struct pc_cp_lifetime_entry *row){
    out[0]=row->serial;out[1]=row->handle;out[2]=row->sequence;out[3]=row->kind;out[4]=row->owners_intent>>16;
    out[5]=row->frame_count;out[6]=row->reference_count;out[7]=row->owners_intent&65535u;out[8]=(u32)row->native_status;out[9]=row->phase;
}
void precapture_lifetime_initialize(u32 nonce){
    volatile u8 *p=(void *)&trace;for(u32 i=0;i<sizeof(trace);i++)p[i]=0;
    trace.nonce=nonce;trace.end_serial=0xffffffffu;__atomic_store_n(&trace.magic,PC_CP_LIFETIME_MAGIC,__ATOMIC_RELEASE);
}
void precapture_lifetime_capture(const u8 *frame,u32 classify){
#ifdef PRECAPTURE_FIXED_RESIDENT
    const volatile struct precapture_runtime *r=precapture_feature_runtime();
#else
    const volatile struct precapture_runtime *r=(void *)(ptr)0x1209fa0u;
#endif
    if(!frame||__atomic_load_n(&trace.magic,__ATOMIC_ACQUIRE)!=PC_CP_LIFETIME_MAGIC||r->magic!=PRECAPTURE_RUNTIME_MAGIC||
        r->source_tag!=PRECAPTURE_RUNTIME_ACCEPTED_TAG||!r->state.generation)return;
    if(word(frame,0x66e8)==3&&!classify){lock();trace.end_serial=trace.serial|0x80000000u;unlock();return;}
    if(word(frame,0x66e8)!=2)return;
    /* Match this Frame's original primary allocation kind. Native ordinary
     * RAW buffers can use50505;5056e alone excludes valid C2 allocations. */
    u32 handle=word(frame,0x5adc);volatile u8 *p=node(handle);
    if(!p||!word(frame,0x5ec4)||word(p,0)!=word(frame,0x5ec4))return;
    u32 seq=word(p,4),count=word(frame,0x208);if(!p[8]||seq==0xffffffffu)return;
    lock();
    struct pc_cp_lifetime_entry *row=0;
    for(u32 i=0;i<trace.count;i++)if(trace.records[i].handle==handle){row=&trace.records[i];break;}
    if(row){if(row->sequence!=seq||row->frame_count!=count){fault(2);unlock();return;}}
    else {
        /* New ordinary frames after OFF/END are outside this session. Old
         * admitted rows still receive late selection/drop observations. */
        if(!r->state.control.enabled&&trace.end_serial){unlock();return;}
        if(classify){fault(8);unlock();return;}
        if(trace.count==PC_CP_LIFETIME_CAPACITY||trace.serial>=0x7ffffff0u){fault(3);unlock();return;}
        row=&trace.records[trace.count++];row->serial=++trace.serial;row->handle=handle;row->sequence=seq;row->kind=word(p,0);
        row->frame_count=count;row->reference_count=0;row->owners_intent=p[8]|(u32)p[9]<<8;row->native_status=0;row->phase=PC_CP_LIFE_CAPTURED;
    }
    if(classify){row->owners_intent=(row->owners_intent&65535u)|(u32)(frame[0x6710]?PC_CP_INTENT_SAVE:PC_CP_INTENT_DISCARD)<<16;row->reference_count=word(frame,0x6714);}
    if(word(p,4)!=seq||!p[8]||p[11]!=((handle>>10)&31u))fault(4);unlock();
}
int precapture_lifetime_drop(u32 handle){
    u32 index=PC_CP_LIFETIME_CAPACITY,serial=0,seq=0,kind=0,before=0,type=0,flags=0;volatile u8 *p=node(handle);
    if(p&&__atomic_load_n(&trace.magic,__ATOMIC_ACQUIRE)==PC_CP_LIFETIME_MAGIC){
        seq=word(p,4);kind=word(p,0);before=p[8]|(u32)p[9]<<8;type=*(const volatile unsigned short *)(p+12);flags=p[10];
        lock();for(u32 i=0;i<trace.count;i++)if(trace.records[i].handle==handle&&trace.records[i].sequence==seq&&trace.records[i].kind==kind){index=i;serial=trace.records[i].serial;break;}unlock();
    }
    int status=precapture_lifetime_original_drop(handle);if(index==PC_CP_LIFETIME_CAPACITY)return status;
    lock();struct pc_cp_lifetime_entry *row=0;
    for(u32 i=0;i<trace.count;i++)if(trace.records[i].serial==serial){row=&trace.records[i];index=i;break;}
    if(!row){fault(5);unlock();return status;}
    row->owners_intent=(row->owners_intent&0xffff0000u)|before;row->native_status=status;
    if(status){row->phase=PC_CP_LIFE_UNKNOWN;fault(6);}
    else {
        volatile u8 *after=node(handle);
        if(!after||word(after,4)!=seq||word(after,0)!=kind){row->phase=PC_CP_LIFE_UNKNOWN;fault(4);}
        else if(before==1&&type==1&&!flags&&!after[8]&&!after[9]&&*(const volatile unsigned short *)(after+12)==0){
            row->phase=PC_CP_LIFE_FINAL_REFERENCE_RETURNED;u32 intent=row->owners_intent>>16;
            if(intent==PC_CP_INTENT_DISCARD){trace.discarded++;erase(index);}else if(intent!=PC_CP_INTENT_SAVE)fault(7);
        }else row->phase=PC_CP_LIFE_REFERENCE_REMAINS;
    }unlock();return status;
}
int precapture_lifetime_query(const u8 *p,u32 bytes,u32 origin){
    if(!p||bytes!=20||origin!=0x80020002u||!word(p,4))return -22;
    const u32 command=word(p,8);
    if(command!=PC_CP_LIFETIME_QUERY&&command!=PC_CP_LIFETIME_ACK)return -22;
    u32 reply[18];volatile u32 *clear=reply;for(u32 i=0;i<18;i++)clear[i]=0;
    reply[0]=0x41720001u;reply[1]=word(p,4);reply[2]=PC_CP_LIFETIME_REPLY;reply[3]=word(p,12);reply[4]=0x58389855u;reply[7]=word(p,16);
    if(__atomic_load_n(&trace.magic,__ATOMIC_ACQUIRE)!=PC_CP_LIFETIME_MAGIC||word(p,12)!=trace.nonce)reply[6]=0x80000001u;
    else {
        lock();
        u32 arg=word(p,16);
        if(command==PC_CP_LIFETIME_ACK){
            u32 found=0;for(u32 i=0;i<trace.count;i++)if(trace.records[i].serial==arg){
                if(trace.records[i].phase==3&&trace.records[i].owners_intent>>16==PC_CP_INTENT_SAVE){export(reply+8,&trace.records[i]);erase(i);found=1;}break;
            }if(!found)reply[6]=0x80000016u;
        }else if(arg==0xffffffffu){
            reply[8]=trace.serial;reply[9]=trace.discarded;reply[10]=trace.end_serial;reply[11]=trace.count;reply[12]=PC_CP_LIFETIME_SUMMARY;
            for(u32 i=0;i<trace.count;i++)reply[13]+=trace.records[i].phase!=3;
        }else if(arg<trace.count)export(reply+8,&trace.records[arg]);
        reply[5]=trace.count;reply[6]|=__atomic_load_n(&trace.fault,__ATOMIC_ACQUIRE);unlock();
    }
    int (*native_reply)(const void *,u32,u32)=(void *)(ptr)0x8daa15u;return native_reply(reply,sizeof(reply),origin)?-5:1;
}
