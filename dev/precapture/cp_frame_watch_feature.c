/* Passive native Frame/resource observation. No extra image reference, pixel
 * reads, capture control or code patch. Code/state remain until CP shutdown. */
#include "frame_watch_profile.h"
typedef unsigned int U;
typedef __UINTPTR_TYPE__ P;
typedef int(*native4)(U,U,U,U);
struct snapshot {U kind,sequence,owners_pins,type,valid;};
struct observation {U serial,frame,counter,handle,kind,sequence,drops,releases;
    U first_owners,last_owners,last_type,drop_returned;int drop_status;
    U final_source,error,reserved;};
struct watch {U abi,phase,lock,fault,count,serial,callback_mask,forwarded;
    U stage_original[10],stage_wrapper[10],frame_vtable[6],service_node;
    struct observation rows[32];
    U diagnostics[50];};
_Static_assert(sizeof(struct watch)<=4096,"Caller-owned feature state contract");
/* Explicit loader fixup BEFORE code publication; immutable afterward. */
__attribute__((section(".rodata.pc_state"),used))
static const volatile U frame_watch_state_word=0;
static struct watch*state(void){__atomic_thread_fence(__ATOMIC_ACQUIRE);return (void*)(P)frame_watch_state_word;}
static int lock(struct watch*s){U zero=0;return __atomic_compare_exchange_n(&s->lock,&zero,1,0,__ATOMIC_ACQUIRE,__ATOMIC_RELAXED);}
static void unlock(struct watch*s){__atomic_store_n(&s->lock,0,__ATOMIC_RELEASE);}
static void fault(struct watch*s,U why){U zero=0;__atomic_compare_exchange_n(&s->fault,&zero,why,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE);}
static struct snapshot snapshot(U handle){
    struct snapshot out={0};
    if(handle&0xffff0000u||(handle&1023u)==1023u||*(const volatile U*)(P)FW_POOL_ROOT!=FW_POOL)return out;
    const volatile unsigned char*p=(void*)(P)(FW_POOL+64u*(handle&1023u));
    out.sequence=*(const volatile U*)(p+4);out.kind=*(const volatile U*)p;
    out.owners_pins=*(const volatile unsigned short*)(p+8);out.type=*(const volatile unsigned short*)(p+12);
    out.valid=out.sequence!=0xffffffffu&&p[11]==((handle>>10)&31u)&&
        out.sequence==*(const volatile U*)(p+4)&&out.kind==*(const volatile U*)p;
    return out;
}
static void update(struct observation*r,struct snapshot before,struct snapshot after,U source){
    if(!after.valid||after.kind!=r->kind||after.sequence!=r->sequence){r->error=(r->error&0xffff0000u)|116u;return;}
    r->last_owners=after.owners_pins;r->last_type=(r->last_type&0xffff0000u)|after.type;
    if(!after.owners_pins&&!after.type&&!(r->error&65535u)&&before.valid&&before.owners_pins&&
       before.kind==r->kind&&before.sequence==r->sequence)r->final_source=source;
}
static void admit(struct watch*s,U holder){
    if(s->phase!=2||s->fault||!holder){__atomic_fetch_add(s->diagnostics,1,__ATOMIC_RELAXED);return;}
    U frame=*(const U*)(P)holder;if(!frame){__atomic_fetch_add(s->diagnostics+1,1,__ATOMIC_RELAXED);return;}
    U*vtable=(void*)(P)*(const U*)(P)frame;
    s->diagnostics[28]=holder;s->diagnostics[29]=frame;s->diagnostics[30]=(U)(P)vtable;
    s->diagnostics[31]=*(const U*)(P)(holder+32u);
    s->diagnostics[32]=*(const unsigned char*)(P)(holder+39u);
    if((P)vtable!=FW_FRAME_VTABLE&&(P)vtable!=(P)(s->frame_vtable+2)){
        __atomic_fetch_add(s->diagnostics+2,1,__ATOMIC_RELAXED);return;
    }
    U handle=*(const U*)(P)(frame+0x5adcu),counter=*(const U*)(P)(frame+0x208u);
    struct snapshot before=snapshot(handle);
    s->diagnostics[33]=handle;s->diagnostics[34]=counter;s->diagnostics[35]=before.valid;
    s->diagnostics[36]=before.kind;s->diagnostics[37]=before.sequence;
    s->diagnostics[38]=before.owners_pins;s->diagnostics[39]=before.type;
    s->diagnostics[40]=*(const U*)(P)(frame+0x5c58u+0xb4u);
    s->diagnostics[41]=*(const U*)(P)(frame+0x5becu);
    s->diagnostics[42]=*(const U*)(P)(frame+0x20cu);
    s->diagnostics[43]=*(const U*)(P)(frame+0x5a88u);
    s->diagnostics[44]=*(const U*)(P)(frame+0x5a90u);
    if(!before.valid){__atomic_fetch_add(s->diagnostics+3,1,__ATOMIC_RELAXED);return;}
    if(!(before.owners_pins&255u)){__atomic_fetch_add(s->diagnostics+4,1,__ATOMIC_RELAXED);return;}
    __atomic_fetch_add(s->diagnostics+5,1,__ATOMIC_RELAXED);
    if(!lock(s)){fault(s,16);return;}
    for(U i=0;i<s->count;i++){
        struct observation*r=s->rows+i;
        if(r->frame==frame&&r->counter==counter&&r->handle==handle&&r->sequence==before.sequence){unlock(s);return;}
    }
    if(s->count==32u){fault(s,28);unlock(s);return;}
    struct observation*r=s->rows+s->count++;r->serial=++s->serial;r->frame=frame;r->counter=counter;
    r->handle=handle;r->kind=before.kind;r->sequence=before.sequence;r->first_owners=before.owners_pins;
    r->last_owners=before.owners_pins;r->last_type=before.type;
    U expected=FW_FRAME_VTABLE;
    if(!__atomic_compare_exchange_n((U*)(P)frame,&expected,(U)(P)(s->frame_vtable+2),0,__ATOMIC_RELEASE,__ATOMIC_RELAXED)&&expected!=(U)(P)(s->frame_vtable+2))r->error=116;
    unlock(s);
}
static int stage(U index,U a,U b,U c,U d){
    struct watch*s=state();__atomic_fetch_add(s->diagnostics+8+index,1,__ATOMIC_RELAXED);admit(s,a);
    native4 original=(void*)(P)s->stage_original[index];int status=original(a,b,c,d);
    __atomic_fetch_add(s->diagnostics+18+index,1,__ATOMIC_RELAXED);
    s->diagnostics[45]=index;s->diagnostics[46]=(U)status;
    __atomic_fetch_add(&s->forwarded,1,__ATOMIC_RELAXED);return status;
}
#define WRAPPER(N) static int stage##N(U a,U b,U c,U d){return stage(N,a,b,c,d);}
WRAPPER(0) WRAPPER(1) WRAPPER(2) WRAPPER(3) WRAPPER(4)
WRAPPER(5) WRAPPER(6) WRAPPER(7) WRAPPER(8) WRAPPER(9)
static int frame_drop(U frame,U b,U c,U d){
    struct watch*s=state();
    /* Frame is live before original entry; never dereference it afterward. */
    U counter=*(const U*)(P)(frame+0x208u),references=*(const U*)(P)(frame+4u);
    int status=((native4)(P)FW_FRAME_DROP)(frame,b,c,d);
    if(lock(s)){
        for(U i=0;i<s->count;i++){struct observation*r=s->rows+i;
            if(r->frame!=frame||r->counter!=counter)continue;
            r->drops++;r->drop_returned=1;r->drop_status=status;
            if(references==1)r->reserved|=2u;
            struct snapshot after=snapshot(r->handle),not_a_release={0};
            update(r,not_a_release,after,0);
            if(after.valid&&!after.owners_pins&&!after.type)r->reserved|=4u;
        }
        unlock(s);
    }else fault(s,16);
    return status;
}
static int resource_release(U message,U b,U c,U d){
    struct watch*s=state();U handle=0xffffffffu,request_echo=0;
    U(*length)(const void*)=(void*)(P)FW_MESSAGE_LENGTH;
    U bytes=length((void*)(P)message);
    if(bytes>=24u&&bytes<=4096u&&*(const unsigned short*)(P)message==0x23u){
        U sub=*(const unsigned short*)(P)(message+22u);
        if(sub==0||sub==2){handle=*(const U*)(P)(message+8u);request_echo=*(const unsigned short*)(P)(message+20u);}
    }
    struct snapshot before=snapshot(handle);
    int status=((native4)(P)FW_RESOURCE_CALLBACK)(message,b,c,d);
    if(before.valid){
        /* Original c1bdf6 copies its result back into this same live message
         * before c1e20a returns. Metadata zero alone precedes backing free. */
        const volatile unsigned short*reply=(void*)(P)message;
        U acknowledged=reply[0]==0x8023u&&!reply[1]&&reply[3]==request_echo&&!reply[5]&&
            *(const volatile U*)(P)(message+12u)==handle;
        struct snapshot after=snapshot(handle);
        if(lock(s)){
            for(U i=0;i<s->count;i++){struct observation*r=s->rows+i;
                if(r->handle==handle&&r->kind==before.kind&&r->sequence==before.sequence){
                    /* Keep the real reply fields, including failed replies,
                     * so one physical batch can explain a missing terminal. */
                    r->releases=((r->releases+1u)&65535u)|(*(const volatile U*)(P)(message+12u)<<16);
                    r->first_owners=(r->first_owners&65535u)|((U)reply[0]<<16);
                    r->reserved=(r->reserved&65535u)|((U)reply[1]<<16)|256u;
                    r->last_type=(r->last_type&65535u)|((U)reply[5]<<16);
                    /* Native c1b236 copies request+20 to reply+6. This is
                     * an echoed caller field, not a universal zero status. */
                    r->error=(r->error&65535u)|((U)reply[3]<<16);
                    if(acknowledged){r->reserved|=1u;update(r,before,after,2);}
                    else r->error=(r->error&0xffff0000u)|5u;
                }}
            unlock(s);
        }else fault(s,16);
    }
    return status;
}
__attribute__((visibility("default"))) int cp_frame_watch_initialize(void*storage){
    struct watch*s=storage;if((P)s!=(P)frame_watch_state_word)return -116;
    s->stage_wrapper[0]=(U)(P)stage0;s->stage_wrapper[1]=(U)(P)stage1;
    s->stage_wrapper[2]=(U)(P)stage2;s->stage_wrapper[3]=(U)(P)stage3;
    s->stage_wrapper[4]=(U)(P)stage4;s->stage_wrapper[5]=(U)(P)stage5;
    s->stage_wrapper[6]=(U)(P)stage6;s->stage_wrapper[7]=(U)(P)stage7;
    s->stage_wrapper[8]=(U)(P)stage8;s->stage_wrapper[9]=(U)(P)stage9;
    s->frame_vtable[0]=frame_type_header[0];s->frame_vtable[1]=frame_type_header[1];
    for(U i=0;i<4;i++)s->frame_vtable[i+2]=frame_methods[i];
    s->frame_vtable[5]=(U)(P)frame_drop;s->abi=1;s->phase=1;return 0;
}
__attribute__((visibility("default"))) int cp_frame_watch_request(void*storage,const U*m,U*out){
    struct watch*s=storage;U operation=m[6];if(s->abi!=1)return -19;
    if(operation==1){
        if(s->phase!=1)return -16;
        for(U i=0;i<8;i++)if(((const U*)(P)(FW_FRAME_DROP&~1u))[i]!=frame_drop_prefix[i]||
            ((const U*)(P)(FW_RESOURCE_CALLBACK&~1u))[i]!=resource_prefix[i])return -116;
        for(U i=0;i<5u*FW_STAGE_COUNT;i++)if(((const U*)(P)FW_STAGE_TABLE)[i]!=stage_table[i])return -116;
        for(U i=0;i<4;i++)if(((const U*)(P)FW_FRAME_VTABLE)[i]!=frame_methods[i])return -116;
        for(U i=0;i<2;i++)if(((const U*)(P)(FW_FRAME_VTABLE-8u))[i]!=frame_type_header[i])return -116;
        U node=*(const volatile U*)(P)FW_RESOURCE_ROOT;
        if(!node||(node&3u)||((const U*)(P)node)[5]!=FW_RESOURCE_CALLBACK||((const U*)(P)node)[6])return -116;
        s->service_node=node;
        for(U i=0;i<FW_STAGE_COUNT;i++)s->stage_original[i]=stage_table[5*i+2];
        s->phase=2;__atomic_thread_fence(__ATOMIC_RELEASE);
        for(U i=0;i<FW_STAGE_COUNT;i++){
            U expected=s->stage_original[i];
            if(!__atomic_compare_exchange_n((U*)(P)(FW_STAGE_TABLE+20u*i+8u),&expected,s->stage_wrapper[i],0,__ATOMIC_SEQ_CST,__ATOMIC_ACQUIRE)){
                s->phase=4;fault(s,116);return -116;}
            s->callback_mask|=1u<<i;
        }
        U expected=FW_RESOURCE_CALLBACK;
        if(!__atomic_compare_exchange_n((U*)(P)(node+20u),&expected,(U)(P)resource_release,0,__ATOMIC_SEQ_CST,__ATOMIC_ACQUIRE)){
            s->phase=4;fault(s,116);return -116;}
        s->callback_mask|=0x10000u;
    }else if(operation==2){
        if(s->phase!=2&&s->phase!=4)return -16;s->phase=3;
        for(U i=0;i<FW_STAGE_COUNT;i++)if(s->callback_mask&(1u<<i)){
            U expected=s->stage_wrapper[i];
            if(__atomic_compare_exchange_n((U*)(P)(FW_STAGE_TABLE+20u*i+8u),&expected,s->stage_original[i],0,__ATOMIC_SEQ_CST,__ATOMIC_ACQUIRE))s->callback_mask&=~(1u<<i);
            else fault(s,116);
        }
        if(s->callback_mask&0x10000u){U expected=(U)(P)resource_release;
            if(__atomic_compare_exchange_n((U*)(P)(s->service_node+20u),&expected,FW_RESOURCE_CALLBACK,0,__ATOMIC_SEQ_CST,__ATOMIC_ACQUIRE))s->callback_mask&=~0x10000u;
            else fault(s,116);
        }
        /* Per-Frame virtual tables and already-fetched callbacks retain this
         * module; this reply is not a RAW drain or unload acknowledgement. */
    }else if(operation==5){
        U page=m[7];if(page>=5u)return -22;
        out[6]=page;out[7]=50u;
        for(U i=0;i<10u;i++)out[6+i]=__atomic_load_n(s->diagnostics+page*10u+i,__ATOMIC_ACQUIRE);
        return 0;
    }else if(operation==4){
        U index=m[7]>>1,part=m[7]&1u;if(!lock(s))return -16;
        if(index>=s->count){unlock(s);return -2;}
        const U*r=(const U*)(s->rows+index)+8u*part;
        out[6]=index+1;out[7]=part;for(U i=0;i<8;i++)out[8+i]=r[i];unlock(s);return 0;
    }else if(operation!=3)return -22;
    if(!lock(s))return -16;
    U final=0,unresolved=0;
    for(U i=0;i<s->count;i++){
        const struct observation*r=s->rows+i;
        U complete=r->final_source==2u&&!(r->error&65535u)&&r->drop_returned&&(r->reserved&3u)==3u;
        final+=complete;unresolved+=!complete;
    }
    out[6]=s->abi;out[7]=s->phase;out[8]=s->count;out[9]=s->callback_mask;
    out[10]=s->fault;out[11]=s->forwarded;out[12]=final;out[13]=unresolved;out[14]=sizeof(*s);out[15]=0;
    unlock(s);return 0;
}
