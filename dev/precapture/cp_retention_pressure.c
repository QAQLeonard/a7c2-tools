#include "cp_retention_pressure.h"
typedef __UINTPTR_TYPE__ P;

u32 pc_retention_allocated_count(const volatile u8 *pool,u32 slots,u32 kind){
    if(kind!=0x50504u&&kind!=0x50505u&&kind!=0x5056eu&&kind!=0x4fau)return 0;
    u32 count=0;
    for(u32 i=0;i<slots;i++,pool+=64u)
        /* Native state+C stays nonzero for pinned/deferred resources even
         * after owner bytes8/9 become zero; donor counter drops only at the
         * final native return, whose tail clears state+C. */
        if(*(const volatile u32*)pool==kind&&
           *(const volatile unsigned short*)(pool+12u))count++;
    return count;
}

void pc_retention_raw_remaining(u32 kind,u32 first,u32 second,u32 capacity,
                               u32 extra,u32 *remaining){
    u32 shift;
    switch(kind){
    case 0x50504u:shift=0;break;
    case 0x50505u:case 0x31eu:shift=1;break;
    case 0x5056eu:case 0x320u:shift=2;break;
    default:return;
    }
    u32 value;
    if(kind==0x31eu||kind==0x320u)value=(capacity-first+second)>>shift;
    else value=(capacity>>shift)-extra;
    *remaining=(int)value>0?value:0;
}

/* Port of alpha1 II 4C142C..4C1586 with C2's field offsets and calls.
 * A time trim keeps two frames, then RETURNS; a pressure trim drops only
 * one frame per invocation. Count policy does not consult pressure/error.
 * C2 original 47A2FC lacks both the two-frame floor and pressure branch. */
void pc_retention_prune(u32 *q,const struct pc_retention_pressure *pressure){
    void (*discard)(u32*,u32)=(void*)(P)0x47a419u;
    if(!q[3])return;
    if(q[5]==1u){
        while(q[3]>q[6])discard(q,1u);
        return;
    }
    if(q[5])return;
    u32 holder=*(const u32*)(P)(q[2]+8u);
    u32 now=0,cap_free=0xffffffffu,raw_free=0xffffffffu;
    if(holder){
        const u8 *frame=(const void*)(P)*(const u32*)(P)holder;
        u32 (*error)(const void*)=(void*)(P)0xb19b91u;
        if(error(frame)==1u)return;
        now=*(const u32*)(frame+0x66f4u);
        cap_free=pressure->cap_free;raw_free=pressure->raw_free;
    }else{
        /* Original diagnostic for missing tail holder, followed by the
         * donor's zero time/unknown counts. Do not invent a valid Frame. */
        void (*log)(const void*,const void*,u32)=(void*)(P)0xb4457bu;
        log((const void*)(P)0xf5ce1cu,(const void*)(P)0xfbf320u,0x1eeu);
    }
    u32 trimmed=0;
    while(q[3]>=3u){
        const u32 *head=(const void*)(P)q[1];
        const u8 *frame=(const void*)(P)*(const u32*)(P)head[2];
        u32 oldest=*(const u32*)(frame+0xb98u);
        u32 cutoff=now-q[6]*2000u;
        if((int)(oldest-cutoff)>=0)break;
        discard(q,1u);trimmed=1;
    }
    if(trimmed)return;
    if(q[3]>=2u&&(cap_free<pressure->cap_min||raw_free<pressure->raw_min))
        discard(q,1u);
}
