#include "cp_native_timeshift_auxiliary.h"
typedef __UINTPTR_TYPE__ P;
static u32 word(const void *frame,u32 offset){return *(const u32*)((const u8*)frame+offset);}

/* A1 4f3020..4f3038: compute happens for every frame, but only the first
 * frame publishes the result, first to itself and then to its parent.
 * C2's original 4a0264 calculation and debug6F decision remain unchanged.
 * Ordinary C2 frames retain their unconditional native STR at b19c02. */
int pc_timeshift_store_auxiliary(struct pc_parameter_bindings *s,void *frame,u32 value){
    u32 timeshift=word(frame,0x66e8)==2u;
    if(timeshift&&!*((const u8*)frame+0xbca)){
        void *parent=(void*)(P)word(frame,0x5aa0);
        u32 previous;
        if(!pc_parameter_read_auxiliary(s,parent,&previous))return -19;
        /* A1 4f303c..4f306a compares new and parent category membership.
         * C2 consumer4a9ef0 qualifies1..16, versus A1's1..32. */
        return (value-1u<16u)!=(previous-1u<16u);
    }
    *(u32*)((u8*)frame+0x9c0)=value;
    if(timeshift){
        void *parent=(void*)(P)word(frame,0x5aa0);
        if(parent)return pc_parameter_bind_auxiliary(s,parent,value);
    }
    return 0;
}
/* A1 ba03b4..ba03fc: the native first flag selects first-only setup;
 * nonfirst construction inherits the first result from the owned parent.
 * The returned predicate replaces only b0c506's local branch input.
 * No Frame counter, mode, class or auxiliary calculation is forced. */
int pc_timeshift_construct_auxiliary(struct pc_parameter_bindings *s,void *frame,u32 *predicate){
    if(word(frame,0x66e8)!=2u){*predicate=word(frame,0x208);return 0;}
    u32 first=*((const u8*)frame+0xbca);
    *predicate=first?0u:1u;
    if(!first){
        void *parent=(void*)(P)word(frame,0x5aa0);
        if(parent){
            u32 value;
            if(!pc_parameter_read_auxiliary(s,parent,&value))return -19;
            *(u32*)((u8*)frame+0x9c0)=value;
        }
    }
    return 0;
}
/* A1 4f306c..4f30a2: enqueue the existing mode-block reason4, then mark
 * the parent for the native later clear. C2 b16224..b16256 already uses
 * this owner, queue, frozen invoke, callback and parent reason member.
 * Only reason4 is missing here; reason2's donor-only lifecycle is separate.
 * Original queue delivery calls b0da36 -> ae25e2 (403D/mask10000), not a
 * locally fabricated flag or completed transition. Native code ignores the
 * enqueue return and records the parent reason in this exact order. */
int pc_timeshift_publish_auxiliary(struct pc_parameter_bindings *s,void *frame,u32 value){
    int status=pc_timeshift_store_auxiliary(s,frame,value);
    if(status!=1)return status;
    void *(*owner)(void)=(void*)(P)0xb0d85bu;
    int (*enqueue)(void*,const u32*,u32,u32)=(void*)(P)0x50ff1du;
    u32 job[5]={0xb1685bu,0,0xb0da37u,0,0};
    enqueue(owner(),job,4u,0u);
    u8 *parent=(void*)(P)word(frame,0x5aa0);
    *(u32*)(parent+0x5a40)|=4u;
    return 0;
}
/* A1 babd72..babde6. The C2 owner snapshot is parent1D (4874ca/490df6),
 * not donor parent21 (4ce9d2/4d8806). Native frame mode210/subtype5C08
 * and parent5AA0 are their independently bound C2 fields. C2 publishers
 * B19FA4/B18E3C use flag group35; M5's matching publishers/wait use43.
 * The mask query, flag-group35 query and sleep use original C2 services.
 * First query admits exactly1; later iterations retain native nonzero test.
 * No timeout, forced event, counter override or extra completion is added. */
int pc_timeshift_special_wait(void *frame){
    u32 (*check)(u32)=(void*)(P)0xae2743u;
    int (*flags)(u32,u32*)=(void*)(P)0x5ea9f0u;
    u32 (*current)(void)=(void*)(P)0xb19f69u;
    int (*sleep)(u32)=(void*)(P)0x5f4144u;
    if(check(0x400000u)!=1u)return 0;
    do{
        u32 mode=word(frame,0x210),subtype=word(frame,0x5c08),status[2];
        if(mode==1u&&!subtype){
            flags(0x35u,status);
            if(status[1]&0x4000u)break;
        }else if((mode==1u||mode==2u)&&subtype){
            flags(0x35u,status);
            if(status[1]&0x10000u)break;
            u32 value=current();
            const u8 *parent=(void*)(P)word(frame,0x5aa0);
            if(parent&&parent[0x1d]!=value)break;
        }
        sleep(1u);
    }while(check(0x400000u));
    return 0;
}
