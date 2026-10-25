/* Uninstalled combined diagnostic. Original APIs,one lock,one balanced test. */
#include "cp_raw_lease.c"
#ifndef PRECAPTURE_ROUNDTRIP_STATE
#error "Source-bound roundtrip journal required"
#endif
struct trip_state { u32 magic,phase,nonce,handle_counts,data,detail; };
#ifndef PRECAPTURE_ROUNDTRIP_TASK
#define PRECAPTURE_ROUNDTRIP_TASK 136u
#endif
#ifndef PRECAPTURE_ROUNDTRIP_STACK_FLOOR
#define PRECAPTURE_ROUNDTRIP_STACK_FLOOR 0x2c16800u
#endif
#ifndef PRECAPTURE_ROUNDTRIP_MAGIC
#define PRECAPTURE_ROUNDTRIP_MAGIC 0x34545250u
#endif
#define TRIP_MAGIC PRECAPTURE_ROUNDTRIP_MAGIC
#define TRIP_KIND 0x5056eu
enum { CTX=1,STACK_OK=2,META_OK=4,NODES_OK=8,OWNER_ADDED=16,PIN_ADDED=32,
       PIN_REMOVED=64,OWNER_REMOVED=128 };

__attribute__((visibility("default")))
void precapture_roundtrip_prepare(void) {
    volatile struct trip_state*s=(void *)(raw_ptr)PRECAPTURE_ROUNDTRIP_STATE;
    if(s->phase||!s->nonce)return;
    const volatile unsigned short*p=(void *)(raw_ptr)0x49aeb2u;
    s->data=(u32)p[0]|(u32)p[1]<<16;s->handle_counts=s->detail=0;
}

__attribute__((visibility("default")))
void precapture_roundtrip_record(u32 handle) {
    volatile struct trip_state*s=(void *)(raw_ptr)PRECAPTURE_ROUNDTRIP_STATE;
    if(s->magic!=TRIP_MAGIC||s->phase!=1)return;
    __asm__ volatile("dmb sy" ::: "memory");if(!s->nonce)return;
    s->phase=2;s->handle_counts=handle;
    struct pc_raw_extent ext[PC_RAW_EXTENTS];unsigned short number=0;
    u32 task=0,flags=0,count=0,reason=1,owners=0,pins=0,seq=0;
    int locked=0,uncertain=0;
    int(*get_task)(u32*)=(void *)(raw_ptr)0x5f1f24u;
    int status=get_task(&task);
    raw_ptr sp;u32 cpsr;__asm__ volatile("mov %0,sp":"=r"(sp));
    __asm__ volatile("mrs %0,cpsr":"=r"(cpsr));
    if(status||task!=PRECAPTURE_ROUNDTRIP_TASK)goto finished;
    flags|=CTX;reason=2;
    if(sp-PRECAPTURE_ROUNDTRIP_STACK_FLOOR>=0x1800u){status=-75;goto finished;}
    flags|=STACK_OK;reason=12;
    if(cpsr&128u)goto finished;
    reason=3;
    int(*try_lock)(u32)=(void *)(raw_ptr)0x5ee6f0u;
    status=try_lock(0x6c);if(status)goto finished;locked=1;
    volatile u8*p=record(handle);reason=4;status=-116;
    if(!p)goto finished;
    owners=p[8];pins=p[9];seq=word(p,4);count=half(p,14);
    if(p[11]!=((handle>>10)&31u)||word(p,0)!=TRIP_KIND||
       !owners||owners==255||pins==255||seq==0xffffffffu||
       !count||count>PC_RAW_EXTENTS||half(p,12)!=(pins?2u:1u))goto finished;
    s->handle_counts=handle|(owners<<16)|(pins<<24);flags|=META_OK;
    reason=5;
    if(!backing_nodes(p,count,seq))goto finished;
    for(u32 i=0;i<count;i++) {
        const volatile u8*n=(void *)(raw_ptr)word(p,16+4*i);
        u32 low=word(n,8),bytes=word(n,20);
        if(word(n,12)!=5||!bytes||bytes>0x40000000u||low>0x40000000u-bytes)goto finished;
    }
    flags|=NODES_OK;
    for(u32 i=0;i<PC_RAW_EXTENTS;i++)ext[i].low=ext[i].high=ext[i].bytes=ext[i].reserved=0;
    int(*add)(u32,u32)=(void *)(raw_ptr)0xc1e779u;
    int(*pin)(u32,u32,struct pc_raw_extent*,unsigned short*)=(void *)(raw_ptr)0xc1ea53u;
    int(*unpin)(u32)=(void *)(raw_ptr)0xc1eb4du;
    int(*drop)(u32)=(void *)(raw_ptr)0xc1ebd7u;
    uncertain=1;reason=6;status=add(TRIP_KIND,handle);
    if(status||p[8]!=owners+1||word(p,4)!=seq)goto finished;
    flags|=OWNER_ADDED;reason=7;status=pin(handle,1,ext,&number);
    if(status||number!=count||p[8]!=owners+1||p[9]!=pins+1||word(p,4)!=seq)goto finished;
    reason=8;
    for(u32 i=0;i<number;i++) {
        if(ext[i].high!=5||!ext[i].bytes||ext[i].bytes>0x40000000u||
           ext[i].low>0x40000000u-ext[i].bytes){status=-5;goto finished;}
    }
    flags|=PIN_ADDED;reason=9;status=unpin(handle);
    if(status||p[9]!=pins||p[8]!=owners+1)goto finished;
    flags|=PIN_REMOVED;reason=10;status=drop(handle);
    if(status||p[8]!=owners||p[9]!=pins||word(p,4)!=seq||word(p,0)!=TRIP_KIND)goto finished;
    flags|=OWNER_REMOVED;uncertain=0;reason=0;status=0;
finished:
    if(locked) {
        int release=leave();
        if(release){uncertain=1;status=release;reason=11;}
    }
    if(reason&&status==0)status=-5;
    s->data=reason?(u32)status:seq;
    __asm__ volatile("dmb sy" ::: "memory");
    s->phase=(reason?4u:3u)|((task&511u)<<3)|((count&15u)<<12)|(flags<<16)|(reason<<24);
    /* Any ambiguous mutation or unlock retains this frame and descriptor array. */
    if(uncertain)for(;;)__asm__ volatile("wfe" ::: "memory");
}
