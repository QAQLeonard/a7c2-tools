#include "native_pipeline_driver.h"
#include "precapture_query_wire.h"
typedef void (*sender_fn)(u32,const void *,wf_tick,unsigned short,void *,wf_tick);
static u32 word(const u8 *p) {return (u32)p[0]|(u32)p[1]<<8|(u32)p[2]<<16|(u32)p[3]<<24;}
static void put(u8 *p,u32 v) {for(u32 i=0;i<4;i++)p[i]=(u8)(v>>(8*i));}
static void phase(struct pc_native_driver *s,u32 value){__atomic_store_n(&s->phase,value,__ATOMIC_RELEASE);}
static int fault(struct pc_native_driver *s,int error) {s->error=error;phase(s,PC_NATIVE_UNCERTAIN);return -5;}
static int valid(const struct pc_native_driver *s) {
    return s&&s->magic==PC_NATIVE_DRIVER_MAGIC&&s->sender&&s->nonce&&
        s->phase<=PC_NATIVE_STARTING&&!s->reserved0&&!s->reserved1;
}
static int header(struct pc_native_driver *s,u32 command) {
    if(s->context>=0xfffffffeu)return fault(s,-75);
    ++s->context;
    for(u32 i=0;i<sizeof(s->request);i++)s->request[i]=0;
    s->request[0]=5;s->request[2]=(u8)command;s->request[3]=(u8)(command>>8);
    put(s->request+4,s->context);return 0;
}
static void send(struct pc_native_driver *s,u32 bytes,u32 reply_command,u32 reply_bytes) {
    sender_fn f=(sender_fn)(__UINTPTR_TYPE__)s->sender;
    for(u32 i=0;i<sizeof(s->reply);i++)s->reply[i]=0;
    ++s->submitted;
    f(PC_NATIVE_S1_ROUTE,s->request,bytes,(unsigned short)reply_command,
        reply_bytes?s->reply:0,reply_bytes);
}
static int configuration(struct pc_native_driver *s,u32 bits,u32 ms) {
    s->stage=1;if(header(s,0x4172))return -5;
    put(s->request+8,bits);put(s->request+12,ms);send(s,16,0,0);
    return 0; /* Enqueued configuration alone is NEVER an applied claim. */
}
static int snapshot(struct pc_native_driver *s,u32 enabled,u32 bits,u32 ms) {
    s->stage=2;if(header(s,0x4172))return -5;
    put(s->request+8,PRECAPTURE_QUERY_REQUEST_MAGIC);send(s,12,0x4172,32);
    u32 flags=word(s->reply+20),stage=word(s->reply+24),duration=word(s->reply+28);
    if(word(s->reply)!=0x41720001u||word(s->reply+4)!=s->context||
        word(s->reply+8)!=PRECAPTURE_QUERY_REPLY_MAGIC||word(s->reply+12)!=PC_NATIVE_SOURCE_TAG||
        (flags&~0x31fu)||(flags&12u)||stage||duration!=ms||(flags>>8)!=bits||
        (flags&0x11u)!=(enabled?0x11u:0u))return fault(s,-84);
    s->generation=word(s->reply+16);s->flags=flags;s->trigger=bits;s->duration=duration;
    return 0;
}
static int shooting(struct pc_native_driver *s,u32 enabled) {
    s->stage=3;if(header(s,0x4173))return -5;
    put(s->request+8,enabled);send(s,12,0x4173,12);
    if(word(s->reply)!=0x41730001u||word(s->reply+4)!=s->context||
        word(s->reply+8)!=0xf000u)return fault(s,-5);
    return 0;
}
int pc_native_prepare_check(const struct pc_native_driver *s,const struct pc_native_binding *b) {
    if(!s||!b||!b->sender||(b->sender&3)||!(u32)b->nonce||(u32)b->nonce>0x7fffffffu||b->source_tag!=PC_NATIVE_SOURCE_TAG||b->reserved)return -22;
    const volatile u8 *old=(const volatile u8 *)s;
    for(u32 i=0;i<sizeof(*s);i++)if(old[i])return -16;
    return 1;
}
int pc_native_prepare(struct pc_native_driver *s,const struct pc_native_binding *b) {
    int checked=pc_native_prepare_check(s,b);if(checked!=1)return checked;
    s->magic=PC_NATIVE_DRIVER_MAGIC;s->sender=b->sender;s->nonce=b->nonce;
    s->context=(u32)b->nonce-1u; /* First OFF context binds the CP ledger nonce. */
    if(configuration(s,0,0))return -5;
    phase(s,PC_NATIVE_PREPARED);s->stage=0;return 1;
}
int pc_native_confirm(struct pc_native_driver *s,wf_tick nonce) {
    if(!valid(s)||s->nonce!=nonce)return -22;
    if(s->phase!=PC_NATIVE_PREPARED)return s->phase==PC_NATIVE_UNCERTAIN?-5:-16;
    if(snapshot(s,0,0,0))return -5;
    phase(s,PC_NATIVE_OFF);s->stage=0;return 1;
}
int pc_native_menu(struct pc_native_driver *s,const u8 *p,u32 n) {
    static const u32 times[20]={5,10,20,30,40,50,60,70,80,90,100,200,300,400,500,600,700,800,900,1000};
    if(!valid(s)||!p||n!=8)return -22;
    if(s->phase==PC_NATIVE_UNCERTAIN)return -5;
    if(s->phase!=PC_NATIVE_OFF&&s->phase!=PC_NATIVE_ON)return -16;
    u32 ms=(u32)p[0]|(u32)p[1]<<8,bits=p[2];
    if(!ms&&!bits) {
        if(s->phase==PC_NATIVE_OFF&&s->trigger==0&&s->duration==0)return 0;
    } else {
        if(!bits||bits>3)return -22;
        u32 found=0;for(u32 i=0;i<20;i++)if(ms==times[i])found=1;
        if(!found)return -22;
        if(s->phase==PC_NATIVE_ON&&s->trigger==bits&&s->duration==ms)return 0;
    }
    if(s->phase==PC_NATIVE_ON) {
        if(shooting(s,0)||snapshot(s,0,s->trigger,s->duration))return -5;
        /* Match A1 II's control completion boundary: the CP stop/config
         * owner path has completed. RAW/END lifetime diagnostics remain
         * independent; they do not hold the next menu operation pending.
         * Retry only the retained menu configuration, not shooting(0). */
        phase(s,PC_NATIVE_OFF);s->stage=0;return -16;
    }
    if(configuration(s,bits,ms)||snapshot(s,0,bits,ms))return -5;
    if(bits) {
        phase(s,PC_NATIVE_STARTING);
        if(shooting(s,1)||snapshot(s,1,bits,ms))return -5;
        phase(s,PC_NATIVE_ON);
    }
    s->stage=0;return 1;
}
int pc_native_terminal(struct pc_native_driver *s,const struct pc_native_terminal *p){
    if(!valid(s)||!p||p->nonce!=s->nonce||p->generation!=s->generation||p->source_tag!=PC_NATIVE_SOURCE_TAG)return -22;
    if(s->phase!=PC_NATIVE_DRAINING)return -16;
    int ended=(p->end_serial==0xffffffffu&&!p->total)||
        ((p->end_serial&0x80000000u)&&(p->end_serial&0x7fffffffu)==p->total);
    if(!ended||p->unresolved||p->ap_outstanding)return -16;
    phase(s,PC_NATIVE_OFF);return 1;
}
int pc_native_view(const struct pc_native_driver *s,struct pc_native_view *v) {
    if(!valid(s)||!v)return -22;
    *v=(struct pc_native_view){s->phase,s->stage,s->generation,s->flags,s->trigger,s->duration,
        s->error,s->submitted,s->nonce,s->context,0};return 1;
}
