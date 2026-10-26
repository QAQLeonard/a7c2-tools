#include "precapture_session.h"
typedef __UINTPTR_TYPE__ session_ptr;

static int valid(const struct pc_session *s) {
    return s&&s->magic==PC_SESSION_MAGIC&&s->workflow.magic==WF_MAGIC&&
        s->workflow.capacity&&s->workflow.capacity<=WF_CAPACITY&&
        s->workflow.duration_ms>=5&&s->workflow.duration_ms<=1000&&
        s->requested_on<=1&&s->active<=1&&
        s->half<=1&&s->full<=1&&s->early_full<=1&&!s->reserved&&
        s->trigger>=1&&s->trigger<=3&&!(s->raw_buttons&~7u);
}
static int separate(const void *a,u32 an,const void *b,u32 bn) {
    session_ptr aa=(session_ptr)a,bb=(session_ptr)b;
    return a&&b&&aa+an>aa&&bb+bn>bb&&!(aa<bb+bn&&bb<aa+an);
}
static int faulted(const struct pc_session *s) {
    return s->workflow.phase==WF_UNCERTAIN;
}
int precapture_session_begin(struct pc_session *s,u32 generation,u32 duration,
    u32 capacity,u32 policy,u32 limit,u32 epoch,u32 original_flag) {
    if(!s)return -22;
    const volatile u8 *p=(const volatile u8 *)s;
    for(u32 i=0;i<sizeof(*s);i++)if(p[i])return -16;
    int result=precapture_workflow_begin(&s->workflow,generation,
        duration?duration:PC_SESSION_DEFAULT_MS,capacity,policy,limit,epoch,original_flag);
    if(result!=1)return result;
    /* Before owner/event publication only. All other fields remain verified
     * zero,including OFF. A valid/live session is never reset or taken over.
     */
    s->trigger=PC_SESSION_BOTH;s->magic=PC_SESSION_MAGIC;
    return 1;
}
int precapture_session_menu(struct pc_session *s,u32 native_switch,u32 native_time,
    u32 native_trigger) {
    static const u32 times[20]={5,10,20,30,40,50,60,70,80,90,100,200,300,400,500,600,700,800,900,1000};
    if(!valid(s)||native_switch>1||native_time>=20||native_trigger>2)return -22;
    if(faulted(s))return -5;
    u32 duration=times[native_time],trigger=native_trigger?native_trigger:PC_SESSION_BOTH;
    int changed=s->workflow.duration_ms!=duration||s->trigger!=trigger;
    if(changed&&(s->active||s->raw_buttons))return -16;
    if(!native_switch&&!s->requested_on&&s->active)return -16;
    /* Validate the whole request before changing either setting. The next
     * lifecycle configures native policy;these stores do not write camera
     * settings,claim a parameter refresh or issue a capture request.
     */
    int result=precapture_session_switch(s,!native_switch);
    if(result<0)return result;
    s->workflow.duration_ms=duration;s->trigger=trigger;
    return changed?1:result;
}
int precapture_session_native_menu_packet(struct pc_session *s,const u8 *p,u32 n) {
    static const u32 times[20]={5,10,20,30,40,50,60,70,80,90,100,200,300,400,500,600,700,800,900,1000};
    if(!valid(s)||n!=8||!separate(s,sizeof(*s),p,n))return -22;
    u32 ms=(u32)p[0]|((u32)p[1]<<8),trigger=p[2];
    if(!ms&&!trigger)return precapture_session_switch(s,0);
    if(!ms||!trigger||trigger>3)return -22;
    for(u32 i=0;i<20;i++)if(times[i]==ms)
        return precapture_session_menu(s,0,i,trigger==PC_SESSION_BOTH?0:trigger);
    return -22;
}
int precapture_session_switch(struct pc_session *s,u32 on) {
    if(!valid(s)||on>1)return -22;
    if(faulted(s))return -5;
    if(s->requested_on==on)return 0;
    if(on&&s->active)return -16; /* Off cannot be undone before drain/restore. */
    if(!on&&s->active) {
        int result=precapture_workflow_cancel(&s->workflow);
        if(result<0)return result;
        /* After S2,cancel is a no-op:finish its save before becoming OFF. */
    }
    s->requested_on=on;
    return 1;
}
static int start(struct pc_session *s) {
    if(s->workflow.phase==WF_DONE) {
        u32 generation=s->workflow.generation;
        if(generation>=0xfffffffeu)return -75;
        int result=precapture_workflow_rearm(&s->workflow,generation+1u);
        if(result!=1)return result;
    }
    if(s->workflow.phase!=WF_CONFIGURE||s->workflow.issued||s->workflow.count)return -16;
    s->active=1;s->early_full=0;s->result=WF_NO_RESULT;
    return 1;
}
static int feed(struct pc_session *s,const struct pc_session_buttons *b) {
    if(!valid(s)||!separate(s,sizeof(*s),b,sizeof(*b))||b->half>1||b->full>1)return -22;
    if(faulted(s))return -5;
    u32 rise_half=b->half&&!s->half,rise_full=b->full&&!s->full;
    u32 fall_half=!b->half&&s->half;
    if(rise_full&&s->active&&!b->full_tick)return -22;
    s->half=b->half;s->full=b->full;
    if(!s->active) {
        if(s->requested_on&&rise_half&&!b->full)return start(s);
        return 0; /* Ordinary native capture and AF/AE always proceed. */
    }
    if(rise_full&&!s->workflow.triggered&&!s->workflow.cancelled) {
        if(s->workflow.phase<WF_START) {
            s->early_full=1;
            return precapture_workflow_cancel(&s->workflow);
        }
        /* Preserve the real S2 reference exactly once. Same-level button
         * reports do not replace its time or restart the workflow.
         */
        int result=precapture_workflow_trigger(&s->workflow,b->full_tick);
        if(result<0)return result;
    }
    if(fall_half)return precapture_workflow_cancel(&s->workflow);
    return 1;
}
int precapture_session_buttons(struct pc_session *s,const struct pc_session_buttons *b) {
    int result=feed(s,b);
    if(result>=0)s->raw_buttons=b->half|(b->full<<2);
    return result;
}
int precapture_session_native_buttons(struct pc_session *s,const struct pc_session_native_buttons *b) {
    if(!valid(s)||!separate(s,sizeof(*s),b,sizeof(*b))||
        b->half>1||b->af_on>1||b->full>1||b->reserved)return -22;
    struct pc_session_buttons selected={
        (s->trigger&PC_SESSION_HALF?b->half:0)|(s->trigger&PC_SESSION_AF_ON?b->af_on:0),
        b->full,b->full_tick};
    int result=feed(s,&selected);
    if(result>=0)s->raw_buttons=b->half|(b->af_on<<1)|(b->full<<2);
    return result;
}
int precapture_session_next(struct pc_session *s,struct wf_action *out) {
    if(!valid(s)||!separate(s,sizeof(*s),out,sizeof(*out)))return -22;
    if(faulted(s))return -5;
    if(!s->active)return 0;
    return precapture_workflow_next(&s->workflow,out);
}
int precapture_session_complete(struct pc_session *s,const struct wf_completion *c) {
    if(!valid(s)||!separate(s,sizeof(*s),c,sizeof(*c)))return -22;
    if(faulted(s))return -5;
    if(!s->active)return -116;
    int result=precapture_workflow_complete(&s->workflow,c);
    if(result==1&&s->workflow.phase==WF_DONE) {
        s->result=s->early_full?WF_NO_PRETRIGGER:s->workflow.result;
        s->active=0;
    }
    return result;
}
int precapture_session_frame(struct pc_session *s,u32 generation,u32 serial,
    const struct wf_frame *f,const u8 *native_frame) {
    if(!valid(s)||!separate(s,sizeof(*s),f,sizeof(*f))||
        !separate(s,sizeof(*s),native_frame,0x6800))return -22;
    if(faulted(s))return -5;
    if(!s->active)return -16;
    return precapture_workflow_frame(&s->workflow,generation,serial,f,native_frame);
}
int precapture_session_view(const struct pc_session *s,struct pc_session_view *v) {
    if(!valid(s)||!separate(s,sizeof(*s),v,sizeof(*v)))return -22;
    u32 status=s->requested_on?PC_SESSION_READY:PC_SESSION_OFF;
    if(s->active)status=s->requested_on&&!s->workflow.cancelled&&!s->workflow.triggered?
        PC_SESSION_CAPTURING:PC_SESSION_ENDING;
    if(faulted(s))status=PC_SESSION_FAULT;
    *v=(struct pc_session_view){status,s->requested_on,s->active,
        s->workflow.generation,s->result,s->workflow.saved,s->workflow.count,
        s->workflow.duration_ms,s->trigger};
    return 1;
}
