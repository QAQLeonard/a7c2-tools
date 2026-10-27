#include "writer_receipt.h"
static u32 word(const u8 *p) {
    return (u32)p[0]|((u32)p[1]<<8)|((u32)p[2]<<16)|((u32)p[3]<<24);
}
static wf_tick pointer(const u8 *p) {return (wf_tick)word(p)|((wf_tick)word(p+4)<<32);}
static int valid(const struct pc_writer *s) {
    return s&&s->magic==PC_WRITER_MAGIC&&s->phase<=PC_WRITER_UNKNOWN&&
        s->key_count<=4&&s->history_count<=PC_WRITER_HISTORY&&
        s->early_count<=PC_WRITER_EARLY&&(!s->raw_key||s->raw_key==s->handle);
}
static int same(struct pc_writer_key a,struct pc_writer_key b) {
    return a.media==b.media&&a.record==b.record;
}
static int unknown(struct pc_writer *s) {s->phase=PC_WRITER_UNKNOWN;return -5;}
static int notify(struct pc_writer *s,struct pc_writer_key key,u32 error) {
    for(u32 i=0;i<s->key_count;i++)if(same(key,s->keys[i])) {
        if(error)return unknown(s);
        u32 bit=1u<<i;
        if(s->ack_mask&bit)return 0;
        s->ack_mask|=bit;
        if(s->ack_mask==((1u<<s->key_count)-1))s->phase=PC_WRITER_ACKED;
        return 1;
    }
    return 0;
}
int precapture_writer_reserve(struct pc_writer *s,const struct wf_action *a,const u8 *in,u32 n) {
    if(!s||!a||!in||n!=0x150||a->kind!=WF_SAVE||!a->generation||!a->ticket||!a->lease||!a->handle)return -22;
    wf_tick raw0=pointer(in+0x18),raw1=pointer(in+0x20);
    /* This first binding is intentionally limited to ONE RAW object. Two
     * RAW objects would require separately proven per-object write coverage.
     * JPEG/HIF siblings do not become additional owned RAW references here.
     */
    if((!raw0&&!raw1)||(raw0&&raw1))return -95;
    if(!s->magic) {
        const u8 *p=(const u8 *)s;
        for(u32 i=0;i<sizeof(*s);i++)if(p[i])return -16;
        s->magic=PC_WRITER_MAGIC;
    }
    if(!valid(s))return -22;
    if(s->phase==PC_WRITER_UNKNOWN)return -5;
    if(s->phase!=PC_WRITER_IDLE)return -16;
    /* Reserve enough history BEFORE invoking the original RecordStill. Its
     * output can contain at most four media/record pairs. Never invoke it
     * first and discover afterwards that the keys cannot be retained.
     */
    if(s->history_count>PC_WRITER_HISTORY-4)return -28;
    s->generation=a->generation;s->ticket=a->ticket;s->lease=a->lease;s->handle=a->handle;
    s->raw_slot=raw1?1:0;s->raw_info=raw0?raw0:raw1;s->key_count=0;s->ack_mask=0;s->early_count=0;s->raw_key=0;
    s->phase=PC_WRITER_RESERVED;return 1;
}
int precapture_writer_reserve_native(struct pc_writer *s,const struct wf_action *a,
    const struct pc_writer_native_input *p,u32 n) {
    if(!s||!a||!p||n!=sizeof(*p))return -22;
    wf_tick raw0=pointer(p->request+0x18),raw1=pointer(p->request+0x20);
    if((!raw0&&!raw1)||(raw0&&raw1))return -95;
    if(p->raw_info!=(raw0?raw0:raw1))return -116;
    u32 key=word(p->raw+0x120);
    if((key&0xffff0000u)||!(key&0x8000u)||(key&1023u)==1023u)return -22;
    if(key!=a->handle)return -116;
    int r=precapture_writer_reserve(s,a,p->request,sizeof(p->request));
    if(r==1)s->raw_key=key;
    return r;
}
int precapture_writer_bind(struct pc_writer *s,const struct pc_writer_binding *b) {
    if(!valid(s)||!b||b->reserved)return -22;
    if(s->phase==PC_WRITER_UNKNOWN)return -5;
    if(s->phase!=PC_WRITER_RESERVED)return -16;
    /* This call observes a completed original submission. Any unmatchable
     * result keeps its binding UNKNOWN;it never permits a retry or free.
     */
    if(b->api_status||word(b->result)!=PC_WRITER_RECORDSTILL_OUT_TAG||b->raw_info!=s->raw_info)return unknown(s);
    u32 count=word(b->result+4);
    if(!count||count>4)return unknown(s);
    struct pc_writer_key keys[4];
    for(u32 i=0;i<count;i++) {
        keys[i]=(struct pc_writer_key){word(b->result+8+8*i),word(b->result+12+8*i)};
        for(u32 j=0;j<i;j++)if(same(keys[i],keys[j]))return unknown(s);
        for(u32 j=0;j<s->history_count;j++)if(same(keys[i],s->history[j]))return unknown(s);
    }
    for(u32 i=0;i<count;i++) {
        s->keys[i]=keys[i];s->history[s->history_count++]=keys[i];
    }
    s->key_count=count;s->phase=PC_WRITER_BOUND;
    for(u32 i=0;i<s->early_count;i++)
        if(notify(s,s->early[i].key,s->early[i].error)<0)return -5;
    return 1;
}
int precapture_writer_notify(struct pc_writer *s,const u8 *p,u32 n) {
    if(!valid(s)||!p||n!=88)return -22;
    return -95; /* A bare payload carries no proven Finished-slot origin. */
}
int precapture_writer_notify_event(struct pc_writer *s,u32 event,const u8 *p,u32 n) {
    if(!valid(s)||!p||n!=88)return -22;
    if(s->phase==PC_WRITER_UNKNOWN)return -5;
    if(event!=PC_WRITER_FINISHED_EVENT||word(p+4)!=1)return 0;
    struct pc_writer_key key={word(p+8),word(p+12)};
    if(s->phase==PC_WRITER_RESERVED) {
        /* Native completion can precede the observer of RecordStill's return.
         * Preserve bounded early receipts;resolve them only against its real
         * output. Overflow retains UNKNOWN rather than dropping an event.
         */
        if(s->early_count==PC_WRITER_EARLY)return unknown(s);
        s->early[s->early_count++]=(struct pc_writer_event){key,word(p+84)};
        return 1;
    }
    if(s->phase!=PC_WRITER_BOUND&&s->phase!=PC_WRITER_ACKED)return 0;
    return notify(s,key,word(p+84));
}
int precapture_writer_check_completion(struct pc_writer *s,const struct wf_completion *c) {
    if(!valid(s)||!c)return -22;
    if(c->kind!=WF_SAVE||c->generation!=s->generation||c->ticket!=s->ticket||c->lease!=s->lease)return -116;
    if(c->outcome==WF_UNKNOWN)return unknown(s);
    if(c->outcome!=WF_APPLIED)return -22;
    /* ACKED is necessary,not sufficient. The native adapter must still prove
     * its real save/terminal/reference contract before submitting APPLIED.
     */
    if(s->phase!=PC_WRITER_ACKED)return s->phase==PC_WRITER_UNKNOWN?-5:-16;
    return 1;
}
int precapture_writer_commit(struct pc_writer *s,const struct wf_completion *c) {
    int r=precapture_writer_check_completion(s,c);
    if(r!=1)return r;
    s->phase=PC_WRITER_IDLE;
    /* History deliberately lasts until process exit:an old delayed native
     * notification contains no workflow generation. Reused keys must refuse.
     */
    return 1;
}
int precapture_writer_view(const struct pc_writer *s,struct pc_writer_view *v) {
    if(!valid(s)||!v)return -22;
    *v=(struct pc_writer_view){s->phase,s->generation,s->ticket,s->lease,s->handle,
        s->key_count,s->ack_mask,s->history_count};return 1;
}
