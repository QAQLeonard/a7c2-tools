#include "native_trace.h"
static u32 word(const u8 *p){return (u32)p[0]|(u32)p[1]<<8|(u32)p[2]<<16|(u32)p[3]<<24;}
static wf_tick pointer(const u8 *p){return (wf_tick)word(p)|(wf_tick)word(p+4)<<32;}
static void put(u8 *p,u32 v){for(u32 i=0;i<4;i++)p[i]=v>>(8*i);}
static void putptr(u8 *p,wf_tick v){put(p,(u32)v);put(p+4,(u32)(v>>32));}
static int fault(struct pc_trace *s,u32 why){u32 zero=0;__atomic_compare_exchange_n(&s->fault,&zero,why,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE);return -5;}
int pc_trace_begin(struct pc_trace *s,wf_tick nonce){
    if(!s||!nonce)return -22;
    const volatile u8 *p=(void *)s;for(u32 i=0;i<sizeof(*s);i++)if(p[i])return -16;
    for(u32 i=0;i<PC_TRACE_QUEUE_CAPACITY;i++)s->slots[i].sequence=i;
    s->nonce=nonce;__atomic_store_n(&s->ready,1,__ATOMIC_RELEASE);return 1;
}
static int reserve(struct pc_trace *s,const struct pc_trace_packet *p,u32 *ticket){
    if(!s||!p||!ticket||__atomic_load_n(&s->ready,__ATOMIC_ACQUIRE)!=1)return -22;
    if(__atomic_load_n(&s->fault,__ATOMIC_ACQUIRE))return -5;
    u32 pos=__atomic_load_n(&s->enqueue,__ATOMIC_ACQUIRE);
    for(u32 tries=0;tries<32;tries++){
        if(pos>=0x7ffffff0u)return fault(s,1);
        struct pc_trace_slot *slot=&s->slots[pos%PC_TRACE_QUEUE_CAPACITY];
        u32 sequence=__atomic_load_n(&slot->sequence,__ATOMIC_ACQUIRE);
        if(sequence==pos){
            if(!__atomic_compare_exchange_n(&s->enqueue,&pos,pos+1,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE))continue;
            slot->packet=*p;*ticket=pos;return 1;
        }
        if((int)(sequence-pos)<0)return fault(s,2);
        pos=__atomic_load_n(&s->enqueue,__ATOMIC_ACQUIRE);
    }return fault(s,3);
}
int pc_trace_record_reserve(struct pc_trace *s,const u8 *request,u32 *ticket){
    if(!s||!request||!ticket||__atomic_load_n(&s->ready,__ATOMIC_ACQUIRE)!=1)return -22;
    struct pc_trace_packet p={1,0,{0}};
    /* RecordStill's original input owns these two live RawInfo pointers for
     * the call. Snapshot before it can release/reuse them;never reread later. */
    for(u32 i=0;i<2;i++){
        wf_tick raw=pointer(request+0x18+8*i);putptr(p.body+8*i,raw);
        if(raw){
            __UINTPTR_TYPE__ at=(__UINTPTR_TYPE__)raw;
            /* Native RawInfo fields here are 32-bit words; packed AP objects
             * need not meet an invented 8-byte object alignment. */
            if((wf_tick)at!=raw||at&3||at+0x124<=at){s->rejected_raw=raw;return fault(s,4);}
            const u8 *info=(const u8 *)at;put(p.body+16+4*i,word(info+0x120));
        }
    }
    return reserve(s,&p,ticket);
}
int pc_trace_record_return(struct pc_trace *s,u32 ticket,int status,const u8 *output){
    if(!s||!output||ticket>=__atomic_load_n(&s->enqueue,__ATOMIC_ACQUIRE)||
       ticket<__atomic_load_n(&s->dequeue,__ATOMIC_ACQUIRE))return -22;
    struct pc_trace_slot *slot=&s->slots[ticket%PC_TRACE_QUEUE_CAPACITY];
    if(__atomic_load_n(&slot->sequence,__ATOMIC_ACQUIRE)!=ticket||slot->packet.kind!=1)return fault(s,5);
    slot->packet.status=status;for(u32 i=0;i<40;i++)slot->packet.body[24+i]=output[i];
    return pc_trace_publish(s,ticket);
}
int pc_trace_finish_reserve(struct pc_trace *s,const u8 *payload,u32 *ticket){
    if(!payload)return -22;
    struct pc_trace_packet p={2,0,{0}};for(u32 i=0;i<88;i++)p.body[i]=payload[i];
    return reserve(s,&p,ticket);
}
int pc_trace_publish(struct pc_trace *s,u32 ticket){
    if(!s||ticket>=__atomic_load_n(&s->enqueue,__ATOMIC_ACQUIRE)||ticket<__atomic_load_n(&s->dequeue,__ATOMIC_ACQUIRE))return -22;
    u32 expected=ticket;
    if(!__atomic_compare_exchange_n(&s->slots[ticket%PC_TRACE_QUEUE_CAPACITY].sequence,&expected,ticket+1,0,__ATOMIC_RELEASE,__ATOMIC_ACQUIRE))return fault(s,5);
    return __atomic_load_n(&s->fault,__ATOMIC_ACQUIRE)?-5:1;
}
static int same(struct pc_writer_key a,struct pc_writer_key b){return a.media==b.media&&a.record==b.record;}
static void complete(struct pc_trace_record *r){
    u32 raw_mask=(r->raw_info[0]?1u:0u)|(r->raw_info[1]?2u:0u);
    r->complete=!r->error&&raw_mask&&r->key_count&&r->ack_mask==((1u<<r->key_count)-1)&&r->cp_final_mask==raw_mask;
}
int pc_trace_lifetime(struct pc_trace *s,const struct pc_cp_lifetime_record *row){
    if(!s||!row||!row->serial||!row->kind||!row->handle||row->sequence==0xffffffffu||
        row->phase<1||row->phase>4||(row->phase==3&&row->pre_owners_pins!=1))return -22;
    if(row->save_intent!=PC_CP_INTENT_SAVE)return 0;
    if(__atomic_load_n(&s->fault,__ATOMIC_ACQUIRE))return -5;
    u32 matched=0;for(u32 j=0;j<s->count;j++)for(u32 k=0;k<2;k++){
        struct pc_trace_record *r=&s->records[j];
        if(!r->raw_info[k]||r->raw_keys[k]!=row->handle)continue;
        if((r->cp_final_mask&(1u<<k))&&r->cp_serial[k]!=row->serial)continue;
        if(r->cp_serial[k]&&(r->cp_serial[k]!=row->serial||r->cp_sequence[k]!=row->sequence||
            r->cp_frame_count[k]!=row->frame_count||r->cp_reference_count[k]!=row->reference_count))return fault(s,12);
        if((r->cp_final_mask&(1u<<k))&&row->phase!=3)return fault(s,14);
        r->cp_serial[k]=row->serial;r->cp_sequence[k]=row->sequence;
        r->cp_frame_count[k]=row->frame_count;r->cp_reference_count[k]=row->reference_count;matched=1;
        if(row->phase==PC_CP_LIFE_UNKNOWN||row->native_status){r->error=1;return fault(s,13);}
        if(row->phase==PC_CP_LIFE_FINAL_REFERENCE_RETURNED)r->cp_final_mask|=1u<<k;
        complete(r);
    }return matched;
}
int pc_trace_acknowledge(struct pc_trace *s,u32 serial){
    if(!s||!serial)return -22;
    if(__atomic_load_n(&s->fault,__ATOMIC_ACQUIRE))return -5;
    u32 found=0;
    for(u32 j=0;j<s->count;j++)for(u32 k=0;k<2;k++){
        struct pc_trace_record *r=&s->records[j];
        if(r->cp_serial[k]!=serial)continue;
        if(!(r->cp_final_mask&(1u<<k))||r->error||(r->cp_ack_mask&(1u<<k)))return fault(s,15);
        found=1;
    }
    if(!found||s->cp_acknowledged==0xffffffffu)return fault(s,15);
    for(u32 j=0;j<s->count;j++)for(u32 k=0;k<2;k++)
        if(s->records[j].cp_serial[k]==serial)s->records[j].cp_ack_mask|=1u<<k;
    s->cp_acknowledged++;return 1;
}
static int retire(struct pc_trace *s){
    if(s->count<PC_TRACE_CAPACITY)return 1;
    for(u32 j=0;j<s->count;j++){
        struct pc_trace_record *r=&s->records[j];
        if(!r->complete||r->cp_ack_mask!=r->cp_final_mask)continue;
        if(s->retired_records==0xffffffffu||s->retired_files>0xffffffffu-r->key_count)return fault(s,16);
        s->retired_records++;s->retired_files+=r->key_count;
        for(u32 k=j+1;k<s->count;k++)s->records[k-1]=s->records[k];
        s->records[--s->count]=(struct pc_trace_record){0};return 1;
    }return fault(s,6); /* Never consume unresolved history to make room. */
}
static int consume(struct pc_trace *s,u32 ticket,const struct pc_trace_packet *p){
    if(p->kind==1){
        /* Check file identity conflicts before retiring any old observation. */
        const u8 *out=p->body+24;u32 keys=word(out+4);
        if(!p->status&&word(out)==PC_WRITER_RECORDSTILL_OUT_TAG&&keys&&keys<=4)
            for(u32 i=0;i<keys;i++)for(u32 j=0;j<s->count;j++)for(u32 k=0;k<s->records[j].key_count;k++)
                if(same((struct pc_writer_key){word(out+8+8*i),word(out+12+8*i)},s->records[j].keys[k]))return fault(s,8);
        if(retire(s)!=1)return -5;
        struct pc_trace_record *r=&s->records[s->count++];r->ticket=ticket+1;r->returned=1;
        for(u32 i=0;i<2;i++){
            r->raw_info[i]=pointer(p->body+8*i);r->raw_keys[i]=word(p->body+16+4*i);
            if(r->raw_info[i])r->raw_count++;
        }
        if(p->status||word(out)!=PC_WRITER_RECORDSTILL_OUT_TAG||!word(out+4)||word(out+4)>4){r->error=1;return fault(s,7);}
        r->key_count=word(out+4);
        for(u32 i=0;i<r->key_count;i++){
            r->keys[i]=(struct pc_writer_key){word(out+8+8*i),word(out+12+8*i)};
            for(u32 j=0;j<s->count;j++)for(u32 k=0;k<s->records[j].key_count;k++){
                if(j==s->count-1&&k>=i)break;
                if(same(r->keys[i],s->records[j].keys[k])){r->error=1;return fault(s,8);}
            }
        }return 1;
    }
    if(p->kind!=2)return fault(s,9);
    s->finished++;
    if(word(p->body+4)!=1)return 0;
    struct pc_writer_key key={word(p->body+8),word(p->body+12)};
    for(u32 j=0;j<s->count;j++)for(u32 k=0;k<s->records[j].key_count;k++)if(same(key,s->records[j].keys[k])){
        if(word(p->body+84)){s->records[j].error=word(p->body+84);return fault(s,10);}
        s->records[j].ack_mask|=1u<<k;complete(&s->records[j]);return 1;
    }
    s->unmatched++;return 0; /* Ordinary/earlier camera writes are not adopted. */
}
int pc_trace_pump(struct pc_trace *s){
    if(!s||__atomic_load_n(&s->ready,__ATOMIC_ACQUIRE)!=1)return -22;
    if(__atomic_load_n(&s->fault,__ATOMIC_ACQUIRE))return -5;
    for(u32 i=0;i<PC_TRACE_QUEUE_CAPACITY;i++){
        u32 pos=__atomic_load_n(&s->dequeue,__ATOMIC_ACQUIRE);
        struct pc_trace_slot *slot=&s->slots[pos%PC_TRACE_QUEUE_CAPACITY];
        if(__atomic_load_n(&slot->sequence,__ATOMIC_ACQUIRE)!=pos+1)
            return pos!=__atomic_load_n(&s->enqueue,__ATOMIC_ACQUIRE)?-11:0;
        int r=consume(s,pos,&slot->packet);if(r<0)return r;
        __atomic_store_n(&slot->sequence,pos+PC_TRACE_QUEUE_CAPACITY,__ATOMIC_RELEASE);
        __atomic_store_n(&s->dequeue,pos+1,__ATOMIC_RELEASE);
    }return 0;
}
int pc_trace_snapshot(const struct pc_trace *s,struct pc_trace_view *v,struct pc_trace_record *records,u32 capacity){
    if(!s||!v||(!records&&capacity))return -22;
    if(__atomic_load_n(&s->ready,__ATOMIC_ACQUIRE)!=1)return -16;
    if(s->count>PC_TRACE_CAPACITY||capacity<s->count)return -22;
    u32 completed=0;for(u32 i=0;i<s->count;i++)completed+=!!s->records[i].complete;
    u32 ended=(s->cp_end_serial==0xffffffffu&&!s->cp_total)||((s->cp_end_serial&0x80000000u)&&(s->cp_end_serial&0x7fffffffu)==s->cp_total);
    *v=(struct pc_trace_view){4,__atomic_load_n(&s->fault,__ATOMIC_ACQUIRE),
        __atomic_load_n(&s->enqueue,__ATOMIC_ACQUIRE),__atomic_load_n(&s->dequeue,__ATOMIC_ACQUIRE),
        s->count,s->finished,s->unmatched,completed,s->nonce,s->cp_total,s->cp_discarded,s->cp_end_serial,s->cp_unresolved,s->cp_acknowledged,
        ended&&!s->cp_unresolved&&!__atomic_load_n(&s->fault,__ATOMIC_ACQUIRE)&&
        s->cp_discarded<=s->cp_total&&s->cp_acknowledged==s->cp_total-s->cp_discarded&&
        completed==s->count&&__atomic_load_n(&s->enqueue,__ATOMIC_ACQUIRE)==__atomic_load_n(&s->dequeue,__ATOMIC_ACQUIRE),s->retired_records,s->retired_files};
    for(u32 i=0;i<s->count;i++)records[i]=s->records[i];return 1;
}
