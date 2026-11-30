#include "native_capture_ingress.h"
static void logging_failed(struct pc_capture_ingress *s){
    __atomic_store_n(&s->logging_error,1,__ATOMIC_RELEASE);
    __atomic_store_n(&s->observing,0,__ATOMIC_RELEASE);
}
static u32 identity_word(const u8*p){return (u32)p[0]|(u32)p[1]<<8|(u32)p[2]<<16|(u32)p[3]<<24;}
static void identity(struct pc_capture_ingress*s,u32 ticket){
    u32 index=__atomic_fetch_add(&s->identity_count,1,__ATOMIC_RELAXED);
    if(index>=8u){logging_failed(s);return;}
    struct pc_capture_identity*out=s->identities+index;
    const u8*packet=s->trace.slots[ticket%PC_TRACE_QUEUE_CAPACITY].packet.body;
    const u32 offsets[6]={0,0x90,0x110,0x130,0xa0,0x120};
    out->ticket=ticket+1u;
    for(u32 i=0;i<2;i++){
        wf_tick raw=(wf_tick)identity_word(packet+8*i)|(wf_tick)identity_word(packet+8*i+4)<<32;
        out->raw_info[i]=raw;
        if(!raw)continue;
        const u8*info=(const void*)(__UINTPTR_TYPE__)raw;
        for(u32 j=0;j<5;j++)out->area_keys[i][j]=identity_word(info+offsets[j]);
        out->area_keys[i][5]=identity_word(packet+16+4*i);
    }
    __atomic_store_n(&out->ready,1,__ATOMIC_RELEASE);
}
void pc_capture_identity_snapshot(const struct pc_capture_ingress*s,struct pc_capture_identity out[8]){
    for(u32 i=0;i<8;i++)if(__atomic_load_n(&s->identities[i].ready,__ATOMIC_ACQUIRE))out[i]=s->identities[i];
}
int pc_capture_ingress_begin(struct pc_capture_ingress*s,wf_tick nonce){
    if(!s)return -22;
    int status=pc_trace_begin(&s->trace,nonce);
    if(status==1)__atomic_store_n(&s->observing,1,__ATOMIC_RELEASE);
    return status;
}
int pc_capture_ingress_stop(struct pc_capture_ingress*s){
    if(!s)return -22;
    __atomic_store_n(&s->observing,0,__ATOMIC_RELEASE);
    return __atomic_load_n(&s->inflight,__ATOMIC_ACQUIRE)?-16:0;
}
int pc_capture_ingress_record(struct pc_capture_ingress*s,const u8*request,u8*output,pc_original_record original){
    __atomic_fetch_add(&s->inflight,1,__ATOMIC_ACQ_REL);
    u32 ticket=0;int reserved=0;
    if(__atomic_load_n(&s->observing,__ATOMIC_ACQUIRE)){
        reserved=pc_trace_record_reserve(&s->trace,request,&ticket);
        if(reserved!=1)logging_failed(s);
        else identity(s,ticket);
    }
    int status=original(request,output);
    __atomic_fetch_add(&s->records_forwarded,1,__ATOMIC_RELAXED);
    if(reserved==1){
        /* An error does not establish initialized native output. Record the
         * known failure using local bytes, without reading/writing output. */
        const u8 failed[40]={0};
        if(pc_trace_record_return(&s->trace,ticket,status,status?failed:output)!=1)logging_failed(s);
    }
    __atomic_fetch_sub(&s->inflight,1,__ATOMIC_RELEASE);
    return status;
}
void pc_capture_ingress_finished(struct pc_capture_ingress*s,void*payload,pc_original_finished original){
    __atomic_fetch_add(&s->inflight,1,__ATOMIC_ACQ_REL);
    u32 ticket=0;int reserved=0;
    if(__atomic_load_n(&s->observing,__ATOMIC_ACQUIRE)){
        reserved=pc_trace_finish_reserve(&s->trace,payload,&ticket);
        if(reserved!=1)logging_failed(s);
    }
    original(payload);
    __atomic_fetch_add(&s->finished_forwarded,1,__ATOMIC_RELAXED);
    if(reserved==1&&pc_trace_publish(&s->trace,ticket)!=1)logging_failed(s);
    __atomic_fetch_sub(&s->inflight,1,__ATOMIC_RELEASE);
}
