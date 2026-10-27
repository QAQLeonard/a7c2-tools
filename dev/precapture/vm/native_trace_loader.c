#include "../native_trace.h"
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <pthread.h>
static void check(int yes,const char *why){if(!yes){printf("TRACE_FAIL %s\n",why);fflush(stdout);exit(1);}}
static void put(u8 *p,u32 v){memcpy(p,&v,4);}
static void request(u8 *p,u8 *raw,u32 key){memset(p,0,0x150);memset(raw,0,0x150);uintptr_t at=(uintptr_t)raw;memcpy(p+0x18,&at,8);put(raw+0x120,key);}
static void result(u8 *p,u32 record){memset(p,0,40);put(p,0x1d);put(p+4,1);put(p+8,7);put(p+12,record);}
static void event(u8 *p,u32 record,u32 error){memset(p,0,88);put(p,0x100d);put(p+4,1);put(p+8,7);put(p+12,record);put(p+84,error);}
static void submit(struct pc_trace *s,u32 key,u32 rec,int status){
    _Alignas(8) u8 in[0x150],raw[0x150],out[40];u32 t;
    request(in,raw,key);result(out,rec);
    check(pc_trace_record_reserve(s,in,&t)==1,"reserve original input");
    check(pc_trace_record_return(s,t,status,out)==1,"publish actual return");
}
static void finish(struct pc_trace *s,u32 rec,u32 error){u8 e[88];u32 t;event(e,rec,error);check(pc_trace_finish_reserve(s,e,&t)==1,"reserve Finished source");check(pc_trace_publish(s,t)==1,"publish after original handler");}
static struct pc_trace concurrent;
static void *producer(void *opaque){
    u32 id=(u32)(uintptr_t)opaque;
    for(u32 i=0;i<4;i++){u32 rec=id*4+i+1;submit(&concurrent,0x8400+rec,rec,0);finish(&concurrent,rec,0);}return 0;
}
int main(void){
    struct pc_trace s={0};check(pc_trace_begin(&s,9)==1,"owned trace init");
    _Alignas(8) u8 in[0x150],raw[0x150],out[40];u32 t;
    request(in,raw,0x8400);result(out,11);
    check(pc_trace_record_reserve(&s,in,&t)==1,"pre-call reservation");
    finish(&s,11,0);check(pc_trace_pump(&s)==-11&&!s.count,"early Finished waits for native return");
    put(raw+0x120,0x8401);check(pc_trace_record_return(&s,t,0,out)==1,"native return published");
    check(pc_trace_pump(&s)==0&&s.count==1&&s.records[0].raw_keys[0]==0x8400&&s.records[0].ack_mask==1,"copied RAW key matches actual file receipt");
    check(s.records[0].ticket==1&&s.records[0].raw_info[0]==(uintptr_t)raw,"stable observation ticket and pointer");
    struct pc_cp_lifetime_record life={1,0x8400,77,0x5056e,PC_CP_INTENT_SAVE,100,201,1,0,2};
    check(pc_trace_lifetime(&s,&life)==1&&!s.records[0].complete,"Finished does not imply final CP reference return");
    life.phase=3;check(pc_trace_lifetime(&s,&life)==1&&s.records[0].complete&&s.records[0].cp_sequence[0]==77,
        "final CP serial and sequence close the observed frame");
    struct pc_trace_view terminal_view;struct pc_trace_record terminal_records[64];
    s.cp_total=1;s.cp_end_serial=0x80000001u;
    check(pc_trace_snapshot(&s,&terminal_view,terminal_records,64)==1&&!terminal_view.terminal,
        "final saved CP row cannot terminate before its metadata ACK");
    check(pc_trace_acknowledge(&s,1)==1,"CP ACK applies only to matched final serial");
    check(pc_trace_snapshot(&s,&terminal_view,terminal_records,64)==1&&terminal_view.terminal,
        "END plus file receipt plus final CP return plus ACK permits terminal");
    struct pc_trace cancel={0};check(pc_trace_begin(&cancel,13)==1,"cancel without AP writer init");
    cancel.cp_total=20;cancel.cp_discarded=20;cancel.cp_end_serial=0x80000014u;
    check(pc_trace_snapshot(&cancel,&terminal_view,terminal_records,64)==1&&terminal_view.terminal,
        "rolling discards may terminate without a file writer");
    cancel.cp_end_serial=0;check(pc_trace_snapshot(&cancel,&terminal_view,terminal_records,64)==1&&!terminal_view.terminal,
        "all returns without native END do not terminate");
    finish(&s,11,0);finish(&s,999,0);check(pc_trace_pump(&s)==0&&s.finished==3&&s.unmatched==1&&s.records[0].ack_mask==1,"duplicate idempotent and foreign unadopted");
    submit(&s,0x8402,11,0);check(pc_trace_pump(&s)==-5&&s.fault==8,"file identity reuse freezes observations");
    check(pc_trace_begin(&s,10)==-16,"unknown not reset");
    struct pc_trace multi={0};check(pc_trace_begin(&multi,2)==1,"two RAW/multiple output init");
    _Alignas(8) u8 raw1[0x150]={0};put(raw1+0x120,0x8405);
    request(in,raw,0x8404);uintptr_t second=(uintptr_t)raw1;memcpy(in+0x20,&second,8);
    result(out,10);put(out+4,4);
    for(u32 i=0;i<4;i++){put(out+8+8*i,7);put(out+12+8*i,10+i);}
    check(pc_trace_record_reserve(&multi,in,&t)==1,"both native pointers snapshotted");
    for(u32 i=0;i<4;i++)finish(&multi,10+i,0);
    check(pc_trace_pump(&multi)==-11,"all early receipts wait");
    check(pc_trace_record_return(&multi,t,0,out)==1&&pc_trace_pump(&multi)==0,"four native output pairs consumed");
    check(multi.records[0].raw_count==2&&multi.records[0].raw_keys[0]==0x8404&&multi.records[0].raw_keys[1]==0x8405&&
        multi.records[0].ack_mask==15,"both RAW identities retain complete multi-output receipt");
    struct pc_trace error={0};check(pc_trace_begin(&error,1)==1,"error init");submit(&error,0x8400,1,-16);
    check(pc_trace_pump(&error)==-5&&error.fault==7&&error.count==1&&error.dequeue==0,"native error retains original transaction");
    struct pc_trace write_error={0};check(pc_trace_begin(&write_error,1)==1,"write error init");submit(&write_error,0x8400,1,0);finish(&write_error,1,19);
    check(pc_trace_pump(&write_error)==-5&&write_error.records[0].error==19&&!write_error.records[0].ack_mask,"Finished error cannot acknowledge save");
    struct pc_trace overflow={0};check(pc_trace_begin(&overflow,1)==1,"overflow init");
    for(u32 i=0;i<32;i++){u8 e[88];event(e,i,0);check(pc_trace_finish_reserve(&overflow,e,&t)==1,"bounded reserve");}
    u8 e[88]={0};check(pc_trace_finish_reserve(&overflow,e,&t)==-5&&overflow.fault==2&&overflow.enqueue==32,"overflow preserves unpublished entries");
    struct pc_trace full={0};check(pc_trace_begin(&full,1)==1,"full init");
    for(u32 i=0;i<64;i++){submit(&full,0x8400,i+1,0);check(pc_trace_pump(&full)==0,"bounded history");}
    submit(&full,0x8400,65,0);check(pc_trace_pump(&full)==-5&&full.count==64&&full.fault==6,"never evict unresolved record history");
    struct pc_trace rolling={0};check(pc_trace_begin(&rolling,14)==1,"rolling history init");
    for(u32 i=0;i<256;i++){
        submit(&rolling,0x8400,i+1,0);finish(&rolling,i+1,0);check(pc_trace_pump(&rolling)==0,"rolling native returns and Finished");
        struct pc_cp_lifetime_record row={i+1,0x8400,i+1,0x5056e,PC_CP_INTENT_SAVE,100+i,201+i,1,0,3};
        check(pc_trace_lifetime(&rolling,&row)==1,"non-reused serial associates reused RAW handle");
        check(pc_trace_acknowledge(&rolling,row.serial)==1,"real matched CP metadata ACK permits later consumption");
    }
    rolling.cp_total=256;rolling.cp_end_serial=0x80000100u;
    struct pc_trace_view rolling_view;struct pc_trace_record rolling_records[64];
    check(pc_trace_snapshot(&rolling,&rolling_view,rolling_records,64)==1&&rolling_view.abi==4&&rolling_view.terminal&&
        rolling_view.record_count==64&&rolling_view.completed==64&&rolling_view.retired_records==192&&rolling_view.retired_files==192&&
        rolling_view.cp_acknowledged==256&&rolling_records[0].keys[0].record==193,"completed acknowledged history is consumed past64 with exact accounting");
    struct pc_trace noack={0};check(pc_trace_begin(&noack,15)==1,"no ACK history init");
    for(u32 i=0;i<64;i++){
        submit(&noack,0x8400,i+1,0);finish(&noack,i+1,0);check(pc_trace_pump(&noack)==0,"unacknowledged history input");
        struct pc_cp_lifetime_record row={i+1,0x8400,i+1,0x5056e,PC_CP_INTENT_SAVE,100+i,201+i,1,0,3};
        check(pc_trace_lifetime(&noack,&row)==1,"CP final without metadata ACK");
    }
    submit(&noack,0x8400,65,0);check(pc_trace_pump(&noack)==-5&&noack.count==64&&!noack.retired_records,
        "all Finished and final references still cannot consume unacknowledged CP metadata");
    check(pc_trace_begin(&concurrent,11)==1,"concurrent init");pthread_t threads[4];
    for(uintptr_t i=0;i<4;i++)check(!pthread_create(&threads[i],0,producer,(void *)i),"producer spawn");
    for(u32 i=0;i<4;i++)check(!pthread_join(threads[i],0),"producer join");
    check(pc_trace_pump(&concurrent)==0&&concurrent.count==16&&concurrent.finished==16,"concurrent ingress retained");
    for(u32 i=0;i<16;i++)check(concurrent.records[i].ack_mask==1,"concurrent file pair matching");
    struct pc_trace_view view;struct pc_trace_record records[64];
    check(pc_trace_snapshot(&concurrent,&view,records,64)==1&&view.nonce==11&&view.record_count==16&&!view.fault,"bounded export");
    puts("NATIVE_TRACE_PASS early_return_order=1 RAW120_snapshot=1 actual_pair_match=1 errors_retained=1 overflow=1 producers=4");
    puts("NATIVE_TRACE_SCOPE original_API_and_CP_lifetime_not_executed no_release_or_controller_ACK");return 0;
}
