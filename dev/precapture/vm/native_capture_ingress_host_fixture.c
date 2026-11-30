/* Real host callback calls with explicit frame/output fixtures. */
#include "../native_capture_ingress.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
static struct pc_capture_ingress ingress;
static unsigned records,finished,early,fail,stop_inside;static int stop_result;
static u8 finish_payload[88];
static void check(int condition,const char*why){if(!condition){fprintf(stderr,"INGRESS_FAIL %s\n",why);exit(1);}}
static void put(u8*p,u32 x){memcpy(p,&x,4);}
static void original_finished(void*p){check(p==finish_payload,"same payload forwarded");finished++;}
static int original_record(const u8*request,u8*out){
    records++;
    if(stop_inside)stop_result=pc_capture_ingress_stop(&ingress);
    if(early)pc_capture_ingress_finished(&ingress,finish_payload,original_finished);
    if(fail)return -123;
    memset(out,0,40);put(out,0x1d);put(out+4,1);put(out+8,7);put(out+12,201);
    if(request){uintptr_t raw;memcpy(&raw,request+0x18,8);if(raw)put((u8*)raw+0x120,0x8800);}
    return 0;
}
static void reset(void){memset(&ingress,0,sizeof(ingress));memset(finish_payload,0,88);
    put(finish_payload,0x100d);put(finish_payload+4,1);put(finish_payload+8,7);put(finish_payload+12,201);
    records=finished=early=fail=stop_inside=0;stop_result=0;check(pc_capture_ingress_begin(&ingress,77)==1,"begin fresh observer");}
int main(void){
    _Alignas(8)u8 request[0x150]={0},raw[0x150]={0},output[40];uintptr_t at=(uintptr_t)raw;
    memcpy(request+0x18,&at,8);put(raw+0x120,0x8400);
    reset();early=1;check(pc_capture_ingress_record(&ingress,request,output,original_record)==0,"native status unchanged");
    check(records==1&&finished==1&&ingress.records_forwarded==1&&ingress.finished_forwarded==1,"exactly once original calls");
    check(pc_trace_pump(&ingress.trace)==0,"out-of-order callbacks consumed in submission order");
    check(ingress.trace.count==1&&ingress.trace.records[0].raw_keys[0]==0x8400,"RawInfo key snapshotted before original mutation");
    check(ingress.trace.records[0].ack_mask==1&&!ingress.trace.records[0].complete,"Finished ACK is not CP final release");
    puts("INGRESS_HOST_PASS early_finished_identity_and_no_fake_final_release");
    reset();check(pc_capture_ingress_stop(&ingress)==0,"stop idle");
    check(pc_capture_ingress_record(&ingress,0,output,original_record)==0&&records==1&&!ingress.trace.enqueue,"disabled observation forwards without metadata reads");
    puts("INGRESS_HOST_PASS disabled_forward_only");
    reset();fail=1;check(pc_capture_ingress_record(&ingress,request,0,original_record)==-123,"failed native call does not read absent output");
    check(records==1&&pc_trace_pump(&ingress.trace)<0,"failure retained without native completion");
    puts("INGRESS_HOST_PASS native_failure_no_output_read");
    reset();stop_inside=1;put(raw+0x120,0x8400);
    check(pc_capture_ingress_record(&ingress,request,output,original_record)==0&&stop_result==-16,"inflight stop retains caller");
    check(pc_capture_ingress_stop(&ingress)==0&&!ingress.inflight,"callback drained");
    puts("INGRESS_HOST_PASS inflight_stop_and_drain");
    reset();ingress.trace.enqueue=PC_TRACE_QUEUE_CAPACITY;
    check(pc_capture_ingress_record(&ingress,request,output,original_record)==0&&records==1,"full log cannot suppress photo");
    check(ingress.logging_error&&!ingress.observing,"logging stops on capacity error");
    puts("INGRESS_HOST_PASS logging_failure_does_not_change_native_capture");
    return 0;
}
