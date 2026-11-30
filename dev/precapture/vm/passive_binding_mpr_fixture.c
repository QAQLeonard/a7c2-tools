/* Explicit host MPR stand-in. No sensor or card operations. */
#include <stdint.h>
#include <string.h>
void (*finished_slot)(void*) __asm__("_ZN3mpr28gp_evtStillWriteFinishedFuncE");
void dispatch(void) __asm__("_ZN3mpr14SendIssueEventENS_5EVTIDEm");
__attribute__((noinline)) void dispatch(void){__asm__ volatile("nop");}
unsigned record_calls,finished_calls;
void fixture_finished(void*p){(void)p;finished_calls++;}
int fixture_record(const unsigned char*in,unsigned char*out)
    __asm__("_ZN3mpr11RecordStillERKNS_18recordStillInParamEPNS_19recordStillOutParamE");
int fixture_record(const unsigned char*in,unsigned char*out){
    (void)in;record_calls++;
    uint32_t payload[22]={0x100d,1,7,201};
    finished_slot(payload); /* Early Finished before RecordStill returns. */
    uint32_t result[10]={0x1d,1,7,201};memcpy(out,result,40);return 0;
}
