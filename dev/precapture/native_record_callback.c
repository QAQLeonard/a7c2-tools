/* Retained-frame owner backend. Native request/RawInfo/output objects must
 * remain live and stable through this synchronous call. No USB or installer.
 * Ordinary camera calls are not redirected here without a proven retained
 * frame origin. Actual native APIs run ONLY through the supplied original.
 */
#include "precapture_module.h"
static wf_tick ptr(const u8 *p) {
    wf_tick v=0;for(u32 i=0;i<8;i++)v|=(wf_tick)p[i]<<(8*i);return v;
}
int precapture_native_record_callback(const u8 *request,u8 *output,
    int (*original)(const u8 *,u8 *),struct pc_module_record_result *result) {
    if(!request||!output||!original||!result)return -22;
    result->attempted=0;result->api_status=0;result->observe_status=0;result->reserved=0;
    struct pc_writer_native_input source;
    for(u32 i=0;i<sizeof(source.request);i++)source.request[i]=request[i];
    wf_tick a=ptr(source.request+0x18),b=ptr(source.request+0x20);
    if((!a&&!b)||(a&&b))return result->observe_status=-95;
    source.raw_info=a?a:b;
    __UINTPTR_TYPE__ address=(__UINTPTR_TYPE__)source.raw_info;
    if((wf_tick)address!=source.raw_info||address+0x150<=address)
        return result->observe_status=-22;
    const volatile u8 *raw=(const volatile u8 *)address;
    for(u32 i=0;i<sizeof(source.raw);i++)source.raw[i]=raw[i];
    int r=precapture_module_call(PC_MODULE_ABI,PC_MODULE_WRITER_RESERVE_NATIVE,
        &source,sizeof(source),0,0);
    if(r!=1)return result->observe_status=r;
    /* Original AP357cbd0 constructs native RecordStill output tag1d. This
     * backend performs that same initialization AFTER admission,before entry.
     */
    for(u32 i=0;i<40;i++)output[i]=0;
    output[0]=PC_WRITER_RECORDSTILL_OUT_TAG;
    result->attempted=1;
    int status=original(request,output);
    result->api_status=status;
    struct pc_writer_binding binding;
    binding.api_status=status;binding.reserved=0;binding.raw_info=source.raw_info;
    for(u32 i=0;i<40;i++)binding.result[i]=output[i];
    r=precapture_module_call(PC_MODULE_ABI,PC_MODULE_WRITER_BIND,&binding,sizeof(binding),0,0);
    result->observe_status=r;
    return r==1?0:-5; /* Never hide a submission with unbound/unknown outcome. */
}
