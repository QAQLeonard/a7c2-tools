#include <stdint.h>
#include <string.h>
#include "native_module_job.h"
__attribute__((visibility("default"))) int camera_job_run_v1(const struct camera_job_sink *sink,uint64_t nonce){
    if(sink->abi!=CAMERA_JOB_ABI||sink->bytes!=sizeof(*sink)||!nonce)return -116;
    /* An explicit known AP refusal must not become a CP unknown caller. */
    unsigned char payload[80]={0};
    memcpy(payload,"PCOBS003",8);
    uint32_t phase=4;memcpy(payload+72,&phase,4);
    return sink->publish(sink->context,payload,sizeof(payload));
}
