/* Read an already retained AP observer through the shared manager result. */
#define _GNU_SOURCE
#include <stdint.h>
#include <dlfcn.h>
#include "native_module_job.h"
#include "passive_query_profile.h"
#ifndef CAMERA_SNAPSHOT_BYTES
#define CAMERA_SNAPSHOT_BYTES 1808
#endif
#ifndef CAMERA_SNAPSHOT_SYMBOL
#define CAMERA_SNAPSHOT_SYMBOL "camera_passive_snapshot_v1"
#endif
__attribute__((visibility("default"))) int camera_job_run_v1(const struct camera_job_sink *sink,uint64_t nonce){
    (void)nonce;
    void *module=dlopen(PASSIVE_QUERY_AUX_PATH,RTLD_NOW|RTLD_LOCAL|RTLD_NOLOAD);
    if(!module)return -3002;
    int (*snapshot)(void*,size_t)=dlsym(module,CAMERA_SNAPSHOT_SYMBOL);
    if(!snapshot){dlclose(module);return -3003;}
    unsigned char payload[CAMERA_SNAPSHOT_BYTES];
    int status=snapshot(payload,sizeof(payload));
    int closed=dlclose(module);
    if(status)return status;
    if(closed)return -3004;
    return sink->publish(sink->context,payload,sizeof(payload));
}
