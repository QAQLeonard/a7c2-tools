/* Ordinary AP startup glue; existing binding/core remain the only owners.
 * A restored AP address space retains its bindings and workers. A newly
 * loaded AP starts this once, after the loader releases constructor locks. */
#include "native_ap_binding.h"
#include <pthread.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
extern int precapture_binding_boot_ready(void);
extern int precapture_binding_boot_preferences(void);
static void pause_startup(void){struct timespec p={0,10000000};nanosleep(&p,0);}
static int wait_phase(unsigned wanted){
    struct pc_binding_report r;
    for(;;){
        int status=precapture_binding_query(&r);
        if(status||r.phase==PC_BIND_REVIEW)return status?status:r.status;
        if(r.phase==wanted)return 0;
        pause_startup();
    }
}
static void *startup(void *unused){
    (void)unused;int status;struct pc_binding_report r;
    do {status=precapture_binding_boot_ready();if(!status)pause_startup();}while(!status);
    if(status<0)goto failed;
    uint64_t nonce=((unsigned)getpid()&0x3fffffffu)+1u;
    status=precapture_binding_attach("/usr/lib/a7c2-tools/precapture/core.so",nonce,&r);
    if(status)goto failed;
    status=precapture_binding_prepare(nonce,&r);if(status)goto failed;
    status=wait_phase(PC_BIND_PREPARED);if(status)goto failed;
    status=precapture_binding_confirm(nonce,&r);if(status)goto failed;
    status=wait_phase(PC_BIND_ARMED);if(status)goto failed;
    status=precapture_binding_boot_preferences();if(status<0)goto failed;
    return 0;
failed:
    fprintf(stderr,"a7c2 precapture startup stopped: %d\n",status);
    return 0;
}
__attribute__((constructor))static void begin_startup(void){
    pthread_t worker;int status=pthread_create(&worker,0,startup,0);
    if(!status)status=pthread_detach(worker);
    if(status)fprintf(stderr,"a7c2 precapture startup worker: %d\n",status);
}
