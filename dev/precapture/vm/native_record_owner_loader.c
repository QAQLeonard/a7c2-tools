#define _GNU_SOURCE
#include "../native_record_owner.h"
#include <stdio.h>
#include <stdlib.h>
#include <dlfcn.h>
#include <link.h>
#include "lazy_profile.h"
static void check(int yes,const char *why){if(!yes){printf("RECORD_OWNER_FAIL %s: %s\n",why,dlerror());exit(1);}}
int main(void){
    void *h=dlopen("/simulation/lazy-consumer.so",RTLD_LAZY|RTLD_LOCAL);check(h!=0,"consumer loads lazy");
    void *peer=dlopen("libpc-lazy-peer.so",RTLD_LAZY|RTLD_LOCAL|RTLD_NOLOAD);check(peer!=0,"peer retained");
    unsigned (*call)(unsigned)=dlsym(h,"pc_lazy_consumer");
    unsigned (*count)(void)=dlsym(peer,"pc_lazy_peer_count");void *record=dlsym(peer,"pc_lazy_peer");
    struct link_map *map=0;check(!dlinfo(h,RTLD_DI_LINKMAP,&map)&&map&&record&&count&&call,"symbols and owner");
    uintptr_t base=map->l_addr,lazy=base+LAZY_PLT;uintptr_t *slot=(void *)(base+LAZY_GOT);
    check(!count()&&*slot==lazy,"actual cold lazy GOT before first call");
    check(pc_record_target_valid(*slot,(uintptr_t)record,lazy,(void *)lazy,original_plt),"own immutable PLT0 admitted");
    unsigned char changed[32];memcpy(changed,original_plt,32);changed[0]^=1;
    check(!pc_record_target_valid(*slot,(uintptr_t)record,lazy,(void *)lazy,changed),"source prefix drift rejected");
    check(!pc_record_target_valid((uintptr_t)call,(uintptr_t)record,lazy,(void *)lazy,original_plt),"foreign target rejected");
    check(call(1)==42&&count()==1&&*slot==(uintptr_t)record,"original call resolves naturally once");
    check(pc_record_target_valid(*slot,(uintptr_t)record,lazy,(void *)lazy,original_plt),"resolved native target admitted");
    check(!dlclose(h)&&!dlclose(peer),"close temporary fixture handles");
    puts("NATIVE_RECORD_OWNER_PASS actual_lazy_PLT0=1 original_once=1 natural_resolution=1 foreign_rejected=1 code_drift_rejected=1");return 0;
}
