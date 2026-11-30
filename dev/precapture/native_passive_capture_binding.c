/* Passive AP callback binding. Separate from all retired capture control.
 * Only existing callback words change; no firmware, sensor or CP command. */
#define _GNU_SOURCE
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <pthread.h>
#include <dlfcn.h>
#include <link.h>
#include <sys/mman.h>
#include <time.h>
#include "native_capture_ingress.h"
#include "native_record_owner.h"
#include "passive_capture_profile.h"
typedef void(*finish_fn)(void*);
static struct pc_capture_ingress ingress;
static struct {char magic[8];uint32_t abi,bytes;uint64_t nonce;int64_t pid;char boot[40];
    uint32_t phase,step;int32_t error;uint32_t flags;
    uint64_t record_slot,finish_slot,original_finish;
    uint32_t records,finished,inflight,logging_error;
    struct pc_trace_view view;struct pc_trace_record rows[8];uint64_t rejected_raw;
    struct pc_capture_identity identities[8];} report;
_Static_assert(sizeof(report)==1808,"Passive capture report ABI3");
#ifdef PASSIVE_IN_MEMORY
static unsigned char published[sizeof(report)];
static pthread_mutex_t published_lock=PTHREAD_MUTEX_INITIALIZER;
__attribute__((visibility("default"))) int camera_passive_snapshot_v1(void *destination,size_t bytes){
    if(bytes!=sizeof(report))return -22;
    pthread_mutex_lock(&published_lock);
    memcpy(destination,published,sizeof(published));
    pthread_mutex_unlock(&published_lock);
    return 0;
}
#endif
static int output=-1;static uintptr_t ap_base,mpr_base;static unsigned ap_matches;
static uintptr_t*record_slot;static finish_fn*finish_slot;static finish_fn original_finish;
static void *mpr;
static int persist(void){
    report.records=__atomic_load_n(&ingress.records_forwarded,__ATOMIC_ACQUIRE);
    report.finished=__atomic_load_n(&ingress.finished_forwarded,__ATOMIC_ACQUIRE);
    report.inflight=__atomic_load_n(&ingress.inflight,__ATOMIC_ACQUIRE);
    report.logging_error=__atomic_load_n(&ingress.logging_error,__ATOMIC_ACQUIRE);
    if(!report.inflight)report.rejected_raw=ingress.trace.rejected_raw;
    pc_capture_identity_snapshot(&ingress,report.identities);
#ifdef PASSIVE_IN_MEMORY
    pthread_mutex_lock(&published_lock);
    memcpy(published,&report,sizeof(report));
    pthread_mutex_unlock(&published_lock);
#ifdef PASSIVE_EMBEDDED
    extern void camera_flight_passive_publish(const void*,size_t);
    camera_flight_passive_publish(&report,sizeof(report));
#endif
    return 0;
#else
    if(output<0)return -5;
    size_t at=0;while(at<sizeof(report)){
        ssize_t n=pwrite(output,(char*)&report+at,sizeof(report)-at,at);
        if(n<=0)return -5;at+=(size_t)n;
    }return fsync(output)?-5:0;
#endif
}
static int range(struct dl_phdr_info*p,uintptr_t address,size_t bytes,unsigned flags){
    for(unsigned i=0;i<p->dlpi_phnum;i++){
        const ElfW(Phdr)*s=p->dlpi_phdr+i;
        if(s->p_type==PT_LOAD&&(s->p_flags&flags)==flags&&address>=s->p_vaddr&&
            bytes<=s->p_memsz&&address-s->p_vaddr<=s->p_memsz-bytes)return 1;
    }return 0;
}
static int find_ap(struct dl_phdr_info*p,size_t n,void*unused){
    (void)n;(void)unused;
    if(!range(p,PASSIVE_FINISH_RVA,64,5)||!range(p,PASSIVE_RECORD_BRIDGE_RVA,64,5)||
       !range(p,PASSIVE_RECORD_CALL_RVA,4,5)||!range(p,PASSIVE_RECORD_ORIGINAL_RVA,16,5)||
       !range(p,PASSIVE_RECORD_SLOT_RVA,8,5)||!range(p,PASSIVE_RECORD_GOT_RVA,8,4)||
       !range(p,PASSIVE_RECORD_LAZY_RVA,32,5))return 0;
    uintptr_t base=p->dlpi_addr;
    if(memcmp((void*)(base+PASSIVE_FINISH_RVA),passive_finish_prefix,64)||
       memcmp((void*)(base+PASSIVE_RECORD_BRIDGE_RVA),passive_record_bridge,52)||
       memcmp((void*)(base+PASSIVE_RECORD_ORIGINAL_RVA),passive_record_plt,16)||
       memcmp((void*)(base+PASSIVE_RECORD_LAZY_RVA),passive_record_lazy,32)||
       *(const uint32_t*)(base+PASSIVE_RECORD_CALL_RVA)!=PASSIVE_RECORD_CALL_WORD)return 0;
    ap_base=base;ap_matches++;return 0;
}
struct owner_check {uintptr_t base,address;size_t bytes;unsigned flags,found;};
static int check_range(struct dl_phdr_info*p,size_t n,void*opaque){
    (void)n;struct owner_check*c=opaque;
    if(p->dlpi_addr==c->base&&c->address>=c->base&&range(p,c->address-c->base,c->bytes,c->flags))c->found++;
    return 0;
}
static int owner(void*handle,void*symbol){
    struct link_map*map=0;Dl_info info;
    return symbol&&!dlinfo(handle,RTLD_DI_LINKMAP,&map)&&map&&dladdr(symbol,&info)&&
        (uintptr_t)info.dli_fbase==(uintptr_t)map->l_addr;
}
static int observe_record(const u8*request,u8*result,pc_original_record original){
    return pc_capture_ingress_record(&ingress,request,result,original);
}
static void observe_finish(void*payload){pc_capture_ingress_finished(&ingress,payload,original_finish);}
static int record_exchange(uintptr_t expected,uintptr_t value){
    long bytes=sysconf(_SC_PAGESIZE);if(bytes<=0)return -2001;
    uintptr_t page=(uintptr_t)record_slot&~((uintptr_t)bytes-1u);
    /* Existing legacy bridge puts its callback literal in its RX page.
     * Only that aligned word changes; all new code/state remain separate. */
    if(mprotect((void*)page,(size_t)bytes,PROT_READ|PROT_WRITE|PROT_EXEC))return -2002;
    int changed=__atomic_compare_exchange_n(record_slot,&expected,value,0,__ATOMIC_SEQ_CST,__ATOMIC_ACQUIRE);
    /* Publication already happened even if restoring RX fails. */
    if(changed){if(value)report.flags|=2u;else report.flags&=~2u;}
    if(mprotect((void*)page,(size_t)bytes,PROT_READ|PROT_EXEC))return -117;
    return changed?0:-116;
}
static int detach(void){
    int status=0;
    if(report.flags&2u){status=record_exchange((uintptr_t)observe_record,0);if(!status)report.flags&=~2u;}
    if(report.flags&1u){finish_fn expected=observe_finish;
        if(__atomic_compare_exchange_n(finish_slot,&expected,original_finish,0,__ATOMIC_SEQ_CST,__ATOMIC_ACQUIRE))report.flags&=~1u;
        else if(!status)status=-116;
    }
    pc_capture_ingress_stop(&ingress);return status;
}
static void finish(int error){
    report.error=error;report.phase=error?4:3;persist();
#ifndef PASSIVE_IN_MEMORY
    close(output);output=-1;
#endif
    /* NODELETE and owner handles keep any pre-detach callback valid. */
}
static void*worker(void*unused){
    (void)unused;int fd=open("/proc/sys/kernel/random/boot_id",O_RDONLY|O_CLOEXEC);
    if(fd<0){finish(-2);return 0;}ssize_t n=read(fd,report.boot,39);close(fd);
    if(n!=37||report.boot[36]!='\n'){finish(-116);return 0;}
    dl_iterate_phdr(find_ap,0);if(ap_matches!=1){finish(-2003);return 0;}
    mpr=dlopen("libmpr.so",RTLD_NOW|RTLD_NOLOAD|RTLD_LOCAL);if(!mpr){finish(-2004);return 0;}
    finish_slot=dlsym(mpr,"_ZN3mpr28gp_evtStillWriteFinishedFuncE");
    void*dispatch=dlsym(mpr,"_ZN3mpr14SendIssueEventENS_5EVTIDEm");
    void*record=dlsym(mpr,"_ZN3mpr11RecordStillERKNS_18recordStillInParamEPNS_19recordStillOutParamE");
    if(!owner(mpr,finish_slot)||!owner(mpr,dispatch)||!owner(mpr,record)){finish(-2005);return 0;}
    if(!pc_record_target_valid(__atomic_load_n((uintptr_t*)(ap_base+PASSIVE_RECORD_GOT_RVA),__ATOMIC_ACQUIRE),
        (uintptr_t)record,ap_base+PASSIVE_RECORD_LAZY_RVA,(void*)(ap_base+PASSIVE_RECORD_LAZY_RVA),passive_record_lazy)){
        finish(-2005);return 0;
    }
    Dl_info info;dladdr(finish_slot,&info);mpr_base=(uintptr_t)info.dli_fbase;
    struct owner_check writable={mpr_base,(uintptr_t)finish_slot,8,6,0};
    struct owner_check executable={mpr_base,(uintptr_t)dispatch,64,5,0};
    dl_iterate_phdr(check_range,&writable);dl_iterate_phdr(check_range,&executable);
    if(writable.found!=1||executable.found!=1||memcmp(dispatch,passive_mpr_dispatch,64)){finish(-2006);return 0;}
    record_slot=(void*)(ap_base+PASSIVE_RECORD_SLOT_RVA);original_finish=(void*)(ap_base+PASSIVE_FINISH_RVA);
    if(__atomic_load_n(record_slot,__ATOMIC_ACQUIRE)||__atomic_load_n(finish_slot,__ATOMIC_ACQUIRE)!=original_finish){finish(-2007);return 0;}
    int status=pc_capture_ingress_begin(&ingress,PASSIVE_NONCE);if(status!=1){finish(status);return 0;}
    report.record_slot=(uintptr_t)record_slot;report.finish_slot=(uintptr_t)finish_slot;report.original_finish=(uintptr_t)original_finish;
    finish_fn expected=original_finish;
    if(!__atomic_compare_exchange_n(finish_slot,&expected,observe_finish,0,__ATOMIC_SEQ_CST,__ATOMIC_ACQUIRE)){finish(-116);return 0;}
    report.flags|=1;status=record_exchange(0,(uintptr_t)observe_record);
    if(status){detach();finish(status);return 0;}report.phase=2;report.step=1;
    if(persist()){detach();finish(-5);return 0;}
    for(;;){
        struct timespec pause={0,50000000};nanosleep(&pause,0);
        int pumped=pc_trace_pump(&ingress.trace);
        if(pumped<0&&pumped!=-11){status=pumped;break;}
        if(ingress.trace.count>8){status=-28;break;}
        int snapshot=pc_trace_snapshot(&ingress.trace,&report.view,report.rows,8);
        if(snapshot!=1){status=snapshot;break;}
#ifndef PASSIVE_EMBEDDED
        if(report.view.record_count&&report.rows[0].key_count&&
           report.rows[0].ack_mask==((1u<<report.rows[0].key_count)-1u)&&
           !__atomic_load_n(&ingress.inflight,__ATOMIC_ACQUIRE)){status=0;break;}
#endif
        if((report.view.record_count||report.view.finished)&&persist()){status=-5;break;}
    }
    int restore=detach();if(!status)status=restore;
    pc_trace_pump(&ingress.trace);pc_trace_snapshot(&ingress.trace,&report.view,report.rows,8);
    finish(status);return 0;
}
__attribute__((constructor))static void start(void){
#ifndef PASSIVE_IN_MEMORY
    output=open(PASSIVE_REPORT,O_RDWR|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);if(output<0)return;
#endif
    memcpy(report.magic,"PCOBS003",8);report.abi=3;report.bytes=sizeof(report);report.nonce=PASSIVE_NONCE;report.pid=getpid();report.phase=1;
    if(persist()){close(output);output=-1;return;}pthread_t thread;
    int status=pthread_create(&thread,0,worker,0);if(status){finish(-status);return;}pthread_detach(thread);
}
