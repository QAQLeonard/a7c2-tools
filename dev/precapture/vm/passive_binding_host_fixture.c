/* Actual host dlopen/thread/CAS/page protection. AP and MPR are fixtures. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <dlfcn.h>
#include <link.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include "passive_capture_profile.h"
#include "native_module_job.h"
static unsigned char*ap;static int scenario,protection_calls;
static void check(int c,const char*why){if(!c){fprintf(stderr,"FAIL %s\n",why);exit(1);}}
static void jump(void*at,void*fn){unsigned char bytes[12]={0x48,0xb8,0,0,0,0,0,0,0,0,0xff,0xe0};memcpy(bytes+2,&fn,8);memcpy(at,bytes,12);}
int mprotect(void*at,size_t bytes,int prot){
    protection_calls++;
    if(scenario==2&&protection_calls==2)return -1;
    return syscall(SYS_mprotect,at,bytes,prot);
}
int dl_iterate_phdr(int(*callback)(struct dl_phdr_info*,size_t,void*),void*data){
    ElfW(Phdr) segment={.p_type=PT_LOAD,.p_flags=7,.p_vaddr=0,.p_memsz=0x6000000};
    struct dl_phdr_info p={.dlpi_addr=(uintptr_t)ap,.dlpi_name="fixture-AP",.dlpi_phdr=&segment,.dlpi_phnum=1};
    int result=callback(&p,sizeof(p),data);if(result)return result;
    int(*real)(int(*)(struct dl_phdr_info*,size_t,void*),void*)=dlsym(RTLD_NEXT,"dl_iterate_phdr");
    return real(callback,data);
}
static unsigned word(unsigned char*p,unsigned offset){unsigned value;memcpy(&value,p+offset,4);return value;}
#ifdef PASSIVE_IN_MEMORY
static camera_job_run_v1_fn query_report;
static int copy_report(void *context,const void *payload,size_t bytes){
    check(bytes==1808,"query report extent");memcpy(context,payload,bytes);return 0;
}
static int read_report(unsigned char *p){
    const struct camera_job_sink sink={CAMERA_JOB_ABI,sizeof(sink),p,copy_report};
    return query_report(&sink,1)==0;
}
#else
static int read_report(unsigned char*p){int fd=open(PASSIVE_REPORT,O_RDONLY);if(fd<0)return 0;int n=pread(fd,p,1808,0);close(fd);return n==1808;}
#endif
int main(int argc,char**argv){
    check(argc==4||argc==5,"arguments");scenario=atoi(argv[3]);
    ap=mmap(0,0x6000000,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);check(ap!=MAP_FAILED,"AP allocation");
    memcpy(ap+PASSIVE_FINISH_RVA,passive_finish_prefix,64);
    memcpy(ap+PASSIVE_RECORD_BRIDGE_RVA,passive_record_bridge,52);
    memcpy(ap+PASSIVE_RECORD_ORIGINAL_RVA,passive_record_plt,16);
    memcpy(ap+PASSIVE_RECORD_LAZY_RVA,passive_record_lazy,32);
    memcpy(ap+PASSIVE_RECORD_CALL_RVA,&(uint32_t){PASSIVE_RECORD_CALL_WORD},4);
    void*mpr=dlopen(argv[1],RTLD_NOW|RTLD_GLOBAL);check(mpr!=0,"MPR owner loaded");
    void(**slot)(void*)=dlsym(mpr,"_ZN3mpr28gp_evtStillWriteFinishedFuncE");
    int(*original)(const unsigned char*,unsigned char*)=dlsym(mpr,"_ZN3mpr11RecordStillERKNS_18recordStillInParamEPNS_19recordStillOutParamE");
    void(*original_finished)(void*)=dlsym(mpr,"fixture_finished");
    *slot=(void*)(ap+PASSIVE_FINISH_RVA);
    *(uintptr_t*)(ap+PASSIVE_RECORD_GOT_RVA)=(uintptr_t)original;
    if(scenario==1)*(uintptr_t*)(ap+PASSIVE_RECORD_SLOT_RVA)=1;
    if(scenario==3)*(uintptr_t*)(ap+PASSIVE_RECORD_GOT_RVA)=1;
    /* Keep source qualification bytes intact until the worker has attached.
     * No host execution of original ARM bytes occurs. */
    void*module=dlopen(argv[2],RTLD_NOW|RTLD_LOCAL);check(module!=0,"observer load");
#ifdef PASSIVE_IN_MEMORY
    check(dlsym(module,"camera_passive_snapshot_v1")!=0,"snapshot ABI");
    check(argc==5,"query job argument");
    void *query_module=dlopen(argv[4],RTLD_NOW|RTLD_LOCAL);check(query_module!=0,"query job load");
    query_report=dlsym(query_module,"camera_job_run_v1");check(query_report!=0,"query job ABI");
#endif
    check(!dlclose(module),"NODELETE initial handle closed");
    unsigned char report[1808];unsigned phase=0;
    for(unsigned i=0;i<500;i++){if(read_report(report)){phase=word(report,72);if(phase==2||phase==4)break;}usleep(10000);}
    if(scenario==1||scenario==2||scenario==3){
        check(phase==4,"attach error reported");
        check(*slot==(void*)(ap+PASSIVE_FINISH_RVA),"Finished original restored");
        check(*(uintptr_t*)(ap+PASSIVE_RECORD_SLOT_RVA)==(scenario==1?1u:0u),"owned Record slot restored or conflict retained");
        check(!word(report,84),"no owned installed callback hidden after error");
        check((int)word(report,80)==(scenario==2?-117:scenario==3?-2005:-2007),"specific failure");
    }else{
        check(phase==2,"ready for observation");
        jump(ap+PASSIVE_FINISH_RVA,original_finished);
        check(!syscall(SYS_mprotect,ap+(PASSIVE_FINISH_RVA&~4095u),4096,PROT_READ|PROT_EXEC),"fixture original callable RX");
        typedef int(*callback)(const unsigned char*,unsigned char*,int(*)(const unsigned char*,unsigned char*));
        callback retained=(void*)*(uintptr_t*)(ap+PASSIVE_RECORD_SLOT_RVA);
        _Alignas(8)unsigned char request[0x150]={0},raw[0x158]={0},output[40];
        uintptr_t pointer=(uintptr_t)(raw+4);memcpy(request+0x18,&pointer,8);memcpy(raw+4+0x120,&(unsigned){0x8400},4);
        memcpy(raw+4+0x90,&(unsigned){0x4321},4);
        check(retained(request,output,original)==0,"original Record result unchanged");
        for(unsigned i=0;i<500;i++){if(read_report(report)&&word(report,72)!=2)break;usleep(10000);}
        check(word(report,72)==3&&!word(report,80)&&!word(report,84),"successful auto detach");
        check(word(report,200+8)==0x8400&&word(report,200+20)==1,"actual fixture identity and ACK matched");
        check(!word(report,200+116),"no invented CP final reference");
        check(word(report,1232)==1&&word(report,1232+4)==1&&word(report,1232+24+4)==0x4321&&word(report,1232+24+20)==0x8400,"native area identity vector captured before original return");
        check(*slot==(void*)(ap+PASSIVE_FINISH_RVA)&&!*(uintptr_t*)(ap+PASSIVE_RECORD_SLOT_RVA),"both original slots restored");
        /* A thread may already have fetched the old pointer before detach. */
        check(retained(0,output,original)==0,"stale fetched callback remains valid after detach");
        unsigned*records=dlsym(mpr,"record_calls"),*finished=dlsym(mpr,"finished_calls");
        check(*records==2&&*finished==2,"all original calls forwarded exactly once");
    }
#ifdef PASSIVE_IN_MEMORY
    check(access(PASSIVE_REPORT,F_OK)!=0,"no observer report inode created");
    check(!dlclose(query_module),"query job unloaded after all snapshot calls return");
#endif
    printf("PASSIVE_BINDING_HOST_PASS scenario=%d phase=%u error=%d protection_calls=%d\n",scenario,word(report,72),(int)word(report,80),protection_calls);return 0;
}
