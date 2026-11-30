/* Real host-libc loader/thread lifecycle; CP replies are explicit fixtures
 * from the original-instruction integration model, never physical evidence. */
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
#include <pthread.h>
#include "pc_binding_profile.private.h"
#include "module_client_profile.h"
#include "wire_fixture.h"
#ifdef MODULE_CONTROL_PUBLISH
#define CLIENT_REPORT_BYTES 3688
#define CLIENT_PAYLOAD_BYTES (MODULE_CORE_BYTES+MODULE_FEATURE_BYTES)
#elif defined(MODULE_CONTROL_FEATURE)
#define CLIENT_REPORT_BYTES 3240
#define CLIENT_PAYLOAD_BYTES MODULE_FEATURE_BYTES
#elif defined(MODULE_FRAME_DIAGNOSTICS)
#define CLIENT_REPORT_BYTES 8168
#define CLIENT_PAYLOAD_BYTES 0
#elif defined(MODULE_READ_FEATURE)
#define CLIENT_REPORT_BYTES 7608
#define CLIENT_PAYLOAD_BYTES 0
#elif defined(MODULE_LOAD_FEATURE_ONLY)
#define CLIENT_REPORT_BYTES 2904
#define CLIENT_PAYLOAD_BYTES MODULE_FEATURE_BYTES
#elif defined(MODULE_FEATURE_BYTES)
#define CLIENT_REPORT_BYTES 2904
#define CLIENT_PAYLOAD_BYTES (MODULE_CORE_BYTES+MODULE_FEATURE_BYTES)
#else
#define CLIENT_REPORT_BYTES 2120
#define CLIENT_PAYLOAD_BYTES MODULE_CORE_BYTES
#endif
static unsigned char *ap;
static unsigned calls,entered,released;static int scenario;
static pthread_mutex_t mutex=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed=PTHREAD_COND_INITIALIZER;
static void check(int condition,const char*name){if(!condition){fprintf(stderr,"FAIL %s\n",name);exit(1);}}
static unsigned get_switch(void){return scenario==4?0:1;}
static void sender(uint32_t route,const void*input,uint64_t bytes,unsigned short command,void*output,uint64_t count){
    const uint32_t*q=input;
    check(route==0x900302d9u&&bytes==32&&command==0x4172&&count==64,"sender ABI");
    check(calls<WIRE_COUNT,"one bounded batch");const uint32_t*expected=wire_fixture[calls];
    check(q[0]==expected[0]&&q[2]==expected[2]&&q[3]==expected[3],"exact operation");
    for(unsigned i=4;i<8;i++){
        unsigned value=(i==4&&q[3]>=1&&q[3]<=3)?MODULE_CLIENT_OWNER:expected[i];
#ifdef MODULE_FEATURE_BYTES
        if(i==4&&q[3]>=32)value=MODULE_FEATURE_OWNER;
        if(i==5&&(q[3]==32||q[3]==34||q[3]==35||q[3]==36))value=MODULE_FEATURE_NONCE;
#endif
#ifdef MODULE_READ_FEATURE
        if(i==4)value=MODULE_FEATURE_OWNER;
        if(i==5)value=MODULE_FEATURE_NONCE;
#endif
        check(q[i]==value,"exact payload with fixture owner binding");
    }
    if(!calls){pthread_mutex_lock(&mutex);entered=1;pthread_cond_broadcast(&changed);
        while(!released)pthread_cond_wait(&changed,&mutex);pthread_mutex_unlock(&mutex);}
    uint32_t*r=output;memcpy(r,expected+8,64);r[1]=q[1];
    if(q[3]<16u&&r[6])r[6]=MODULE_CLIENT_OWNER;
#ifdef MODULE_FEATURE_BYTES
    if(q[3]>=32&&q[3]<=35){r[6]=MODULE_FEATURE_OWNER;r[7]=MODULE_FEATURE_NONCE;}
#endif
    if(scenario==1)r[2]=0;
    if(scenario==2&&q[3]==2u)r[12]^=1u;
#ifdef MODULE_LOAD_FEATURE_ONLY
    if(scenario==2&&q[3]==33u)r[12]^=1u;
    if(scenario==3&&q[3]==34u)r[4]=(uint32_t)-1012;
#endif
    if(scenario==3&&q[3]==4u){r[4]=(uint32_t)-1012;r[5]=5;}
#ifdef MODULE_READ_FEATURE
    if(scenario==2){r[4]=(uint32_t)-2;}
#endif
    calls++;
}
static void jump(void*at,void*fn){unsigned char code[12]={0x48,0xb8,0,0,0,0,0,0,0,0,0xff,0xe0};memcpy(code+2,&fn,8);memcpy(at,code,12);}
int dl_iterate_phdr(int(*callback)(struct dl_phdr_info*,size_t,void*),void*data){
    ElfW(Phdr) phdr[2]={{.p_type=PT_LOAD,.p_flags=5,.p_vaddr=PC_AP_SENDER_RVA&~4095ul,.p_memsz=4096},
        {.p_type=PT_LOAD,.p_flags=5,.p_vaddr=PC_AP_GET_SWITCH_RVA&~4095ul,.p_memsz=4096}};
    struct dl_phdr_info info={.dlpi_addr=(uintptr_t)ap,.dlpi_name="synthetic-AP",.dlpi_phdr=phdr,.dlpi_phnum=2};
    memcpy(ap+PC_AP_SENDER_RVA,pc_ap_sender_words,64);memcpy(ap+PC_AP_GET_SWITCH_RVA,pc_ap_get_switch_words,64);
    int result=callback(&info,sizeof(info),data);jump(ap+PC_AP_SENDER_RVA,sender);jump(ap+PC_AP_GET_SWITCH_RVA,get_switch);
    for(unsigned i=0;i<2;i++)check(!mprotect(ap+phdr[i].p_vaddr,4096,PROT_READ|PROT_EXEC),"RX fixture page");return result;
}
static unsigned word(const unsigned char*p,unsigned at){unsigned v;memcpy(&v,p+at,4);return v;}
int main(int argc,char**argv){
    check(argc==4,"arguments");scenario=atoi(argv[3]);ap=mmap(0,0x4000000,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);check(ap!=MAP_FAILED,"AP fixture");
    int fd=open("/tmp/jiritsu/libJit.so",O_WRONLY|O_CREAT|O_EXCL,0600);check(fd>=0,"owned empty staging");close(fd);
    void*launcher=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);check(launcher!=0,"load launcher");
    if(scenario!=4){pthread_mutex_lock(&mutex);while(!entered)pthread_cond_wait(&changed,&mutex);
        check(!dlclose(launcher),"unload blocked-caller launcher");void*aux=dlopen(argv[2],RTLD_NOW|RTLD_NOLOAD);check(aux!=0,"aux retained");dlclose(aux);
        released=1;pthread_cond_broadcast(&changed);pthread_mutex_unlock(&mutex);
    }else check(!dlclose(launcher),"OFF unload");
    unsigned char raw[CLIENT_REPORT_BYTES];unsigned got=0;
    for(unsigned i=0;i<1000;i++){
        fd=open(MODULE_CLIENT_REPORT,O_RDONLY);check(fd>=0,"report exists");ssize_t n=pread(fd,raw,sizeof(raw),0);close(fd);
        if(n==CLIENT_REPORT_BYTES&&word(raw,72)==(scenario==1?4u:3u)){got=1;break;}usleep(10000);
    }
    check(got,"finished or retained-unknown report");
    if(scenario==0){check(calls==WIRE_COUNT&&word(raw,80)==0&&word(raw,84)==1,"complete batch");
        check(word(raw,92)==CLIENT_PAYLOAD_BYTES&&word(raw,100)==CLIENT_PAYLOAD_BYTES,"all code read back");}
    if(scenario==1)check(calls==1&&word(raw,84)==0,"unknown retains caller, no replay");
#ifdef MODULE_READ_FEATURE
    if(scenario==2)check(calls==1&&(int)word(raw,80)==-2,"known missing feature not replayed");
#elif defined(MODULE_LOAD_FEATURE_ONLY)
    if(scenario==2)check(calls==3&&(int)word(raw,80)==-116&&word(raw,76)==20,"feature readback mismatch prevents publication");
    if(scenario==3)check((int)word(raw,80)==-1012&&word(raw,76)==21,"feature publication error prevents callback registration");
#else
    if(scenario==2)check(calls==4&&(int)word(raw,80)==-116&&word(raw,76)==3,"readback mismatch prevents commit");
    if(scenario==3)check(calls==2&&(int)word(raw,80)==-1012,"SMP failure prevents allocation");
#endif
    if(scenario==4)check(!calls&&(int)word(raw,80)==-16,"OFF required before sending");
    if(scenario!=1){
        unsigned closed=0;unsigned char receipt[32];
        for(unsigned i=0;i<1000;i++){
            fd=open(MODULE_CLIENT_CLOSED,O_RDONLY);
            if(fd>=0){ssize_t n=pread(fd,receipt,sizeof(receipt),0);close(fd);
                if(n==32){closed=1;break;}}
            usleep(1000);
        }
        check(closed&&!word(receipt,28),"auxiliary close receipt complete before host process exits");
    }
    printf("MODULE_CLIENT_HOST_PASS scenario=%d calls=%u phase=%u error=%d launcher_unloaded=1\n",scenario,calls,word(raw,72),(int)word(raw,80));return 0;
}
