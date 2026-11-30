/* Host-libc lifecycle fixture. AP code/IPC are explicit synthetic services;
 * actual pthread/dlopen/NODELETE/file lifetime uses the host Linux runtime. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <dlfcn.h>
#include <link.h>
#include <sys/mman.h>
#include <pthread.h>
#include "pc_binding_profile.private.h"
#include "heap_client_profile.h"
#include "fixture_replies.h"
static pthread_mutex_t mutex=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t changed=PTHREAD_COND_INITIALIZER;
static unsigned entered,released,calls;
static int scenario;
static unsigned char *ap;
static int report_fd(int fd){
    unsigned char raw[88];
    return (fcntl(fd,F_GETFL)&O_ACCMODE)==O_RDWR&&pread(fd,raw,88,0)==88&&
        !memcmp(raw,"CPHEAP01",8)&&raw[72]==3;
}
int fsync(int fd){
    int(*original)(int)=dlsym(RTLD_NEXT,"fsync");
    if(scenario==3&&report_fd(fd)){errno=EIO;return -1;}
    return original(fd);
}
int close(int fd){
    int(*original)(int)=dlsym(RTLD_NEXT,"close");
    int fail=scenario==4&&report_fd(fd);
    int result=original(fd);
    if(fail){errno=EINTR;return -1;}
    return result;
}
static void check(int yes,const char *label){if(!yes){fprintf(stderr,"FAIL %s\n",label);exit(1);}}
static unsigned get_switch(void){return scenario==2?0:1;}
static void sender(uint32_t route,const void*input,uint64_t bytes,unsigned short command,void*output,uint64_t count){
    const uint32_t *request=input;
    check(route==0x900302d9u&&bytes==32&&command==0x4172&&count==64,"modeled sender ABI");
    check(calls<6&&request[3]==(unsigned[]){0,1,0,2,1,0}[calls],"ordered single batch");
    if(!calls){
        pthread_mutex_lock(&mutex);entered=1;pthread_cond_broadcast(&changed);
        while(!released)pthread_cond_wait(&changed,&mutex);pthread_mutex_unlock(&mutex);
    }
    uint32_t *reply=output;memcpy(reply,fixture_replies[calls],64);reply[1]=request[1];
    if(scenario==1)reply[2]=0;
    calls++;
}
static void jump(void *at,void *fn){
    /* x86_64 host fixture only; never a camera instruction or patch. */
    unsigned char code[12]={0x48,0xb8,0,0,0,0,0,0,0,0,0xff,0xe0};
    memcpy(code+2,&fn,8);memcpy(at,code,sizeof(code));
}
int dl_iterate_phdr(int(*callback)(struct dl_phdr_info*,size_t,void*),void*data){
    ElfW(Phdr) phdr[2]={{.p_type=PT_LOAD,.p_flags=PF_R|PF_X,.p_vaddr=PC_AP_SENDER_RVA&~4095ul,.p_memsz=4096},
        {.p_type=PT_LOAD,.p_flags=PF_R|PF_X,.p_vaddr=PC_AP_GET_SWITCH_RVA&~4095ul,.p_memsz=4096}};
    struct dl_phdr_info info={.dlpi_addr=(uintptr_t)ap,.dlpi_name="synthetic-AP",.dlpi_phdr=phdr,.dlpi_phnum=2};
    memcpy(ap+PC_AP_SENDER_RVA,pc_ap_sender_words,64);
    memcpy(ap+PC_AP_GET_SWITCH_RVA,pc_ap_get_switch_words,64);
    int result=callback(&info,sizeof(info),data);
    jump(ap+PC_AP_SENDER_RVA,sender);jump(ap+PC_AP_GET_SWITCH_RVA,get_switch);
    for(unsigned i=0;i<2;i++)check(!mprotect(ap+phdr[i].p_vaddr,4096,PROT_READ|PROT_EXEC),"fixture RX code page");
    return result;
}
static unsigned word(const unsigned char *raw,unsigned offset){unsigned v;memcpy(&v,raw+offset,4);return v;}
int main(int argc,char **argv){
    check(argc==4,"arguments");scenario=atoi(argv[3]);
    ap=mmap(0,0x4000000,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);check(ap!=MAP_FAILED,"fixture AP memory");
    int marker=open("/tmp/jiritsu/libJit.so",O_WRONLY|O_CREAT|O_EXCL,0600);check(marker>=0,"own unused fixture staging path");close(marker);
    void *launcher=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);check(launcher!=0,dlerror());
    if(scenario!=2){
        pthread_mutex_lock(&mutex);
        while(!entered)pthread_cond_wait(&changed,&mutex);
        check(!dlclose(launcher),"unload launcher while caller blocked");
        void *aux=dlopen(argv[2],RTLD_NOW|RTLD_NOLOAD);check(aux!=0,"aux survives launcher unload");dlclose(aux);
        released=1;pthread_cond_broadcast(&changed);pthread_mutex_unlock(&mutex);
    }else check(!dlclose(launcher),"OFF launcher unload");
    unsigned char raw[760];unsigned got=0;
    for(unsigned i=0;i<500;i++){
        int fd=open(HEAP_CLIENT_REPORT,O_RDONLY);check(fd>=0,"client journal exists");
        ssize_t n=pread(fd,raw,sizeof(raw),0);close(fd);
        if(n==760&&word(raw,72)==(scenario==1?4u:3u)){got=1;break;}
        usleep(10000);
    }
    check(got,"terminal or retained-unknown journal");
    if(scenario==1){check(calls==1&&word(raw,84)==0,"unknown caller retained; no second send");}
    else{
        check(word(raw,84)==1,"finished journal");
        check(calls==(scenario==2?0u:6u),"OFF no send or completed six calls");
        check((int)word(raw,80)==(scenario==2?-16:0),"result status");
        int fd=-1;
        for(unsigned i=0;i<100&&fd<0;i++){fd=open(HEAP_CLIENT_CLOSED,O_RDONLY);if(fd<0)usleep(10000);}
        check(fd>=0,"close receipt");
        unsigned char receipt[32];check(read(fd,receipt,32)==32,"complete close receipt");close(fd);
        check(word(receipt,28)==(scenario==3?1u:scenario==4?2u:0u),"report I/O errors recorded separately");
    }
    printf("HOST_LIFECYCLE_PASS scenario=%d calls=%u phase=%u launcher_unloaded=1\n",scenario,calls,word(raw,72));
    return 0;
}
