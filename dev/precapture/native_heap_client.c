/* Retained AP worker for the heap-only CP service. No camera capture,
 * settings/program writes or callback publication. The separate launcher is
 * unloadable; this auxiliary DSO and unknown RPC caller remain NODELETE. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <pthread.h>
#include <link.h>
#include "pc_binding_profile.private.h"
#include "heap_client_profile.h"
struct heap_step {uint32_t request[8],reply[16],operation,attempted,returned,valid;};
static struct heap_report {char magic[8];uint32_t abi,bytes;uint64_t nonce;
    int64_t pid;char boot[40];uint32_t phase,step;int32_t error;uint32_t finished;
    struct heap_step stages[6];} report;
_Static_assert(sizeof(report)==760,"heap client report ABI");
static uintptr_t base;static unsigned matches;static int output=-1;
static int persist(void){
    size_t done=0;
    while(done<sizeof(report)){
        ssize_t n=pwrite(output,(char*)&report+done,sizeof(report)-done,done);
        if(n<=0)return -5;done+=(size_t)n;
    }
    return fsync(output)?-5:0;
}
static int find(struct dl_phdr_info*p,size_t n,void*unused){
    (void)n;(void)unused;
    unsigned sender_rx=0,getter_rx=0;
    for(unsigned i=0;i<p->dlpi_phnum;i++){
        const ElfW(Phdr)*s=p->dlpi_phdr+i;
        if(s->p_type!=PT_LOAD||(s->p_flags&5)!=5||s->p_memsz<64)continue;
        if(PC_AP_SENDER_RVA>=s->p_vaddr&&PC_AP_SENDER_RVA-s->p_vaddr<=s->p_memsz-64)sender_rx=1;
        if(PC_AP_GET_SWITCH_RVA>=s->p_vaddr&&PC_AP_GET_SWITCH_RVA-s->p_vaddr<=s->p_memsz-64)getter_rx=1;
    }
    if(sender_rx&&getter_rx&&
       !memcmp((void*)(p->dlpi_addr+PC_AP_SENDER_RVA),pc_ap_sender_words,64)&&
       !memcmp((void*)(p->dlpi_addr+PC_AP_GET_SWITCH_RVA),pc_ap_get_switch_words,64)){
        base=p->dlpi_addr;matches++;
    }
    return 0;
}
static void finish(int error){
    report.error=error;report.phase=3;report.finished=1;
    int written=persist(),closed=close(output);output=-1;
    int fd=open(HEAP_CLIENT_CLOSED,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);
    if(fd<0)return;
    struct {char magic[8];uint64_t nonce;int64_t status;uint32_t bytes,reserved;} done;
    memcpy(done.magic,"HPDONE01",8);done.nonce=HEAP_CLIENT_NONCE;done.status=error;done.bytes=sizeof(report);
    /* Keep CP status separate from report I/O. The receipt now explains
     * failure instead of silently disappearing after fsync/close errors. */
    done.reserved=(written?1u:0u)|(closed?2u:0u);
    if(write(fd,&done,sizeof(done))==(ssize_t)sizeof(done))fsync(fd);close(fd);
}
static void unknown(void){
    report.error=-117;report.phase=4;persist();
    /* Preserve this native RPC caller,static request/reply and DSO. Never
     * issue another request or release a region after an unknown outcome. */
    for(;;)pause();
}
static void*work(void*unused){
    (void)unused;report.pid=getpid();
    int fd=open("/proc/sys/kernel/random/boot_id",O_RDONLY|O_CLOEXEC);
    if(fd<0){finish(-2);return 0;}
    ssize_t n=read(fd,report.boot,39);int closed=close(fd);
    if(n!=37||closed||report.boot[36]!='\n'||!memcmp(report.boot,HEAP_CLIENT_OLD_BOOT,36)){
        finish(-116);return 0;
    }
    dl_iterate_phdr(find,0);if(matches!=1){finish(-2001);return 0;}
    unsigned(*get_switch)(void)=(void*)(base+PC_AP_GET_SWITCH_RVA);
    if(get_switch()!=1){finish(-16);return 0;}
    void(*sender)(uint32_t,const void*,uint64_t,unsigned short,void*,uint64_t)=(void*)(base+PC_AP_SENDER_RVA);
    static const unsigned operations[6]={0,1,0,2,1,0};
    uint32_t first_root=0,first_base=0;
    for(unsigned i=0;i<6;i++){
        struct heap_step*s=&report.stages[i];unsigned op=operations[i];
        uint32_t owner=HEAP_CLIENT_OWNER+(i>=4);
        s->operation=op;s->request[0]=0x41720005u;s->request[1]=HEAP_CLIENT_OWNER+i+16u;
        s->request[2]=0x314d454du;s->request[3]=op;s->request[4]=owner;
        s->request[5]=op==1?65536u:0;s->request[6]=op==1?4096u:0;s->request[7]=0;
        report.phase=2;report.step=i;s->attempted=1;
        if(persist()){finish(-5);return 0;}
        sender(0x900302d9u,s->request,sizeof(s->request),0x4172,s->reply,sizeof(s->reply));
        s->returned=1;
        if(s->reply[0]!=0x41720001u||s->reply[1]!=s->request[1]||s->reply[2]!=0x324d454du||s->reply[3]!=1u)unknown();
        s->valid=1;
        if((int32_t)s->reply[4]){finish((int32_t)s->reply[4]);return 0;}
        if(s->reply[14]){finish(-116);return 0;}
        if(!i){
            first_root=s->reply[15];
            for(unsigned k=5;k<15;k++)if(s->reply[k]){finish(-19);return 0;}
            if(!first_root){finish(-19);return 0;}
        }else{
            unsigned phase=i==3?4:2;
            if(s->reply[5]!=phase||s->reply[6]!=owner||s->reply[15]!=first_root||
               s->reply[12]!=(i>=4?2u:1u)||s->reply[13]!=(i>=3?1u:0u)){finish(-116);return 0;}
            if(phase==2){
                uint64_t raw=s->reply[7],at=s->reply[8],extent=s->reply[10];
                if(!raw||(at&4095u)||s->reply[9]!=65536u||extent!=69664u||s->reply[11]!=4096u||
                   at<raw+16u||at+65536u+16u>raw+extent||raw+extent>0x100000000ull){finish(-116);return 0;}
                if(i==1)first_base=s->reply[8];
                if(i==2&&s->reply[8]!=first_base){finish(-116);return 0;}
                if(i==5&&s->reply[8]!=report.stages[4].reply[8]){finish(-116);return 0;}
            }else if(s->reply[7]||s->reply[8]){finish(-116);return 0;}
        }
        if(persist()){finish(-5);return 0;}
    }
    finish(0);return 0;
}
__attribute__((constructor))static void start(void){
    output=open(HEAP_CLIENT_REPORT,O_RDWR|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);
    if(output<0)return;
    memcpy(report.magic,"CPHEAP01",8);report.abi=1;report.bytes=sizeof(report);report.nonce=HEAP_CLIENT_NONCE;
    if(persist()){close(output);output=-1;return;}
    pthread_t thread;
    int result=pthread_create(&thread,0,work,0);
    if(result){finish(-result);return;}
    if(pthread_detach(thread)){
        /* The retained thread still owns its caller/storage; do not attempt
         * another thread,join it in the constructor,or unload the DSO. */
    }
}
