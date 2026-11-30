/* Existing native menu bridge -> ordered snapshots -> retained IPC worker.
 * No pixel access, independent save path, or firmware write. */
#define _GNU_SOURCE
#include <stdint.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <pthread.h>
#include <link.h>
#include <stdio.h>
#include <sys/mman.h>
#include <time.h>
#include <errno.h>
#include <sys/uio.h>
#include "cp_flight_bulk.h"
#include "menu_event_queue.h"
#include "native_menu_availability.h"
#include "precapture_menu_worker_profile.h"
extern int precapture_native_menu_callback(u32,const u8*,void(*)(u32,const u8*));
typedef void(*sender_fn)(u32,const void*,uint64_t,unsigned short,void*,uint64_t);
#ifndef MENU_FLIGHT_BULK
#define MENU_FLIGHT_BULK 0
#endif
#ifndef MENU_PASSIVE_EMBEDDED
#define MENU_PASSIVE_EMBEDDED 0
#endif
#ifndef MENU_NATIVE_TIMESHIFT_RECEIVE
#define MENU_NATIVE_TIMESHIFT_RECEIVE 0
#endif
#if MENU_NATIVE_TIMESHIFT_RECEIVE
extern int precapture_ap_timeshift_install(uintptr_t);
extern void precapture_ap_timeshift_snapshot(unsigned *);
#endif
#if MENU_PASSIVE_EMBEDDED
extern int camera_passive_snapshot_v1(void*,size_t);
static unsigned char passive_sample[1808],passive_last[1808];
static void flight_passive_sample(void);
#else
static void flight_passive_sample(void){}
#endif
enum {STARTING=1,READY=2,APPLYING=3,WAITING=4,UNKNOWN=5,FAILED=6};
static struct {
    char magic[8];u32 abi,bytes;uint64_t nonce;int64_t pid;char boot[40];
    u32 phase;int32_t error;u32 calls,owner,feature_nonce,generation,enabled,stage;
    u32 completed_context,completed_status,queued,dequeued,queue_fault,ready,menu_hook;
    u32 reserved[31];
} report;
_Static_assert(sizeof(report)==256,"Menu worker report");
static struct pc_menu_queue menus;
static pthread_mutex_t report_lock=PTHREAD_MUTEX_INITIALIZER;
static uintptr_t base,original[3];static unsigned matches,ui_phase=PC_NATIVE_UNCERTAIN,ready;
static sender_fn sender;
static u32 context=MENU_CONTEXT_BASE,request[8],reply[16],generation,enabled,trigger,duration;
#if MENU_NATIVE_TIMESHIFT_RECEIVE && MENU_FLIGHT_RECORDER
static u32 receiver_last[5];
#endif
#if MENU_FLIGHT_RECORDER
static int flight_fd=-1;
static pthread_mutex_t flight_lock=PTHREAD_MUTEX_INITIALIZER;
static _Atomic(u32) flight_rows,flight_error;
static u32 flight_cursor;
static u32 flight_last_snapshot[10];
#if MENU_FLIGHT_BULK
static u32 flight_bulk_reply[PC_FLIGHT_BULK_BYTES/4u];
#endif
/* A native result is recorded only after sender returns. Before-call records
 * survive an interrupted sender; they are never reported as completions. */
static void flight_write_unlocked(u32 kind,const void *data,u32 bytes){
    if(flight_fd<0||flight_error)return;
    if(flight_rows==4096u){flight_error=28;return;}
    struct {u32 kind,bytes;uint64_t ns;} row={0};
    struct timespec now;clock_gettime(CLOCK_MONOTONIC,&now);
    row.kind=kind;row.bytes=sizeof(row)+bytes;row.ns=(uint64_t)now.tv_sec*1000000000ull+now.tv_nsec;
    struct iovec parts[2]={{&row,sizeof(row)},{(void*)data,bytes}};
    if(writev(flight_fd,parts,2)!=(ssize_t)row.bytes||fsync(flight_fd)){flight_error=5;return;}
    flight_rows++;
}
static void flight_write_blob(u32 kind,const void *data,u32 bytes){
    pthread_mutex_lock(&flight_lock);flight_write_unlocked(kind,data,bytes);pthread_mutex_unlock(&flight_lock);
}
static void flight_write(u32 kind,const u32 *data,u32 words){
    u32 padded[16]={0};for(u32 i=0;i<words;i++)padded[i]=data[i];
    flight_write_blob(kind,padded,sizeof(padded));
}
static int flight_open(void){
    int opened=open(MENU_FLIGHT_LOG_PATH,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC,0600);
    if(opened<0)return -errno;
    unsigned char header[72];memcpy(header,&report,sizeof(header));
    memcpy(header,MENU_FLIGHT_BULK?"PCLOG003":"PCLOG002",8);
    if(write(opened,header,sizeof(header))!=sizeof(header)||fsync(opened)){close(opened);return -5;}
    pthread_mutex_lock(&flight_lock);flight_fd=opened;pthread_mutex_unlock(&flight_lock);
    return 0;
}
#else
static void flight_write(u32 kind,const u32 *data,u32 words){(void)kind;(void)data;(void)words;}
static int flight_open(void){return 0;}
#endif
static void flight_receiver_sample(void){
#if MENU_NATIVE_TIMESHIFT_RECEIVE && MENU_FLIGHT_RECORDER
    u32 values[5];precapture_ap_timeshift_snapshot(values);
    if(memcmp(receiver_last,values,sizeof(values))){
        flight_write(10,values,5);memcpy(receiver_last,values,sizeof(values));
    }
#endif
}
#if MENU_PASSIVE_EMBEDDED
__attribute__((visibility("hidden")))
void camera_flight_passive_publish(const void *data,size_t bytes){
    if(bytes!=sizeof(passive_last))return;
    pthread_mutex_lock(&flight_lock);
    if(flight_fd<0||memcmp((const unsigned char*)data+32,report.boot,40)){pthread_mutex_unlock(&flight_lock);return;}
    if(flight_fd>=0&&!flight_error&&memcmp(data,passive_last,bytes)){
        flight_write_unlocked(9,data,(u32)bytes);memcpy(passive_last,data,bytes);
    }
    pthread_mutex_unlock(&flight_lock);
}
static void flight_passive_sample(void){
    if(camera_passive_snapshot_v1(passive_sample,sizeof(passive_sample)))return;
    camera_flight_passive_publish(passive_sample,sizeof(passive_sample));
}
#endif
static void publish(u32 phase,int error){
#if MENU_FLIGHT_RECORDER
    u32 snapshot[15];
#endif
    pthread_mutex_lock(&report_lock);
    report.phase=phase;report.error=error;report.calls=context-MENU_CONTEXT_BASE;
    report.generation=generation;report.enabled=enabled;
    report.queued=__atomic_load_n(&menus.enqueue,__ATOMIC_ACQUIRE);
    report.dequeued=__atomic_load_n(&menus.dequeue,__ATOMIC_ACQUIRE);
    report.queue_fault=__atomic_load_n(&menus.fault,__ATOMIC_ACQUIRE);
#if MENU_NATIVE_TIMESHIFT_RECEIVE
    precapture_ap_timeshift_snapshot(report.reserved+3);
#endif
#if MENU_FLIGHT_RECORDER
    report.reserved[0]=flight_error;report.reserved[1]=flight_rows;report.reserved[2]=flight_cursor;
    memcpy(snapshot,&report.phase,sizeof(snapshot));
#endif
    pthread_mutex_unlock(&report_lock);
#if MENU_FLIGHT_RECORDER
    flight_write(6,snapshot,15);
    flight_receiver_sample();
#endif
}
__attribute__((visibility("default"))) int camera_feature_snapshot_v1(void *output,size_t bytes){
    if(bytes!=sizeof(report))return -22;
    pthread_mutex_lock(&report_lock);
    report.queued=__atomic_load_n(&menus.enqueue,__ATOMIC_ACQUIRE);
    report.dequeued=__atomic_load_n(&menus.dequeue,__ATOMIC_ACQUIRE);
    report.queue_fault=__atomic_load_n(&menus.fault,__ATOMIC_ACQUIRE);
#if MENU_NATIVE_TIMESHIFT_RECEIVE
    precapture_ap_timeshift_snapshot(report.reserved+3);
#endif
    memcpy(output,&report,sizeof(report));pthread_mutex_unlock(&report_lock);return 0;
}
int precapture_module_menu_reserve(const u8 *payload,u32 *ticket){return pc_menu_queue_reserve(&menus,payload,ticket);}
int precapture_module_menu_publish(u32 ticket){return pc_menu_queue_publish(&menus,ticket);}
static unsigned prohibited(unsigned kind){
    if(!__atomic_load_n(&ready,__ATOMIC_ACQUIRE))return ((unsigned(*)(void))original[kind])();
    /* A ready extension retains the camera's mode/drive/shutter exclusions. */
    unsigned native=((unsigned(*)(void))original[kind])();
    if(native)return native;
    return pc_menu_availability_prohibited(__atomic_load_n(&ui_phase,__ATOMIC_ACQUIRE),kind);
}
static unsigned entry(void){return prohibited(0);}
static unsigned off(void){return prohibited(1);}
static unsigned on(void){return prohibited(2);}
static int rpc(u32 operation,u32 argument){
    if(context==0xffffffffu)return -117;
    request[0]=0x41720005u;request[1]=++context;request[2]=0x31444c4du;request[3]=36;
    request[4]=MENU_CP_OWNER;request[5]=MENU_CP_NONCE;request[6]=operation;request[7]=argument;
    memset(reply,0,sizeof(reply));
    if(operation<8u)flight_write(1,request,8);
    else flight_write(4,request,8);
    sender(0x900302d9u,request,sizeof(request),0x4172,reply,sizeof(reply));
    if(operation<8u)flight_write(2,reply,16);
    else flight_write(7,reply,16);
    if(reply[0]!=0x41720001u||reply[1]!=context||reply[2]!=0x32444c4du||reply[3]!=2u)return -117;
    return (int32_t)reply[4];
}
static int flight_drain(void){
#if MENU_FLIGHT_RECORDER
    flight_receiver_sample();
    flight_passive_sample();
#if MENU_FLIGHT_BULK
    if(flight_error)return 0;
    if(context==0xffffffffu)return -117;
    u32 query[8]={0,PC_FLIGHT_BULK_EVENT,++context,MENU_CP_OWNER,MENU_CP_NONCE,
        flight_cursor,PC_FLIGHT_BULK_MAGIC,PC_FLIGHT_BULK_BYTES};
    flight_write(4,query,8);
    memset(flight_bulk_reply,0,PC_FLIGHT_BULK_HEADER_WORDS*4u);
    sender(0x900302d9u,query,sizeof(query),0x4172,flight_bulk_reply,sizeof(flight_bulk_reply));
    const u32 *p=flight_bulk_reply;
    if(p[0]!=0x41720001u||p[1]!=context||p[2]!=PC_FLIGHT_BULK_MAGIC||
       p[3]!=PC_FLIGHT_BULK_ABI||p[5]!=MENU_CP_OWNER||p[6]!=MENU_CP_NONCE)return -117;
    u32 bytes=p[7];
    if(bytes<PC_FLIGHT_BULK_HEADER_WORDS*4u||bytes>sizeof(flight_bulk_reply)||(bytes&3u))return -117;
    /* Persist the actual native response, including snapshot and all copied
     * events, with one writev/fsync before advancing the event cursor. */
    flight_write_blob(8,p,bytes);
    if(flight_error)return 0;
    if(p[4])return (int32_t)p[4];
    if(bytes!=PC_FLIGHT_BULK_BYTES||p[15]!=PC_FLIGHT_BULK_HEADER_BYTES+40u*p[12]||p[8]!=flight_cursor||
       p[10]!=PC_FLIGHT_EVENT_CAPACITY||p[11]!=PC_FLIGHT_SNAPSHOT_WORDS||
       p[12]>PC_FLIGHT_BULK_EVENTS||p[13]!=flight_cursor+p[12]||p[13]>PC_FLIGHT_EVENT_CAPACITY)return -117;
    flight_cursor=p[13];
#else
    int status=rpc(9,0);if(status)return status;
    if((reply[7]&65535u)!=80u||reply[8]<1u||reply[8]>3u)return -95;
    u32 total=reply[6];
    if(memcmp(flight_last_snapshot,reply+6,sizeof(flight_last_snapshot))){
        flight_write(5,reply+6,10);memcpy(flight_last_snapshot,reply+6,sizeof(flight_last_snapshot));
    }
    if(total>80u)total=80u;
    /* Bound each poll so an OFF menu event need not wait behind the log. */
    for(u32 batch=0;flight_cursor<total&&batch<8u;batch++){
        status=rpc(8,flight_cursor+1u);
        if(status==-11)return 0;
        if(status)return status;
        if(reply[6]!=flight_cursor+1u)return -117;
        flight_write(3,reply+6,10);flight_cursor++;
    }
#endif
#endif
    return 0;
}
static int shooting(u32 wanted){
    __atomic_store_n(&ui_phase,wanted?PC_NATIVE_STARTING:PC_NATIVE_DRAINING,__ATOMIC_RELEASE);
    publish(APPLYING,0);
    int status=rpc(6,wanted);if(status)return status;
    u32 expected_context=context,expected_generation=reply[12];
    generation=expected_generation;publish(WAITING,0);
    for(unsigned ticks=0;ticks<200;ticks++){
        usleep(50000);
        status=flight_drain();if(status)return status;
        status=rpc(7,0);if(status)return status;
        if(reply[6]!=expected_generation)return -117;
        pthread_mutex_lock(&report_lock);
        report.stage=reply[7];report.completed_context=reply[10];report.completed_status=reply[11];
        pthread_mutex_unlock(&report_lock);
        if(reply[14])return -5;
        if(!reply[7]&&reply[8]==wanted&&reply[10]==expected_context&&reply[11]==0xf000u&&reply[12]==0x80020002u){
            enabled=wanted;
            __atomic_store_n(&ui_phase,wanted?PC_NATIVE_ON:PC_NATIVE_OFF,__ATOMIC_RELEASE);
            return 0;
        }
    }
    return -117;
}
static int apply(const u8 *payload){
    u32 ms=(u32)payload[0]|(u32)payload[1]<<8,bits=payload[2];
    u32 wanted=bits!=0;
    if(enabled&&wanted&&trigger==bits&&duration==ms)return 0;
    if(enabled){int status=shooting(0);if(status)return status;}
    if(!wanted)return 0;
    if(trigger!=bits||duration!=ms){
        int status=rpc(1,(ms<<8)|bits);if(status)return status;
        trigger=bits;duration=ms;
    }
    return shooting(1);
}
static int find(struct dl_phdr_info *p,size_t bytes,void *unused){
    (void)bytes;(void)unused;unsigned found=0;
    for(unsigned i=0;i<p->dlpi_phnum;i++){
        const ElfW(Phdr)*s=p->dlpi_phdr+i;
        if(s->p_type!=PT_LOAD||(s->p_flags&5)!=5)continue;
        if(MENU_SENDER_RVA>=s->p_vaddr&&MENU_SENDER_RVA+64<=s->p_vaddr+s->p_memsz)found=1;
    }
    if(found&&!memcmp((void*)(p->dlpi_addr+MENU_SENDER_RVA),menu_sender_prefix,64)&&
       !memcmp((void*)(p->dlpi_addr+MENU_GET_SWITCH_RVA),menu_switch_prefix,64)&&
       !memcmp((void*)(p->dlpi_addr+MENU_BRIDGE_RVA),menu_bridge_prefix,52)){
        base=p->dlpi_addr;matches++;
    }
    return 0;
}
int precapture_ap_page_permissions(uintptr_t page){
    FILE *f=fopen("/proc/self/maps","r");if(!f)return -1;
    char line[512],permissions[5];unsigned long low,high;int result=-1;
    while(fgets(line,sizeof(line),f))if(sscanf(line,"%lx-%lx %4s",&low,&high,permissions)==3&&page>=low&&page+4096<=high){
        result=(permissions[0]=='r'?PROT_READ:0)|(permissions[1]=='w'?PROT_WRITE:0)|(permissions[2]=='x'?PROT_EXEC:0);break;
    }
    fclose(f);return result;
}
static int install_menu(void){
    uintptr_t replacement[3]={(uintptr_t)entry,(uintptr_t)off,(uintptr_t)on};
    uintptr_t pages[MENU_PERMISSION_COUNT+4];int permissions[MENU_PERMISSION_COUNT+4];unsigned count=0;
    for(unsigned i=0;i<3;i++){
        original[i]=base+menu_original_callbacks[i];
        if(*(uintptr_t*)(base+menu_callback_slots[i])!=original[i])return -16;
    }
    for(unsigned i=0;i<MENU_PERMISSION_COUNT;i++){
        unsigned short value=*(unsigned short*)(base+menu_permission_fields[i]);
        if(value>1)return -116;
    }
    for(unsigned i=0;i<MENU_PERMISSION_COUNT+4;i++){
        uintptr_t address=i<MENU_PERMISSION_COUNT?base+menu_permission_fields[i]:
            i<MENU_PERMISSION_COUNT+3?base+menu_callback_slots[i-MENU_PERMISSION_COUNT]:base+MENU_CALLBACK_RVA;
        uintptr_t page=address&~(uintptr_t)4095;unsigned j=0;
        while(j<count&&pages[j]!=page)j++;
        if(j==count){pages[count]=page;permissions[count]=precapture_ap_page_permissions(page);if(permissions[count]<0)return -5;count++;}
    }
    unsigned opened=0;int status=0;
    for(;opened<count;opened++)if(mprotect((void*)pages[opened],4096,permissions[opened]|PROT_WRITE)){status=-5;break;}
    if(!status){
        for(unsigned i=0;i<MENU_PERMISSION_COUNT;i++)*(unsigned short*)(base+menu_permission_fields[i])=1;
        for(unsigned i=0;i<3;i++){
            uintptr_t expected=original[i];
            if(!__atomic_compare_exchange_n((uintptr_t*)(base+menu_callback_slots[i]),&expected,replacement[i],0,__ATOMIC_RELEASE,__ATOMIC_RELAXED)){status=-16;break;}
        }
        if(!status){
            uintptr_t expected=0;
            if(!__atomic_compare_exchange_n((uintptr_t*)(base+MENU_CALLBACK_RVA),&expected,(uintptr_t)precapture_native_menu_callback,0,__ATOMIC_RELEASE,__ATOMIC_RELAXED))status=-16;
        }
    }
    for(unsigned i=0;i<opened;i++)if(mprotect((void*)pages[i],4096,permissions[i]))status=-117;
    return status;
}
static void *work(void *unused){
    (void)unused;
    dl_iterate_phdr(find,0);
    if(matches!=1){publish(FAILED,-116);return 0;}
    sender=(sender_fn)(base+MENU_SENDER_RVA);
    if(((unsigned(*)(void))(base+MENU_GET_SWITCH_RVA))()!=1u){publish(FAILED,-16);return 0;}
    int status=flight_open();if(status){publish(FAILED,status);return 0;}
#if MENU_PASSIVE_EMBEDDED
    for(unsigned attempt=0;attempt<100;attempt++){
        flight_passive_sample();
        u32 phase;memcpy(&phase,passive_sample+72,4);
        if(phase==2u)break;
        if(phase>2u||attempt==99u){publish(FAILED,-95);return 0;}
        usleep(10000);
    }
#endif
    status=rpc(0,0);
    if(status||reply[6]!=1u||reply[7]||reply[10]||reply[11]||reply[13]||reply[14]||reply[15]!=127u){publish(FAILED,status?status:-95);return 0;}
    trigger=reply[8];duration=reply[9];generation=reply[12];
#if MENU_FLIGHT_BULK
    status=rpc(9,0);
    if(status||(reply[7]&65535u)!=PC_FLIGHT_EVENT_CAPACITY||reply[8]!=4u){publish(FAILED,status?status:-95);return 0;}
    status=flight_drain();
    if(status||flight_error||flight_bulk_reply[14]!=0x7ffffu){publish(FAILED,status?status:-95);return 0;}
#endif
    if(pc_menu_queue_begin(&menus)!=1){publish(FAILED,-16);return 0;}
    if(*(uintptr_t*)(base+MENU_CALLBACK_RVA)){publish(FAILED,-16);return 0;}
#if MENU_NATIVE_TIMESHIFT_RECEIVE
    status=precapture_ap_timeshift_install(base);
    if(status){publish(FAILED,status);return 0;}
#endif
    status=install_menu();if(status){publish(FAILED,status);return 0;}
    pthread_mutex_lock(&report_lock);report.ready=1;report.menu_hook=1;pthread_mutex_unlock(&report_lock);
    __atomic_store_n(&ui_phase,PC_NATIVE_OFF,__ATOMIC_RELEASE);__atomic_store_n(&ready,1,__ATOMIC_RELEASE);
    publish(READY,0);
    for(;;){
        u8 payload[8];int queued=pc_menu_queue_peek(&menus,payload);
        if(queued<0){publish(UNKNOWN,queued);break;}
        if(!queued){
            flight_passive_sample();
            flight_receiver_sample();
            if(enabled){status=flight_drain();if(status){publish(UNKNOWN,status);break;}}
#if MENU_FLIGHT_RECORDER
            usleep(20000);
#else
            usleep(50000);
#endif
            continue;
        }
        status=apply(payload);
        if(status==-16){publish(APPLYING,status);usleep(50000);continue;}
        if(status){__atomic_store_n(&ui_phase,PC_NATIVE_UNCERTAIN,__ATOMIC_RELEASE);publish(status==-117?UNKNOWN:FAILED,status);break;}
        pc_menu_queue_pop(&menus);publish(READY,0);
    }
    /* Unknown keeps the queue, request/reply and retained DSO; no replay. */
    for(;;)pause();
}
__attribute__((constructor))static void start(void){
    memcpy(report.magic,"PCMENU01",8);report.abi=1;report.bytes=sizeof(report);report.nonce=MENU_WORKER_NONCE;
    report.pid=getpid();report.owner=MENU_CP_OWNER;report.feature_nonce=MENU_CP_NONCE;report.phase=STARTING;
    int fd=open("/proc/sys/kernel/random/boot_id",O_RDONLY|O_CLOEXEC);if(fd<0){publish(FAILED,-2);return;}
    ssize_t count=read(fd,report.boot,39);close(fd);
    if(count!=37||memcmp(report.boot,MENU_EXPECT_BOOT,36)){publish(FAILED,-116);return;}
    pthread_t thread;int status=pthread_create(&thread,0,work,0);
    if(status){publish(FAILED,-status);return;}pthread_detach(thread);
}
