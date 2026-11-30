/* Real host loader, menu queue and worker. CP completion is an explicit
 * wire fixture, never native capture or card-write evidence. */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <dlfcn.h>
#include <link.h>
#include <sys/mman.h>
#include <pthread.h>
#include "precapture_menu_worker_profile.h"
#include "cp_flight_bulk.h"
#if MENU_NATIVE_TIMESHIFT_RECEIVE
#include "ap_timeshift_receive_profile.h"
#endif
#if MENU_FLIGHT_BULK
#include "flight_wire_fixture.h"
#endif
#if MENU_PASSIVE_EMBEDDED
#include "passive_capture_profile.h"
static int(*passive_original_record)(const unsigned char*,unsigned char*);
static void(*passive_original_finish)(void*);
static unsigned bulk_blocked;
#endif
static unsigned char *ap;
static unsigned scenario,original_calls,control_calls,config_attempts,configuration_count;
static unsigned cp_enabled,cp_trigger=1,cp_duration=500,cp_generation,cp_pending,cp_desired,cp_context,cp_polls;
static unsigned wanted[16],nested;
static unsigned native_prohibition[3],native_prohibition_calls[3],prohibition_cases;
static unsigned native_entry(void){native_prohibition_calls[0]++;return native_prohibition[0];}
static unsigned native_off(void){native_prohibition_calls[1]++;return native_prohibition[1];}
static unsigned native_on(void){native_prohibition_calls[2]++;return native_prohibition[2];}
static int(*callback)(unsigned,const unsigned char*,void(*)(unsigned,const unsigned char*));
static void check(int condition,const char *name){if(!condition){fprintf(stderr,"FAIL %s\n",name);exit(1);}}
static void jump(void *at,void *function){unsigned char code[12]={0x48,0xb8,0,0,0,0,0,0,0,0,0xff,0xe0};memcpy(code+2,&function,8);memcpy(at,code,12);}
static void exercise_native_prohibition(void){
    for(unsigned mask=0;mask<8;mask++){
        for(unsigned i=0;i<3;i++)native_prohibition[i]=mask&(1u<<i)?255u:0u;
        for(unsigned i=0;i<3;i++){
            unsigned(*installed)(void)=(void*)*(uintptr_t*)(ap+menu_callback_slots[i]);
            check((uintptr_t)installed!=(uintptr_t)(ap+menu_original_callbacks[i]),"replacement callback exercised");
            unsigned before=native_prohibition_calls[i];
            check(installed()==native_prohibition[i],"native prohibition survives extension readiness");
            check(native_prohibition_calls[i]==before+1,"native provider called exactly once");
            prohibition_cases++;
        }
    }
    memset(native_prohibition,0,sizeof(native_prohibition));
}
static unsigned get_switch(void){return scenario==4?0:1;}
static void sender(unsigned route,const void *request,uint64_t bytes,unsigned short tag,void *reply,uint64_t capacity){
    const unsigned *q=request;unsigned *r=reply;
#if MENU_FLIGHT_BULK
    if(q[0]==0&&q[1]==PC_FLIGHT_BULK_EVENT){
        check(route==0x900302d9u&&bytes==32&&tag==0x4172&&capacity==4096,"native bulk IPC ABI");
        check(q[3]==MENU_CP_OWNER&&q[4]==MENU_CP_NONCE&&q[6]==PC_FLIGHT_BULK_MAGIC&&q[7]==4096,"owned bulk invocation");
#if MENU_PASSIVE_EMBEDDED
        if(scenario==9&&cp_enabled){__atomic_store_n(&bulk_blocked,1,__ATOMIC_RELEASE);for(;;)pause();}
#endif
        const unsigned *source=cp_generation?wire_Frame:wire_empty;
        memcpy(r,source,source[7]);r[1]=q[2];r[5]=MENU_CP_OWNER;r[6]=MENU_CP_NONCE;
        if(q[5]){check(q[5]==source[13],"bulk cursor preserved");r[15]=PC_FLIGHT_BULK_HEADER_BYTES;r[8]=q[5];r[12]=0;r[13]=q[5];}
        return;
    }
#endif
    check(route==0x900302d9u&&bytes==32&&tag==0x4172&&capacity==64,"native IPC ABI");
    check(q[0]==0x41720005u&&q[2]==0x31444c4du&&q[3]==36&&q[4]==MENU_CP_OWNER&&q[5]==MENU_CP_NONCE,"qualified feature invocation");
    memset(r,0,64);r[0]=0x41720001u;r[1]=q[1];r[2]=0x32444c4du;r[3]=2;r[5]=4;
#if MENU_FLIGHT_RECORDER
    if(q[6]==9){
#if MENU_FLIGHT_BULK
        r[6]=0;r[7]=PC_FLIGHT_EVENT_CAPACITY;r[8]=4;return;
#endif
        if(scenario==5&&cp_enabled){
            /* Abrupt process exit at the native sender boundary. The worker
             * must already have flushed its intent, without a completion. */
            FILE *f=fopen(MENU_FLIGHT_LOG_PATH,"rb");check(f!=0,"flight file exists before call");
            check(!fseek(f,-80,SEEK_END),"last durable record");unsigned words[20];
            check(fread(words,1,80,f)==80&&words[0]==4,"poll intent present before interrupted sender");
            fclose(f);puts("MENU_FLIGHT_INTERRUPTED_SENDER_PASS");fflush(stdout);_exit(0);
        }
        r[6]=cp_generation?3:0;r[7]=80;r[8]=scenario==6?2:1;
        if(scenario==6&&cp_generation){
            r[9]=0x12340000;r[10]=91;r[11]=9|(7<<8);r[12]=2;r[13]=4;
        }
        if(scenario==7){
            r[8]=3;
            if(cp_generation){
                r[7]=80|((1u<<3|1u<<4)<<16);r[9]=0x12350000;
                r[10]=2;r[11]=4;r[12]=0;r[13]=0;r[14]=3;r[15]=0x12345678;
            }
        }
        return;
    }
    if(q[6]==8){
        check(q[7]>=1&&q[7]<=3,"flight fixture sequence");
        r[6]=q[7];r[7]=3;r[8]=0x4038;r[9]=13;r[13]=q[7];r[14]=100;return;
    }
#endif
    if(q[6]==1){
        __atomic_fetch_add(&config_attempts,1,__ATOMIC_RELEASE);
        if(scenario==1&&config_attempts==1){r[4]=(unsigned)-16;return;}
        cp_trigger=q[7]&255u;cp_duration=q[7]>>8;configuration_count++;
    }else if(q[6]==6){
        unsigned index=__atomic_fetch_add(&control_calls,1,__ATOMIC_RELEASE);
        check(index<16,"bounded control fixture");wanted[index]=q[7];
        cp_context=q[1];cp_desired=q[7];cp_pending=1;cp_generation++;cp_polls=0;
        if(scenario==2){r[2]=0;return;}
    }else check(q[6]==0||q[6]==7,"supported controller operation");
    if(q[6]==7){
        cp_polls++;
        if(cp_polls>=3){cp_enabled=cp_desired;cp_pending=0;}
        r[6]=cp_generation;r[7]=cp_pending;r[8]=cp_enabled;r[10]=cp_context;
        r[11]=cp_pending?0:0xf000u;r[12]=0x80020002u;r[13]=cp_generation;r[15]=127;
    }else{
        r[6]=1;r[7]=cp_enabled;r[8]=cp_trigger;r[9]=cp_duration;r[10]=cp_pending;r[12]=cp_generation;r[15]=127;
    }
}
int dl_iterate_phdr(int(*fn)(struct dl_phdr_info*,size_t,void*),void *data){
    ElfW(Phdr) segment={.p_type=PT_LOAD,.p_flags=7,.p_vaddr=0,.p_memsz=0x9120000};
    struct dl_phdr_info info={.dlpi_addr=(uintptr_t)ap,.dlpi_name="explicit-AP-fixture",.dlpi_phdr=&segment,.dlpi_phnum=1};
    int result=fn(&info,sizeof(info),data);
    jump(ap+MENU_SENDER_RVA,sender);jump(ap+MENU_GET_SWITCH_RVA,get_switch);
#if MENU_PASSIVE_EMBEDDED
    if(!result){int(*real)(int(*)(struct dl_phdr_info*,size_t,void*),void*)=dlsym(RTLD_NEXT,"dl_iterate_phdr");return real(fn,data);}
#endif
    return result;
}
static unsigned word(const unsigned char *raw,unsigned at){unsigned value;memcpy(&value,raw+at,4);return value;}
static void original(unsigned command,const unsigned char *payload){
    __atomic_fetch_add(&original_calls,1,__ATOMIC_RELEASE);
    if(scenario==3&&command==0x6c&&!nested){
        nested=1;unsigned char child[8]={0};check(callback(0x6c,child,original)==1,"nested menu snapshot retained");
    }
    if(payload)memset((void*)payload,0,8);
}
static void menu(unsigned milliseconds,unsigned bits){
    unsigned char payload[8]={(unsigned char)milliseconds,(unsigned char)(milliseconds>>8),(unsigned char)bits};
    check(callback(0x6c,payload,original)==1,"menu event queued");
}
#if MENU_NATIVE_TIMESHIFT_RECEIVE
static unsigned receive_calls[4],infra_calls,raw_frees;
struct rx_callback {void **vtable;unsigned index;};
static struct rx_callback receive_objects[4];
static void rx_notify(void *self,void *payload){receive_calls[((struct rx_callback*)self)->index]++;free(payload);}
static void *rx_vtable[]={rx_notify};
static void *rx_allocate(unsigned long bytes){return malloc(bytes);}
static void rx_release(void *payload){free(payload);}
static void rx_enter(void *mutex){check(!pthread_mutex_lock(mutex),"native receive lock actor");}
static void rx_leave(void **mutex){check(!pthread_mutex_unlock(*mutex),"native receive unlock actor");}
static void rx_condition(void *condition){
    check(ap[AP_TIMESHIFT_CAPTURE_PENDING]==0,"native end-main clears before notify");
    check(!pthread_cond_broadcast(condition),"native condition actor");
}
static void rx_infra(void *payload){check(*(unsigned*)payload==AP_TIMESHIFT_INFRA_END_MAIN,"C2 infra code");infra_calls++;free(payload);}
static unsigned rx_source(const void *message){(void)message;return 0x90040193u;}
static uintptr_t rx_original_free(unsigned queue,void *message){(void)message;check(queue==0x80020002u,"original raw free pool");raw_frees++;return 0;}
static void setup_receive(void){
    memcpy(ap+AP_TIMESHIFT_FREE_PLT,ap_timeshift_free_plt,16);
    memcpy(ap+AP_TIMESHIFT_FREE_CALL,ap_timeshift_free_call,20);
    *(uintptr_t*)(ap+AP_TIMESHIFT_FREE_SLOT)=(uintptr_t)rx_original_free;
    check(!mprotect(ap+(AP_TIMESHIFT_FREE_SLOT&~4095u),4096,PROT_READ),"original free import RO");
}
static void exercise_receive(void){
    struct {uintptr_t rva;void *fn;} ops[]={
        {AP_TIMESHIFT_ALLOCATE,rx_allocate},{AP_TIMESHIFT_RELEASE,rx_release},
        {AP_TIMESHIFT_ENTER,rx_enter},{AP_TIMESHIFT_LEAVE,rx_leave},
        {AP_TIMESHIFT_CAPTURE_ENTER,rx_enter},{AP_TIMESHIFT_CAPTURE_LEAVE,rx_leave},
        {AP_TIMESHIFT_CAPTURE_NOTIFY,rx_condition},{AP_TIMESHIFT_INFRA_POST,rx_infra},
        {AP_TIMESHIFT_MESSAGE_ORIGIN,rx_source}};
    for(unsigned i=0;i<sizeof(ops)/sizeof(ops[0]);i++){
        check(!mprotect(ap+(ops[i].rva&~(uintptr_t)4095),4096,PROT_READ|PROT_WRITE|PROT_EXEC),"host receive stub page");
        jump(ap+ops[i].rva,ops[i].fn);
    }
    /* Synthetic x86 call returns at the SAME profiled cleanup offset.
     * The separate A64 verifier executes the actual C2 instructions. */
    unsigned char code[18]={0x55,0x48,0x89,0xfe,0xbf,2,0,2,0x80,0x90,0xff,0x15,0,0,0,0,0x5d,0xc3};
    int32_t displacement=(int32_t)(AP_TIMESHIFT_FREE_SLOT-AP_TIMESHIFT_FREE_CALL_RETURN);
    memcpy(code+12,&displacement,4);
    check(!mprotect(ap+(AP_TIMESHIFT_FREE_CALL&~4095u),4096,PROT_READ|PROT_WRITE|PROT_EXEC),"host cleanup fixture page");
    memcpy(ap+AP_TIMESHIFT_FREE_CALL,code,sizeof(code));
    uintptr_t(*invoke)(void*)=(void*)(ap+AP_TIMESHIFT_FREE_CALL);
    ap[AP_TIMESHIFT_CAPTURE_PENDING]=1;
    for(unsigned i=0;i<4;i++){
        receive_objects[i].vtable=rx_vtable;receive_objects[i].index=i;
        *(uintptr_t*)(ap+ap_timeshift_slots[i])=(uintptr_t)(receive_objects+i);
        unsigned char message[8]={4,0,(unsigned char)(0x1f+i),0x10};
        check(invoke(message)==0,"original free return preserved");
        check(receive_calls[i]==1,"native receive callback once");
    }
    check(infra_calls==1&&raw_frees==4&&ap[AP_TIMESHIFT_CAPTURE_PENDING]==0,"native receive ownership/cleanup actors");
}
#endif
#if MENU_PASSIVE_EMBEDDED
static void exercise_passive(void){
    typedef int(*record_fn)(const unsigned char*,unsigned char*,int(*)(const unsigned char*,unsigned char*));
    record_fn record=(void*)*(uintptr_t*)(ap+PASSIVE_RECORD_SLOT_RVA);
    check(record!=0,"embedded Record callback installed");
    static _Alignas(8)unsigned char input[0x150],raw[0x158],output[40];
    uintptr_t pointer=(uintptr_t)(raw+4);memcpy(input+0x18,&pointer,8);
    memcpy(raw+4+0x120,&(unsigned){0x8400},4);memcpy(raw+4+0x90,&(unsigned){0x4321},4);
    check(record(input,output,passive_original_record)==0,"embedded Record forwards real host MPR actor");
}
static int passive_durable(void){
    FILE*f=fopen(MENU_FLIGHT_LOG_PATH,"rb");if(!f)return 0;
    unsigned char data[50000];size_t bytes=fread(data,1,sizeof(data),f);fclose(f);
    size_t at=72;int found=0;
    while(at+16<=bytes){unsigned kind=word(data,(unsigned)at),size=word(data,(unsigned)at+4);
        if(size<16||at+size>bytes)break;
        if(kind==9&&size==1824&&word(data,(unsigned)at+16+112)==1&&word(data,(unsigned)at+16+116)==1&&
           word(data,(unsigned)at+16+200+20)==1)found=1;
        at+=size;
    }
    return found;
}
#endif
int main(int argc,char **argv){
    check(argc==4,"arguments");scenario=(unsigned)atoi(argv[3]);
    ap=mmap(0,0x9120000,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);check(ap!=MAP_FAILED,"AP model allocation");
    memcpy(ap+MENU_SENDER_RVA,menu_sender_prefix,64);memcpy(ap+MENU_GET_SWITCH_RVA,menu_switch_prefix,64);memcpy(ap+MENU_BRIDGE_RVA,menu_bridge_prefix,52);
#if MENU_NATIVE_TIMESHIFT_RECEIVE
    setup_receive();
#endif
#if MENU_PASSIVE_EMBEDDED
    memcpy(ap+PASSIVE_FINISH_RVA,passive_finish_prefix,64);memcpy(ap+PASSIVE_RECORD_BRIDGE_RVA,passive_record_bridge,52);
    memcpy(ap+PASSIVE_RECORD_ORIGINAL_RVA,passive_record_plt,16);memcpy(ap+PASSIVE_RECORD_LAZY_RVA,passive_record_lazy,32);
    memcpy(ap+PASSIVE_RECORD_CALL_RVA,&(uint32_t){PASSIVE_RECORD_CALL_WORD},4);
    void *mpr=dlopen("libmpr.so",RTLD_NOW|RTLD_GLOBAL);check(mpr!=0,"embedded host MPR owner");
    void(**finish_slot)(void*)=dlsym(mpr,"_ZN3mpr28gp_evtStillWriteFinishedFuncE");
    passive_original_record=dlsym(mpr,"_ZN3mpr11RecordStillERKNS_18recordStillInParamEPNS_19recordStillOutParamE");
    passive_original_finish=dlsym(mpr,"fixture_finished");*finish_slot=(void*)(ap+PASSIVE_FINISH_RVA);
    *(uintptr_t*)(ap+PASSIVE_RECORD_GOT_RVA)=(uintptr_t)passive_original_record;
#endif
    for(unsigned i=0;i<3;i++)*(uintptr_t*)(ap+menu_callback_slots[i])=(uintptr_t)(ap+menu_original_callbacks[i]);
    if(scenario==10){
        void *native[3]={(void*)native_entry,(void*)native_off,(void*)native_on};
        for(unsigned i=0;i<3;i++)jump(ap+menu_original_callbacks[i],native[i]);
        check(!mprotect(ap+(menu_original_callbacks[0]&~4095u),4096,PROT_READ|PROT_EXEC),"native prohibition fixture RX");
    }
    check(!mprotect(ap+(MENU_SENDER_RVA&~4095u),4096,PROT_READ|PROT_WRITE|PROT_EXEC),"host sender fixture execution");
    check(!mprotect(ap+(MENU_GET_SWITCH_RVA&~4095u),4096,PROT_READ|PROT_WRITE|PROT_EXEC),"host switch fixture execution");
    void *worker=dlopen(argv[1],RTLD_NOW|RTLD_LOCAL);check(worker!=0,"retained menu module load");
    void *query=dlopen(argv[2],RTLD_NOW|RTLD_LOCAL);check(query!=0,"snapshot query load");
    int(*snapshot)(void*,size_t)=dlsym(worker,"camera_feature_snapshot_v1");check(snapshot!=0,"snapshot export");
    unsigned char report[256];
    for(unsigned i=0;i<1000;i++){check(!snapshot(report,sizeof(report)),"snapshot read");if(word(report,72)==(scenario==4?6u:2u))break;usleep(10000);}
    if(scenario==4){
        check(word(report,72)==6&&(int)word(report,76)==-16&&!*(uintptr_t*)(ap+MENU_CALLBACK_RVA),"saved ON is refused before callback publication");
        puts("MENU_WORKER_HOST_PASS scenario=4 startup_refused=1 callbacks_unchanged=1");return 0;
    }
    check(word(report,72)==2&&word(report,124)==1,"menu worker ready");
    if(scenario==10)exercise_native_prohibition();
#if MENU_NATIVE_TIMESHIFT_RECEIVE
    check(word(report,144)==1,"receive hook installed before READY");
    exercise_receive();snapshot(report,sizeof(report));
    for(unsigned i=0;i<4;i++)check(word(report,148+4*i)==1,"receive report counts");
    usleep(50000);
#endif
#if MENU_PASSIVE_EMBEDDED
    jump(ap+PASSIVE_FINISH_RVA,passive_original_finish);
    check(!mprotect(ap+(PASSIVE_FINISH_RVA&~4095u),4096,PROT_READ|PROT_EXEC),"embedded original Finished RX");
    if(scenario!=9)exercise_passive();
#endif
    callback=(void*)*(uintptr_t*)(ap+MENU_CALLBACK_RVA);check(callback!=0,"existing native bridge published");
    check(!dlclose(worker),"initial NODELETE handle closed");
    menu(250,1);
#if MENU_PASSIVE_EMBEDDED
    if(scenario==9){
        for(unsigned i=0;i<1000&&!__atomic_load_n(&bulk_blocked,__ATOMIC_ACQUIRE);i++)usleep(10000);
        check(__atomic_load_n(&bulk_blocked,__ATOMIC_ACQUIRE),"CP query actor blocked once");
        exercise_passive();
        for(unsigned i=0;i<500&&!passive_durable();i++)usleep(10000);
        check(passive_durable(),"AP identity/Finished durable while CP sender is blocked");
        puts("UNIFIED_AP_PERSISTS_WHILE_CP_BLOCKED_PASS");return 0;
    }
#endif
    unsigned target=scenario==3?2:1;
    for(unsigned i=0;i<1000;i++){snapshot(report,sizeof(report));if((scenario==2&&word(report,72)==5)||(scenario!=2&&word(report,116)==target))break;usleep(10000);}
    if(scenario==2){
        check(word(report,72)==5&&(int)word(report,76)==-117&&word(report,116)==0,"unknown preserves menu head");
        menu(0,0);usleep(300000);snapshot(report,sizeof(report));
        check(word(report,112)==2&&word(report,116)==0&&__atomic_load_n(&control_calls,__ATOMIC_ACQUIRE)==1,"unknown never replays or starts next event");
    }else if(scenario==3){
        check(word(report,116)==2&&word(report,96)==0&&control_calls==2&&wanted[0]==1&&wanted[1]==0,"nested child never overtakes its parent");
        check(original_calls==2,"original nested menu calls exactly once");
    }else{
        check(word(report,116)==1&&word(report,96)==1,"first native fixture completion acknowledged");
        if(scenario==10)exercise_native_prohibition();
        if(scenario==0){
            menu(500,2);
            for(unsigned i=0;i<1000;i++){snapshot(report,sizeof(report));if(word(report,116)==2)break;usleep(10000);}
            check(word(report,116)==2&&control_calls==3&&wanted[0]==1&&wanted[1]==0&&wanted[2]==1,"setting change disables before reconfigure/enable");
        }
        menu(0,0);target=scenario==0?3:2;
        for(unsigned i=0;i<1000;i++){snapshot(report,sizeof(report));if(word(report,116)==target)break;usleep(10000);}
        check(word(report,116)==target&&word(report,96)==0&&original_calls==target,"OFF completion and original calls");
        if(scenario==1)check(config_attempts==2&&configuration_count==1&&control_calls==2,"known BUSY retains event without duplicate control transition");
    }
    check(!dlclose(query),"query module unloadable");
    if(scenario==10){check(prohibition_cases==48,"OFF and ON native restriction matrices");puts("NATIVE_MENU_RESTRICTIONS_PRESERVED cases=48");}
    printf("MENU_WORKER_HOST_PASS scenario=%u original=%u control=%u queued=%u dequeued=%u phase=%u\n",scenario,original_calls,control_calls,word(report,112),word(report,116),word(report,72));return 0;
}
