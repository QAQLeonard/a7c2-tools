/* Disposable original-kernel/libc guest. Explicit native callback slots and
 * handlers are fixtures;production AP discovery is separately required.
 */
#define _GNU_SOURCE
#define PC_BIND_TEST_PORTS 1
#include "../native_ap_binding.h"
#include "../precapture_module.h"
#include "../native_pipeline_driver.h"
#include "../precapture_query_wire.h"
#include "../native_bootstrap.h"
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
#include <pthread.h>
typedef int (*module_fn)(u32,u32,const void *,u32,void *,u32);
static module_fn invoke;
static void check(int,const char *);
static void (*finish_slot)(void *);
static unsigned calls,nest;
static pthread_mutex_t peer_mutex=PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t peer_condition=PTHREAD_COND_INITIALIZER;
static pthread_t caller_thread;
static unsigned peer_block,peer_entered,peer_calls,peer_enabled,peer_bits,peer_ms,peer_switch;
static uint64_t menu_slot;
static uint64_t record_slot;
static unsigned record_calls;
static unsigned ordinary_calls,ordinary_scope;
static unsigned cp_terminal,cp_end,cp_acknowledged;
static unsigned life_busy_once=1;
typedef int (*menu_control_fn)(uint64_t,u32,struct pc_menu_entry_report *);
static menu_control_fn menu_control;
static u32 menu_cells[42];
static u32 menu_get(void *unused,int group,int slot){(void)unused;return menu_cells[group*7+slot];}
static void menu_set(void *unused,int group,int slot,u32 value){(void)unused;menu_cells[group*7+slot]=value;}
static u32 menu_map(u32 item){if(item==925||item==926)return 0x118;if(item>=927&&item<=946)return 0x119;if(item>=947&&item<=949)return 0x11a;return 0xffffffffu;}
static u32 menu_time(void){return 14;}
static u32 menu_trigger(void){return 0;}
static void put(unsigned char *p,unsigned v){memcpy(p,&v,4);}
static unsigned get(const unsigned char *p){unsigned v;memcpy(&v,p,4);return v;}
static unsigned get_switch(void){return peer_switch;}
static void set_switch(unsigned v){peer_switch=v;}
static void menu_original(u32 c,const u8 *p){(void)p;check(c==0x6c,"menu original forwarded");}
static void check(int yes,const char *what) {if(!yes){printf("BINDING_FAIL %s\n",what);fflush(stdout);exit(1);}}
#ifdef PC_BOOTSTRAP_TEST
static struct pc_sdk_report boot_report;
static void bootstrap(unsigned op){
    char name[100];snprintf(name,sizeof(name),"/simulation/bootstrap-%u.so",op);
    void *h=dlopen(name,RTLD_NOW|RTLD_LOCAL);check(h!=0,"actual SDK-style initializer load");
    check(!dlclose(h),"temporary initializer can unload while binding worker lives");
    snprintf(name,sizeof(name),"/simulation/pc-boot-%u.bin",op);
    FILE *f=fopen(name,"rb");check(f!=0,"initializer journal exists");
    check(fread(&boot_report,1,sizeof(boot_report),f)==sizeof(boot_report)&&fgetc(f)==EOF,"complete fixed initializer journal");
    check(!fclose(f)&&!memcmp(boot_report.magic,"PCBOOT04",8)&&boot_report.abi==4&&boot_report.operation==op&&boot_report.nonce==7,
        "initializer report identity");
}
#endif
static void sender(u32 route,const void *data,wf_tick bytes,unsigned short cmd,void *out,wf_tick count) {
    const u8 *p=data;u8 *r=out;
    check(!pthread_equal(pthread_self(),caller_thread),"native sender runs only on retained worker");
    pthread_mutex_lock(&peer_mutex);
    if(bytes==20){
        unsigned operation=get(p+8),arg=get(p+16);
        check(route==0x90030001&&cmd==0x4172&&count==72&&
            (operation==PC_CP_LIFETIME_QUERY||operation==PC_CP_LIFETIME_ACK)&&get(p+12)==7,"typed CP lifetime observation");
        put(r,0x41720001);put(r+4,get(p+4));put(r+8,PC_CP_LIFETIME_REPLY);put(r+12,7);put(r+16,PC_NATIVE_SOURCE_TAG);
        if(life_busy_once){life_busy_once=0;put(r+20,0);put(r+24,0x80000010u);put(r+28,get(p+16));pthread_mutex_unlock(&peer_mutex);return;}
        unsigned started=__atomic_load_n(&record_calls,__ATOMIC_ACQUIRE);
        unsigned terminal=__atomic_load_n(&cp_terminal,__ATOMIC_ACQUIRE);
        put(r+20,started&&!cp_acknowledged?1:0);put(r+24,0);put(r+28,arg);
        if(operation==PC_CP_LIFETIME_QUERY&&arg==0xffffffffu){
            put(r+32,started?1:0);put(r+36,0);
            put(r+40,!started?0xffffffffu:__atomic_load_n(&cp_end,__ATOMIC_ACQUIRE)?0x80000001u:0);
            put(r+44,started&&!cp_acknowledged?1:0);put(r+48,PC_CP_LIFETIME_SUMMARY);
            put(r+52,started&&!terminal?1:0);
        } else if(started&&!cp_acknowledged&&(operation==PC_CP_LIFETIME_ACK?arg==1:arg==0)){
            check(operation!=PC_CP_LIFETIME_ACK||terminal,"ACK only after native last reference");
            struct pc_cp_lifetime_record life={1,0x8400,77,0x5056e,PC_CP_INTENT_SAVE,100,201,1,0,
                terminal?3:2};
            memcpy(r+32,&life,sizeof(life));
            if(operation==PC_CP_LIFETIME_ACK){cp_acknowledged=1;put(r+20,0);}
        }
        pthread_mutex_unlock(&peer_mutex);return;
    }
    peer_calls++;
    if(peer_block) {
        peer_entered=1;pthread_cond_broadcast(&peer_condition);
        while(peer_block)pthread_cond_wait(&peer_condition,&peer_mutex);
    }
    check(route==0x90030001,"native sender route");
    unsigned code=p[2]|(unsigned)p[3]<<8;
    if(code==0x4172&&bytes==16) {
        check(!peer_enabled&&!cmd&&!out&&!count,"configuration no reply while OFF");
        peer_bits=get(p+8);peer_ms=get(p+12);
    } else if(code==0x4172&&bytes==12) {
        check(cmd==0x4172&&count==32,"typed snapshot");
        put(r,0x41720001);put(r+4,get(p+4));put(r+8,PRECAPTURE_QUERY_REPLY_MAGIC);
        put(r+12,PC_NATIVE_SOURCE_TAG);put(r+16,1);
        put(r+20,peer_enabled*0x11|(peer_bits<<8));put(r+24,0);put(r+28,peer_ms);
    } else {
        check(code==0x4173&&bytes==12&&cmd==0x4173&&count==12,"typed enable/disable");
        peer_enabled=get(p+8);put(r,0x41730001);put(r+4,get(p+4));put(r+8,0xf000);
    }
    pthread_mutex_unlock(&peer_mutex);
}
typedef int (*query_fn)(struct pc_binding_report *);
static query_fn query;
static void wait_phase(unsigned phase) {
    for(unsigned i=0;i<5000;i++) {
        struct pc_binding_report r;check(!query(&r),"query report");
        if(r.phase==phase)return;
        check(r.phase!=PC_BIND_REVIEW,"worker did not freeze");usleep(1000);
    }
    check(0,"worker phase timeout");
}
static void wait_driver(unsigned phase) {
    for(unsigned i=0;i<5000;i++) {
        struct pc_native_view v;int r=invoke(1,PC_MODULE_NATIVE_VIEW,0,0,&v,sizeof(v));
        if(r==1&&v.phase==phase&&!v.stage)return;
        check(r==-16||r==1,"driver view retained");usleep(1000);
    }
    check(0,"driver state timeout");
}
static void original(void *payload) {
    check(payload!=0,"original payload preserved");calls++;
    if(invoke) {
        struct pc_module_finish_view v;
        int r=invoke(1,PC_MODULE_FINISH_QUEUE_VIEW,0,0,&v,sizeof(v));
        check(r==-16||(r==1&&v.enqueue>v.dequeue),"original precedes journal publication");
    }
    if(nest==1) {
        nest=2;unsigned char event[88]={0};finish_slot(event);nest=0;
    }
}
static int ordinary_record(const u8 *,u8 *);
static int original_record(const u8 *request,u8 *output) {
    if(ordinary_scope)return ordinary_record(request,output);
    __atomic_add_fetch(&record_calls,1,__ATOMIC_RELEASE);
    check(get(output)==0x1d&&get(output+4)==0,"observer preserves original output initialization");
    uintptr_t raw;memcpy(&raw,request+0x18,8);
    check(get((u8 *)raw+0x120)==0x8400,"original receives live RAW identity");
    put(output+4,1);put(output+8,7);put(output+12,101);
    u8 e[88]={0};put(e,0x100d);put(e+4,1);put(e+8,7);put(e+12,101);
    finish_slot(e); /* Actual test callback precedes original API return. */
    put((u8 *)raw+0x120,0x8401);return 0;
}
static int ordinary_record(const u8 *request,u8 *output){
    (void)request;ordinary_calls++;put(output+4,1);put(output+8,7);put(output+12,99);
    u8 event[88]={0};put(event,0x100d);put(event+4,1);put(event+8,7);put(event+12,99);finish_slot(event);return 0;
}
int main(void) {
    caller_thread=pthread_self();
    const char *core="/simulation/a7c2-precapture.so";
    void *library=dlopen("/simulation/a7c2-precapture-binding.so",RTLD_NOW|RTLD_LOCAL);
    check(library!=0,"load binding");
    typedef int (*bound_fn)(const char *,uint64_t,void (**)(void *),void(*)(void *),struct pc_binding_report *);
    typedef int (*attach_fn)(const char *,uint64_t,struct pc_binding_report *);
    bound_fn attach=(bound_fn)dlsym(library,"precapture_binding_attach_test");
    attach_fn discover=(attach_fn)dlsym(library,"precapture_binding_attach");
    check(attach&&discover,"binding exports");
    pid_t child=fork();check(child>=0,"fork missing AP profile");
    if(!child) {
#ifdef PC_BOOTSTRAP_TEST
        bootstrap(1);
        check(boot_report.status<0&&!boot_report.binding.finish_hooked,"initializer cannot invent AP discovery");
#else
        struct pc_binding_report v;
        check(discover(core,1,&v)<0&&!v.finish_hooked,"production cannot invent AP discovery");
#endif
        _exit(0);
    }
    int status;check(waitpid(child,&status,0)==child&&WIFEXITED(status)&&!WEXITSTATUS(status),"missing AP refused");
    struct pc_binding_report report;finish_slot=original;
    check(attach(core,7,&finish_slot,original,&report)==0&&report.finish_hooked&&report.phase==PC_BIND_BOUND,
        "bind verified core and atomic slot");
    check(finish_slot!=original&&!report.menu_published,"finish observer not capture activation");
    void *handle=dlopen(core,RTLD_NOW|RTLD_LOCAL);check(handle!=0,"get same core instance");
    invoke=(module_fn)dlsym(handle,"precapture_module_call");check(invoke!=0,"core entry");
    Dl_info info;check(dladdr((void *)invoke,&info)!=0,"core owner");
    unsigned char *owned=(unsigned char *)info.dli_fbase+MODULE_STATE_RVA;
    unsigned char event[88]={0};event[0]=0x0d;event[1]=0x10;event[4]=1;
    finish_slot(event);check(calls==1,"original called once");
    struct pc_module_finish_view v;
    check(invoke(1,PC_MODULE_FINISH_QUEUE_VIEW,0,0,&v,sizeof(v))==1&&v.enqueue==1&&v.dequeue==1&&!v.fault,
        "ordinary event observed without creating session");
    struct pc_session_view view;
    check(invoke(1,PC_MODULE_VIEW,0,0,&view,sizeof(view))==-22,"observer does not auto initialize capture");
    *(volatile u32 *)owned=1;
    finish_slot(event);check(calls==2,"busy forwards original");
    *(volatile u32 *)owned=0;
    check(invoke(1,PC_MODULE_FINISH_QUEUE_VIEW,0,0,&v,sizeof(v))==1&&v.enqueue==2&&v.dequeue==1,
        "busy receipt remains queued");
    check(invoke(1,PC_MODULE_FINISH_PUMP,0,0,0,0)==0,"drain busy receipt");
    nest=1;finish_slot(event);check(calls==4,"nested originals both forwarded");
    check(invoke(1,PC_MODULE_FINISH_QUEUE_VIEW,0,0,&v,sizeof(v))==1&&v.enqueue==4&&v.dequeue==4&&!v.fault,
        "nested receipt order maintained");
    check(attach(core,7,&finish_slot,original,&report)==1&&calls==4,"same binding never reinstalls");
    check(attach(core,8,&finish_slot,original,&report)<0,"different nonce cannot take over");
    typedef int (*pipeline_fn)(const struct pc_binding_test_pipeline *);
    typedef int (*control_fn)(uint64_t,struct pc_binding_report *);
    pipeline_fn pipeline=(pipeline_fn)dlsym(library,"precapture_binding_pipeline_test");
    control_fn prepare=(control_fn)dlsym(library,"precapture_binding_prepare");
    control_fn confirm=(control_fn)dlsym(library,"precapture_binding_confirm");
    query=(query_fn)dlsym(library,"precapture_binding_query");
    check(pipeline&&prepare&&confirm&&query,"asynchronous control exports");
    struct pc_binding_test_pipeline p={&menu_slot,(uintptr_t)sender,(uintptr_t)get_switch,(uintptr_t)set_switch,0,0,
        &record_slot,(uintptr_t)original_record};
    check(!pipeline(&p),"test native pipeline binding");
    typedef int (*menu_test_fn)(const struct pc_menu_entry_api *,uint64_t,uint64_t);
    menu_test_fn menu_test=(menu_test_fn)dlsym(library,"precapture_binding_menu_test");
    for(u32 i=0;i<42;i++)menu_cells[i]=PC_MY_MENU_EMPTY;menu_cells[0]=8;
    struct pc_menu_entry_api menu_api={menu_get,menu_set,menu_map,0};
    check(menu_test&&!menu_test(&menu_api,(uintptr_t)menu_time,(uintptr_t)menu_trigger),"fixture native menu API binding");
    menu_control=(menu_control_fn)dlsym(library,"precapture_binding_menu");check(menu_control!=0,"native menu control export");
#ifdef PC_BOOTSTRAP_TEST
    bootstrap(9);check(!boot_report.status,"read-only menu snapshot constructor launches");
    struct pc_menu_entry_report initial_menu;
    for(unsigned i=0;i<5000;i++){check(!menu_control(7,3,&initial_menu),"query standalone menu snapshot");if(initial_menu.phase==PC_MENU_SNAPSHOT)break;usleep(1000);}
    check(initial_menu.phase==PC_MENU_SNAPSHOT&&!initial_menu.attempts&&initial_menu.before[0]==8,"standalone menu snapshot changes no user setting");
#endif
    peer_block=1;
#ifdef PC_BOOTSTRAP_TEST
    bootstrap(2);check(!boot_report.status&&boot_report.binding.phase==PC_BIND_PREPARING,"constructor returns while native sender blocked");
#else
    check(!prepare(7,&report),"prepare returns without waiting for sender");
#endif
    for(unsigned i=0;i<5000;i++) {
        pthread_mutex_lock(&peer_mutex);unsigned entered=peer_entered;pthread_mutex_unlock(&peer_mutex);
        if(entered)break;usleep(1000);
    }
    pthread_mutex_lock(&peer_mutex);check(peer_entered,"worker reached blocked sender");pthread_mutex_unlock(&peer_mutex);
    check(!query(&report)&&report.phase==PC_BIND_PREPARING,"report remains callable while native sender blocked");
    pthread_mutex_lock(&peer_mutex);peer_block=0;pthread_cond_broadcast(&peer_condition);pthread_mutex_unlock(&peer_mutex);
    wait_phase(PC_BIND_PREPARED);check(peer_switch==1,"native switch forced OFF before preparation");
#ifdef PC_BOOTSTRAP_TEST
    bootstrap(3);check(!boot_report.status,"initializer starts confirmation without joining");
#else
    check(!confirm(7,&report),"confirm returns immediately");
#endif
    wait_phase(PC_BIND_ARMED);
    typedef int (*ordinary_fn)(const u8 *,u8 *,int(*)(const u8 *,u8 *));
    ordinary_fn ordinary=(ordinary_fn)(uintptr_t)__atomic_load_n(&record_slot,__ATOMIC_ACQUIRE);
    /* Production validates the original pointer;the fixture supplies its
     * qualified original_record address,with native control still OFF. */
    _Alignas(8) u8 ordinary_in[0x150]={0},ordinary_raw[0x150]={0},ordinary_out[40]={0};
    uintptr_t ordinary_at=(uintptr_t)ordinary_raw;memcpy(ordinary_in+0x18,&ordinary_at,8);
    put(ordinary_raw+0x120,0x8400);put(ordinary_out,0x1d);
    /* original_record is the fixture's qualified native function. Its
     * early Finished must also pass while the OFF capture stays unadopted. */
    ordinary_scope=1;
    check(ordinary(ordinary_in,ordinary_out,original_record)==0&&ordinary_calls==1&&!record_calls,"OFF ordinary original call forwarded once");
    ordinary_scope=0;
    typedef int (*ordinary_trace_fn)(struct pc_trace_view *,struct pc_trace_record *,u32);
    ordinary_trace_fn ordinary_trace=(ordinary_trace_fn)dlsym(library,"precapture_binding_trace");
    struct pc_trace_view ordinary_view;struct pc_trace_record ordinary_rows[64];
    check(ordinary_trace(&ordinary_view,ordinary_rows,64)==1&&!ordinary_view.record_count&&!ordinary_view.fault,
        "OFF ordinary file never creates an unresolved pre-capture record");
    typedef int (*menu_fn)(u32,const u8 *,void(*)(u32,const u8 *));
    menu_fn menu=(menu_fn)(uintptr_t)__atomic_load_n(&menu_slot,__ATOMIC_ACQUIRE);
    check(menu!=0,"menu published after OFF confirmation");
    u8 on[8]={0xf4,1,3,2,6,5,0,0},off[8]={0};
    check(menu(0x6c,on,menu_original)==1,"native menu queued");wait_driver(PC_NATIVE_ON);
    pthread_mutex_lock(&peer_mutex);peer_block=1;peer_entered=0;pthread_mutex_unlock(&peer_mutex);
    check(menu(0x6c,off,menu_original)==1,"OFF returns before blocked native sender");
    for(unsigned i=0;i<5000;i++) {
        pthread_mutex_lock(&peer_mutex);unsigned entered=peer_entered;pthread_mutex_unlock(&peer_mutex);
        if(entered)break;usleep(1000);
    }
    pthread_mutex_lock(&peer_mutex);check(peer_entered,"OFF worker reached sender");pthread_mutex_unlock(&peer_mutex);
    check(!query(&report)&&report.phase==PC_BIND_ARMED,"query stays callable during blocked OFF");
#ifdef PC_BOOTSTRAP_TEST
    bootstrap(4);check(!boot_report.status&&boot_report.binding.phase==PC_BIND_ARMED,"constructor-held loader lock does not deadlock report query");
#endif
    finish_slot(event);
    pthread_mutex_lock(&peer_mutex);peer_block=0;pthread_cond_broadcast(&peer_condition);pthread_mutex_unlock(&peer_mutex);
    wait_driver(PC_NATIVE_OFF);
    pthread_mutex_lock(&peer_mutex);check(peer_calls==10&&!peer_enabled&&!peer_bits&&!peer_ms,"retained worker drained ON and OFF exactly once");pthread_mutex_unlock(&peer_mutex);
    finish_slot(event);
    for(unsigned i=0;i<5000;i++) {
        int r=invoke(1,PC_MODULE_FINISH_QUEUE_VIEW,0,0,&v,sizeof(v));
        if(r==1&&v.enqueue==v.dequeue)break;usleep(1000);
    }
    check(v.enqueue==v.dequeue,"worker drains Finished ingress in native mode");
    check(menu(0x6c,on,menu_original)==1,"second ON queued before retained capture fixture");wait_driver(PC_NATIVE_ON);
    typedef int (*record_fn)(const u8 *,u8 *,int(*)(const u8 *,u8 *));
    record_fn record=(record_fn)(uintptr_t)__atomic_load_n(&record_slot,__ATOMIC_ACQUIRE);
    check(record!=0,"passive RecordStill observer published");
    _Alignas(8) u8 request[0x150]={0},raw[0x150]={0},output[40]={0};
    uintptr_t at=(uintptr_t)raw;memcpy(request+0x18,&at,8);put(raw+0x120,0x8400);put(output,0x1d);
    check(record(request,output,original_record)==0&&record_calls==1,"original recording called once and exact result preserved");
    typedef int (*trace_fn)(struct pc_trace_view *,struct pc_trace_record *,u32);
    trace_fn trace=(trace_fn)dlsym(library,"precapture_binding_trace");check(trace!=0,"trace export");
    struct pc_trace_view tv;struct pc_trace_record records[64];
    for(unsigned i=0;i<5000;i++) {
        check(trace(&tv,records,64)==1&&!tv.fault,"trace remains qualified");
        if(tv.record_count==1&&records[0].ack_mask==1)break;usleep(1000);
    }
    check(tv.nonce==7&&tv.record_count==1&&records[0].ack_mask==1&&records[0].raw_keys[0]==0x8400&&
        records[0].raw_info[0]==at&&records[0].keys[0].media==7&&records[0].keys[0].record==101,
        "real callback ingress associates copied RAW120,returned file key,and early Finished");
    check(!records[0].complete,"Finished alone cannot close CP ownership");
    check(menu(0x6c,off,menu_original)==1,"OFF retained until final CP reference and END");wait_driver(PC_NATIVE_DRAINING);
    __atomic_store_n(&cp_terminal,1,__ATOMIC_RELEASE);
    for(unsigned i=0;i<5000;i++){
        check(trace(&tv,records,64)==1&&!tv.fault,"CP observation stays qualified");
        if(tv.completed==1)break;usleep(1000);
    }
    check(tv.completed==1&&records[0].complete&&records[0].cp_sequence[0]==77&&records[0].cp_serial[0]==1,
        "matched CP final reference drives observed completion");
    check(!tv.terminal,"CP final return without native END cannot finish cancellation");
    __atomic_store_n(&cp_end,1,__ATOMIC_RELEASE);wait_driver(PC_NATIVE_OFF);
    check(trace(&tv,records,64)==1&&tv.terminal&&tv.cp_acknowledged==1,
        "native END,file Finished,CP last return and metadata ACK jointly finish cancellation");
#ifdef PC_BOOTSTRAP_TEST
    bootstrap(5);check(boot_report.status==1&&boot_report.trace.completed==1&&boot_report.records[0].complete,
        "temporary initializer exports complete actual resident observation");
    puts("NATIVE_BOOTSTRAP_PASS constructor_launch=1 temp_module_unload=1 NOLOAD_soname=1 loader_lock_query=1 trace_export=1");
#endif
    puts("NATIVE_BINDING_RECORD_TRACE_PASS original_once=1 native_status=1 RAW120_to_returned_key=1 early_Finished=1");
    check(menu_control!=0,"native menu entry export");struct pc_menu_entry_report mr;
#ifdef PC_BOOTSTRAP_TEST
    bootstrap(6);check(!boot_report.status,"constructor launches native menu installation");
#else
    check(!menu_control(7,1,&mr),"native menu installation launches asynchronously");
#endif
    for(unsigned i=0;i<5000;i++){check(!menu_control(7,3,&mr),"query native menu installation");if(mr.phase==PC_MENU_INSTALLED)break;check(mr.phase!=PC_MENU_REVIEW,"menu install stays qualified");usleep(1000);}
    check(mr.phase==PC_MENU_INSTALLED&&mr.owned_mask==7&&menu_cells[0]==8,"menu installed without replacing existing entry");
#ifdef PC_BOOTSTRAP_TEST
    bootstrap(7);check(!boot_report.status&&boot_report.menu.phase==PC_MENU_INSTALLED,"constructor queries menu receipt");
#endif
    menu_cells[40]=99;
#ifdef PC_BOOTSTRAP_TEST
    bootstrap(8);check(!boot_report.status,"constructor launches precise native menu inverse");
#else
    check(!menu_control(7,2,&mr),"native menu inverse launches asynchronously");
#endif
    for(unsigned i=0;i<5000;i++){check(!menu_control(7,3,&mr),"query native menu inverse");if(mr.phase==PC_MENU_REMOVED)break;check(mr.phase!=PC_MENU_REVIEW,"menu inverse stays qualified");usleep(1000);}
    check(mr.phase==PC_MENU_REMOVED&&menu_cells[0]==8&&menu_cells[40]==99,"native menu inverse preserves user changes");
    puts("NATIVE_BINDING_MY_MENU_PASS async_install=1 query=1 selected_inverse=1 existing_preserved=1");
    puts("NATIVE_BINDING_ASYNC_PASS blocked_sender_query=1 default_OFF=1 worker_ON_OFF=1 receipt_drain=1");
    unsigned before_close=calls;
    check(dlclose(handle)==0&&dlclose(library)==0,"close temporary references");
    finish_slot(event);check(calls==before_close+1,"forwarding code survives temporary dlclose");
    puts("NATIVE_BINDING_PASS actual_dlopen=1 atomic_slot=1 original_forwarded=1 busy_retained=1 nested_order=1 NODELETE=1");
    puts("NATIVE_BINDING_SCOPE explicit_slots_no_AP_camera_no_capture");fflush(stdout);return 0;
}
