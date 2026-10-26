/* Disposable Linux guest only. Exercises the real libc dynamic loader with
 * synthetic controller inputs;no camera services,CP requests or frame pixels.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include "../precapture_module.h"

typedef int (*call_t)(u32,u32,const void *,u32,void *,u32);
static call_t invoke;
static void check(int ok,const char *what) {
    if(!ok){fprintf(stderr,"MODULE_LOADER_FAIL %s: %s\n",what,dlerror());exit(1);}
}
static struct pc_session_view view(void) {
    struct pc_session_view v;
    check(invoke(1,PC_MODULE_VIEW,0,0,&v,sizeof(v))==1,"view");return v;
}
static void *reader(void *unused) {
    (void)unused;
    for(unsigned i=0;i<5000;i++) {
        struct pc_session_view v;
        int r=invoke(1,PC_MODULE_VIEW,0,0,&v,sizeof(v));
        check(r==-16||(r==1&&v.status==PC_SESSION_READY&&v.requested_on==1),"serialized reader");
    }
    return 0;
}
static void put(unsigned char *p,u32 v) {
    p[0]=v;p[1]=v>>8;p[2]=v>>16;p[3]=v>>24;
}
static struct wf_action next(void) {
    struct wf_action a;
    check(invoke(1,PC_MODULE_NEXT,0,0,&a,sizeof(a))==1,"next action");return a;
}
static int complete(struct wf_action a,u32 value,u32 aux) {
    struct wf_completion c={a.kind,a.generation,a.ticket,WF_APPLIED,a.lease,value,aux,a.serial};
    return invoke(1,PC_MODULE_COMPLETE,&c,sizeof(c),0,0);
}
static struct pc_session_native_buttons prepare_virtual_frame(void) {
    struct pc_session_native_buttons b={1,0,0,0,0};
    check(invoke(1,PC_MODULE_BUTTONS,&b,sizeof(b),0,0)==1,"writer half press");
    struct wf_action a=next();check(a.kind==WF_SET_POLICY&&complete(a,0,500)==1,"configure");
    a=next();check(a.kind==WF_REFRESH_ON&&complete(a,a.auxiliary+1,1)==1,"refresh");
    a=next();check(a.kind==WF_START_READOUT&&complete(a,a.auxiliary+1,0)==1,"start");
    struct pc_module_frame f={7,1,{1,0x1001,9999800,9999900}};
    unsigned char *metadata=calloc(1,0x6800);check(metadata!=0,"virtual metadata");
    put(metadata+0x66e8,2);put(metadata+0xbb4,4);
    check(invoke(1,PC_MODULE_FRAME,&f,sizeof(f),metadata,0x6800)==1,"virtual retained frame");
    free(metadata);return b;
}
static void virtual_original_sender(u32 command,const u8 *payload) {
    check(command==0x6c&&payload!=0,"virtual original sender arguments");
}
typedef int (*callback_t)(u32,const u8 *,void(*)(u32,const u8 *));
static callback_t menu_callback(void) {
    struct pc_module_menu_callback c;
    check(invoke(1,PC_MODULE_MENU_CALLBACK,0,0,&c,sizeof(c))==1&&c.abi==1&&!c.reserved&&c.code,
        "loaded callback descriptor");
    return (callback_t)(__UINTPTR_TYPE__)c.code;
}
static int native_menu(const u8 *payload) {
    return menu_callback()(0x6c,payload,virtual_original_sender);
}
struct queue_view {u32 ready,enqueue,dequeue,fault;};
static struct queue_view menu_queue(void) {
    struct queue_view v;
    check(invoke(1,PC_MODULE_MENU_QUEUE_VIEW,0,0,&v,sizeof(v))==1,"menu queue view");
    return v;
}
static callback_t test_callback;
static void nested_original(u32 command,const u8 *payload) {
    virtual_original_sender(command,payload);
    unsigned char off[8]={0};
    check(test_callback(0x6c,off,virtual_original_sender)==1,"nested OFF retained");
    check(view().requested_on==1,"nested return cannot pass unpublished parent");
    struct wf_action a;
    check(invoke(1,PC_MODULE_NEXT,0,0,&a,sizeof(a))==-16,"unpublished parent blocks actions");
}
static void menu_queue_case(unsigned char *owned) {
    test_callback=menu_callback();
    unsigned char off[8]={0},on[8]={0xf4,1,1,0,0,0,0,0};
    unsigned char frozen[960];memcpy(frozen,owned+8,sizeof(frozen));
    *(volatile u32 *)owned=1; /* Explicit lock-held test input only. */
    check(test_callback(0x6c,off,virtual_original_sender)==1,"busy OFF retained");
    check(test_callback(0x6c,on,virtual_original_sender)==1,"busy ON retained");
    check(!memcmp(frozen,owned+8,sizeof(frozen)),"busy controller untouched");
    *(volatile u32 *)owned=0;
    check(invoke(1,PC_MODULE_MENU_PUMP,0,0,0,0)==0,"ordered pending delivery");
    check(view().requested_on==1&&view().trigger==1,"busy events applied in order");
    struct queue_view q=menu_queue();check(q.enqueue==q.dequeue&&!q.fault,"busy journal drained");
    on[2]=3;
    check(test_callback(0x6c,on,nested_original)==1,"parent publishes after nested return");
    check(view().requested_on==0,"nested OFF follows parent ON");
    q=menu_queue();check(q.enqueue==q.dequeue&&!q.fault,"nested journal drained");
    puts("MODULE_MENU_QUEUE_PASS busy_retained=1 nested_original_order=1");fflush(stdout);
}
static void *menu_producer(void *unused) {
    (void)unused;
    unsigned char on[8]={0xf4,1,3,0,0,0,0,0};
    for(unsigned i=0;i<4;i++)check(test_callback(0x6c,on,virtual_original_sender)==1,"concurrent menu retained");
    return 0;
}
static void concurrent_menu_case(unsigned char *owned) {
    test_callback=menu_callback();struct queue_view before=menu_queue();
    *(volatile u32 *)owned=1;
    pthread_t threads[4];
    for(unsigned i=0;i<4;i++)check(!pthread_create(&threads[i],0,menu_producer,0),"menu producer start");
    for(unsigned i=0;i<4;i++)check(!pthread_join(threads[i],0),"menu producer join");
    *(volatile u32 *)owned=0;
    struct queue_view pending=menu_queue();
    check(pending.enqueue==before.enqueue+16&&pending.dequeue==before.dequeue&&!pending.fault,"all16 concurrent events retained");
    check(invoke(1,PC_MODULE_MENU_PUMP,0,0,0,0)==0,"concurrent queue pump");
    pending=menu_queue();check(pending.dequeue==pending.enqueue&&!pending.fault,"all concurrent events applied");
    puts("MODULE_MENU_CONCURRENT_PASS producers=4 retained_events=16");fflush(stdout);
}
static void menu_overflow_case(unsigned char *owned) {
    test_callback=menu_callback();unsigned char off[8]={0};
    *(volatile u32 *)owned=1;
    for(unsigned i=0;i<16;i++)check(test_callback(0x6c,off,virtual_original_sender)==1,"bounded event retained");
    check(test_callback(0x6c,off,virtual_original_sender)==-28,"overflow is explicit");
    *(volatile u32 *)owned=0;
    struct queue_view q=menu_queue();
    check(q.enqueue-q.dequeue==16&&q.fault,"overflow preserves pending journal");
    check(view().status==PC_SESSION_FAULT,"overflow exposed in view");
    struct wf_action a;
    check(invoke(1,PC_MODULE_NEXT,0,0,&a,sizeof(a))==-5,"overflow blocks new actions");
    unsigned char frozen[MODULE_STATE_BYTES];memcpy(frozen,owned,sizeof(frozen));
    check(test_callback(0x6c,off,virtual_original_sender)==-5,"unknown event not replayed");
    check(!memcmp(frozen,owned,sizeof(frozen)),"unknown journal retained unchanged");
    puts("MODULE_MENU_OVERFLOW_PASS pending16_retained=1 unknown_preserved=1");fflush(stdout);
}
static void cancel_case(void) {
    prepare_virtual_frame();
    unsigned char changed[8]={0xe8,3,3,0,0,0,0,0};
    check(native_menu(changed)==1,"changed setting retained until drain");
    unsigned char off[8]={0};
    check(native_menu(off)==1,"native OFF callback");
    check(!view().requested_on&&view().active&&view().held==1,"OFF awaits drain");
    struct wf_action a=next();check(a.kind==WF_STOP_READOUT&&complete(a,0,0)==1,"cancel stop");
    a=next();check(a.kind==WF_TERMINAL_FENCE&&complete(a,a.generation,0)==1,"cancel virtual fence");
    a=next();check(a.kind==WF_RELEASE&&complete(a,0,0)==1,"cancel virtual release");
    a=next();check(a.kind==WF_RESTORE_POLICY&&complete(a,a.value,a.auxiliary)==1,"cancel restore");
    a=next();check(a.kind==WF_REFRESH_BASELINE&&complete(a,a.auxiliary+2,0)==1,"cancel baseline");
    struct pc_session_view v=view();
    check(!v.active&&!v.held&&!v.saved&&!v.requested_on&&v.result==WF_CANCELLED,"cancel terminal");
    struct pc_session_native_buttons released={0,0,0,0,0};
    check(invoke(1,PC_MODULE_BUTTONS,&released,sizeof(released),0,0)==0,"release held menu trigger");
    check(invoke(1,PC_MODULE_MENU_PUMP,0,0,0,0)==0,"deferred config followed by OFF");
    struct queue_view q=menu_queue();
    check(q.enqueue==q.dequeue&&!q.fault&&!view().requested_on&&view().duration_ms==1000,"no OFF trapped behind changed config");
    puts("MODULE_CANCEL_PASS native_menu_callback=1 virtual_stop_fence_release_restore=1");
    fflush(stdout);
}
static void writer_case(void) {
    struct pc_session_native_buttons b=prepare_virtual_frame();
    b.full=1;b.full_tick=10000000;
    check(invoke(1,PC_MODULE_BUTTONS,&b,sizeof(b),0,0)==1,"S2");
    struct wf_action a=next();check(a.kind==WF_STOP_READOUT&&complete(a,0,0)==1,"stop");
    a=next();check(a.kind==WF_TERMINAL_FENCE&&complete(a,a.generation,0)==1,"virtual ingress fence");
    a=next();check(a.kind==WF_SAVE,"save action");
    check(complete(a,0,0)<0,"bare successful save refused");
    unsigned char request[0x150]={0};put(request+0x18,0x50000000);
    check(invoke(1,PC_MODULE_WRITER_RESERVE,request,sizeof(request),0,0)==1,"reserve exact save");
    unsigned char notification[88]={0};put(notification,0x100d);put(notification+4,1);
    put(notification+8,7);put(notification+12,101);
    check(invoke(1,PC_MODULE_WRITER_NOTIFY,notification,88,0,0)==1,"early original-event fixture");
    struct pc_writer_binding binding={0,0,0x50000000,{0}};
    put(binding.result,PC_WRITER_RECORDSTILL_OUT_TAG);
    put(binding.result+4,2);put(binding.result+8,7);put(binding.result+12,101);
    put(binding.result+16,8);put(binding.result+20,202);
    check(invoke(1,PC_MODULE_WRITER_BIND,&binding,sizeof(binding),0,0)==1,"bind actual-result fixture");
    struct pc_writer_view receipt;
    check(invoke(1,PC_MODULE_WRITER_VIEW,0,0,&receipt,sizeof(receipt))==1,"receipt view");
    check(receipt.phase==PC_WRITER_BOUND&&receipt.ack_mask==1&&receipt.lease==1,"early receipt identity");
    check(complete(a,0,0)==-16,"partial media coverage cannot complete");
    put(notification+8,8);put(notification+12,999);
    check(invoke(1,PC_MODULE_WRITER_NOTIFY,notification,88,0,0)==0,"wrong record ignored");
    put(notification+12,202);
    check(invoke(1,PC_MODULE_WRITER_NOTIFY,notification,88,0,0)==1,"remaining media matches");
    check(view().saved==0,"native receipt alone does not complete save");
    check(complete(a,WF_REFERENCE_RETAINED,0)==1,"separate virtual terminal save receipt");
    a=next();check(a.kind==WF_RELEASE&&complete(a,0,0)==1,"separate virtual release");
    a=next();check(a.kind==WF_RESTORE_POLICY&&complete(a,a.value,a.auxiliary)==1,"restore");
    a=next();check(a.kind==WF_REFRESH_BASELINE&&complete(a,a.auxiliary+2,0)==1,"refresh baseline");
    struct pc_session_view v=view();check(!v.active&&!v.held&&v.saved==1,"integrated virtual save resolved");
    puts("MODULE_WRITER_PASS exact_RAW_binding=1 early_receipt=1 wrong_key_refused=1 bare_success_refused=1");
    fflush(stdout);
}
int main(void) {
    const char *path="/simulation/a7c2-precapture.so";
    void *h=dlopen(path,RTLD_NOW|RTLD_LOCAL);check(h!=0,"dlopen");
    invoke=(call_t)dlsym(h,"precapture_module_call");check(invoke!=0,"entry export");
    Dl_info info;check(dladdr((void *)invoke,&info)!=0,"dladdr");
    unsigned char *owned=(unsigned char *)info.dli_fbase+MODULE_STATE_RVA;
    for(unsigned i=0;i<MODULE_STATE_BYTES;i++)check(owned[i]==0,"loader BSS zero initialization");
    struct pc_session_view v;
    check(invoke(2,PC_MODULE_VIEW,0,0,&v,sizeof(v))==-95,"wrong ABI");
    check(invoke(1,PC_MODULE_VIEW,0,0,&v,sizeof(v))==-22,"not initialized");
    struct pc_module_begin b={7,0,8,1,9,20,0,0};
    check(invoke(1,PC_MODULE_BEGIN,&b,sizeof(b)-1,0,0)==-22,"input extent");
    check(invoke(1,PC_MODULE_BEGIN,&b,sizeof(b),0,0)==1,"fresh initialize");
    v=view();check(v.status==PC_SESSION_OFF&&v.duration_ms==500&&v.trigger==3,"default OFF");
    check(invoke(1,PC_MODULE_VIEW,0,0,owned,sizeof(v))==-22,"owned lock/state alias");
    struct pc_module_native_menu_event m={0x6c,0,{0xf4,1,3,2,6,5,0,0}};
    m.command=0x6d;
    check(invoke(1,PC_MODULE_NATIVE_MENU_EVENT,&m,sizeof(m),0,0)==-95,"unrelated event refused");
    m.command=0x6c;m.reserved=1;
    check(invoke(1,PC_MODULE_NATIVE_MENU_EVENT,&m,sizeof(m),0,0)==-22,"event reserved field refused");
    m.reserved=0;
    check(invoke(1,PC_MODULE_NATIVE_MENU_EVENT,&m,sizeof(m)-1,0,0)==-22,"event extent refused");
    check(native_menu(m.payload)==1,"native callback menu enable");
    pthread_t threads[4];
    for(unsigned i=0;i<4;i++)check(pthread_create(&threads[i],0,reader,0)==0,"start reader");
    for(unsigned i=0;i<4;i++)check(pthread_join(threads[i],0)==0,"join reader");
    pid_t child=fork();check(child>=0,"fork isolated virtual writer case");
    if(!child){writer_case();_exit(0);}
    int status;check(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0,"writer child completed");
    child=fork();check(child>=0,"fork isolated virtual cancel case");
    if(!child){cancel_case();_exit(0);}
    check(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0,"cancel child completed");
    void (*menu_cases[])(unsigned char *)={menu_queue_case,concurrent_menu_case,menu_overflow_case};
    for(unsigned i=0;i<3;i++) {
        child=fork();check(child>=0,"fork isolated menu journal case");
        if(!child){menu_cases[i](owned);_exit(0);}
        check(waitpid(child,&status,0)==child&&WIFEXITED(status)&&WEXITSTATUS(status)==0,"menu journal child completed");
    }
    check(dlclose(h)==0,"close first loader reference");
    void *again=dlopen(path,RTLD_NOW|RTLD_LOCAL);check(again!=0,"reopen");
    check((call_t)dlsym(again,"precapture_module_call")==invoke,"NODELETE code identity");
    v=view();check(v.status==PC_SESSION_READY&&v.requested_on==1,"state survives dlclose/reopen");
    check(invoke(1,PC_MODULE_BEGIN,&b,sizeof(b),0,0)==-16,"no active state reset");
    struct pc_session_native_buttons buttons={1,0,0,0,0};
    check(invoke(1,PC_MODULE_BUTTONS,&buttons,sizeof(buttons),0,0)==1,"half press");
    struct wf_action a;
    check(invoke(1,PC_MODULE_NEXT,0,0,&a,sizeof(a))==1&&a.kind==WF_SET_POLICY,"first action");
    struct wf_completion c={a.kind,a.generation,a.ticket,WF_UNKNOWN,a.lease,0,0,0};
    check(invoke(1,PC_MODULE_COMPLETE,&c,sizeof(c),0,0)==-5,"unknown retains state");
    unsigned char frozen[960];memcpy(frozen,owned+8,sizeof(frozen));
    check(dlclose(again)==0,"close unknown session reference");
    again=dlopen(path,RTLD_NOW|RTLD_LOCAL);check(again!=0,"reopen unknown");
    check((call_t)dlsym(again,"precapture_module_call")==invoke,"unknown code retained");
    v=view();check(v.status==PC_SESSION_FAULT&&v.active==1,"unknown state retained");
    check(invoke(1,PC_MODULE_BEGIN,&b,sizeof(b),0,0)==-16,"unknown reset refused");
    check(memcmp(frozen,owned+8,sizeof(frozen))==0,"unknown state bytes unchanged");
    printf("MODULE_LOADER_PASS own_BSS=%u default_OFF=1 readers=20000 NODELETE=1 unknown_retained=1\n",MODULE_STATE_BYTES);
    printf("MODULE_LOADER_SCOPE synthetic_baseline_no_camera_IO_no_RAW_no_native_hooks\n");
    fflush(stdout);return 0;
}
