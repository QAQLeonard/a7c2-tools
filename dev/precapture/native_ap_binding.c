/* Native AP-process companion. Uses the existing project's NOLOAD,owner,
 * permanent-module and original-forwarding strategy;does not alter its branch.
 * Only an aligned function-pointer slot changes. No live instruction write.
 */
#define _GNU_SOURCE
#include "native_ap_binding.h"
#include "precapture_module.h"
#include "native_pipeline_driver.h"
#include "native_record_owner.h"
#include "ap_mr_packet.h"
#include "pc_binding_profile.private.h"
#include <dlfcn.h>
#include <elf.h>
#include <fcntl.h>
#include <link.h>
#include <pthread.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <unistd.h>
#include <time.h>

typedef void (*event_fn)(void *);
typedef int (*core_fn)(u32,u32,const void *,u32,void *,u32);
enum {BAD=-2001,STATE=-2002,PROFILE=-2003,OWNER=-2004,FILE_ERROR=-2005,
      LOAD_ERROR=-2006,SYMBOL_ERROR=-2007,CORE_ERROR=-2008,CONFLICT=-2009,UNCERTAIN=-2010};
static pthread_mutex_t mutex=PTHREAD_MUTEX_INITIALIZER;
static struct {
    struct pc_binding_report report;
    void *core,*mpr,*ap;
    int core_fd;
    event_fn *slot,expected,installed;
    core_fn invoke;
    uintptr_t ap_base;
    wf_tick sender,get_switch,set_switch;
    wf_tick *menu_slot,menu_installed;
    unsigned menu_rx;
    wf_tick *record_slot,record_original;
    wf_tick *mr_slot;
    unsigned trace_gate;
    event_fn core_finish;
    struct pc_trace trace;
    u32 lifetime_context,lifetime_cursor,lifetime_ticks;
    u32 lifetime_summary_next;
    u8 lifetime_request[20],lifetime_reply[72];
    struct pc_menu_entry_report my_menu;
    struct pc_menu_entry_api my_api;
    wf_tick my_proxy;
    void *my_ap;
    wf_tick my_time,my_trigger;
    char path[512];
} state;
#if PC_BIND_NATIVE_TIMESHIFT_RECEIVE
extern int precapture_ap_timeshift_install(uintptr_t);
/* Same permission lookup as the established native menu companion. */
int precapture_ap_page_permissions(uintptr_t page){
    FILE *f=fopen("/proc/self/maps","r");if(!f)return -1;
    char line[512],permissions[5];unsigned long low,high;int result=-1;
    while(fgets(line,sizeof(line),f))if(sscanf(line,"%lx-%lx %4s",&low,&high,permissions)==3&&
        page>=low&&page+4096<=high){
        result=(permissions[0]=='r'?PROT_READ:0)|(permissions[1]=='w'?PROT_WRITE:0)|
            (permissions[2]=='x'?PROT_EXEC:0);break;
    }
    fclose(f);return result;
}
#endif
static u32 life_word(const u8 *p){u32 v;memcpy(&v,p,4);return v;}
static void life_put(u8 *p,u32 v){memcpy(p,&v,4);}
static int lifetime_exchange(u32 command,u32 argument) {
    if(state.lifetime_context==0xffffffffu)return UNCERTAIN;
    u32 context=++state.lifetime_context;
    u8 *p=state.lifetime_request,*r=state.lifetime_reply;
    memset(p,0,20);memset(r,0,72);p[0]=5;p[2]=0x72;p[3]=0x41;
    life_put(p+4,context);life_put(p+8,command);
    life_put(p+12,(u32)state.report.nonce);life_put(p+16,argument);
    void (*sender)(u32,const void *,wf_tick,unsigned short,void *,wf_tick)=(void *)(uintptr_t)state.sender;
    sender(PC_NATIVE_S1_ROUTE,p,20,0x4172,r,72);
    if(life_word(r)!=0x41720001||life_word(r+4)!=context||life_word(r+8)!=PC_CP_LIFETIME_REPLY||
       life_word(r+12)!=(u32)state.report.nonce||life_word(r+16)!=PC_NATIVE_SOURCE_TAG||
       life_word(r+20)>PC_CP_LIFETIME_CAPACITY||life_word(r+28)!=argument)return UNCERTAIN;
    if(life_word(r+24)==0x80000010u)return -16;
    if(life_word(r+24))return UNCERTAIN;
    return 1;
}
static int lifetime_query(void){
    u32 arg=state.lifetime_summary_next||state.report.phase==PC_BIND_CONFIRMING?0xffffffffu:state.lifetime_cursor;
    int result=lifetime_exchange(PC_CP_LIFETIME_QUERY,arg);if(result!=1)return result;
    u8 *r=state.lifetime_reply;u32 count=life_word(r+20);
    if(arg==0xffffffffu){
        if(life_word(r+48)!=PC_CP_LIFETIME_SUMMARY||life_word(r+44)!=count||life_word(r+52)>count)return UNCERTAIN;
        pthread_mutex_lock(&mutex);
        state.trace.cp_total=life_word(r+32);state.trace.cp_discarded=life_word(r+36);
        state.trace.cp_end_serial=life_word(r+40);state.trace.cp_unresolved=life_word(r+52);
        struct pc_trace_view trace;struct pc_trace_record records[PC_TRACE_CAPACITY];
        int snapshot=pc_trace_snapshot(&state.trace,&trace,records,PC_TRACE_CAPACITY);
        pthread_mutex_unlock(&mutex);
        struct pc_native_view control;
        if(snapshot==1&&trace.terminal&&state.invoke(1,PC_MODULE_NATIVE_VIEW,0,0,&control,sizeof(control))==1&&control.phase==PC_NATIVE_DRAINING){
            struct pc_native_terminal proof={state.report.nonce,control.generation,PC_NATIVE_SOURCE_TAG,
                trace.cp_total,trace.cp_end_serial,trace.cp_unresolved,trace.record_count-trace.completed};
            int accepted=state.invoke(1,PC_MODULE_NATIVE_TERMINAL,&proof,sizeof(proof),0,0);
            if(accepted!=1&&accepted!=-16)return UNCERTAIN;
        }
        state.lifetime_summary_next=count?0:1;return 1;
    }
    state.lifetime_summary_next=1;
    if(arg<count){
        struct pc_cp_lifetime_record row;memcpy(&row,r+32,sizeof(row));
        pthread_mutex_lock(&mutex);int observed=pc_trace_lifetime(&state.trace,&row);pthread_mutex_unlock(&mutex);
        if(observed<0)return UNCERTAIN;
        pthread_mutex_lock(&mutex);
        int drained=__atomic_load_n(&state.trace.enqueue,__ATOMIC_ACQUIRE)==__atomic_load_n(&state.trace.dequeue,__ATOMIC_ACQUIRE);
        pthread_mutex_unlock(&mutex);
        if(observed==1&&row.phase==3&&drained){
            int ack=lifetime_exchange(PC_CP_LIFETIME_ACK,row.serial);
            if(ack==-16)return 1; /* Explicit BUSY means no metadata erase. */
            if(ack!=1||memcmp(state.lifetime_reply+32,&row,sizeof(row)))return UNCERTAIN;
            count=life_word(state.lifetime_reply+20);
            pthread_mutex_lock(&mutex);int accepted=pc_trace_acknowledge(&state.trace,row.serial);pthread_mutex_unlock(&mutex);
            if(accepted!=1)return UNCERTAIN;
        }
    }
    state.lifetime_cursor=state.lifetime_cursor+1<count?state.lifetime_cursor+1:0;
    return 1;
}
static void finish_observe(void *payload) {
    u32 ticket=0;
    int r=__atomic_load_n(&state.trace_gate,__ATOMIC_ACQUIRE)?
        pc_trace_finish_reserve(&state.trace,payload,&ticket):-16;
    state.core_finish(payload);
    if(r==1)pc_trace_publish(&state.trace,ticket);
}
static int record_observe(const u8 *request,u8 *output,int (*original)(const u8 *,u8 *)) {
    /* Passive AP call bridge. Never initializes output,changes request,
     * blocks the original on logging,or invokes a second RecordStill. */
    u32 phase=PC_NATIVE_UNCERTAIN;
    int known=state.invoke(1,PC_MODULE_NATIVE_PHASE_FAST,0,0,&phase,sizeof(phase));
    if(known==1&&(wf_tick)(uintptr_t)original==state.record_original&&
       (phase==PC_NATIVE_OFF||phase==PC_NATIVE_PREPARED||phase==PC_NATIVE_FRESH))
        return original(request,output); /* Ordinary OFF-state capture stays outside the pre-capture ledger. */
    u32 ticket=0;int r=pc_trace_record_reserve(&state.trace,request,&ticket);
    if((wf_tick)(uintptr_t)original!=state.record_original||r!=1) {
        u32 zero=0;__atomic_compare_exchange_n(&state.trace.fault,&zero,11,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE);
    }
    int status=original(request,output);
    if(r==1&&pc_trace_record_return(&state.trace,ticket,status,output)!=1) {
        u32 zero=0;__atomic_compare_exchange_n(&state.trace.fault,&zero,11,0,__ATOMIC_ACQ_REL,__ATOMIC_ACQUIRE);
    }
    return status;
}

static int path_valid(const char *p) {
    if(!p||p[0]!='/')return 0;
    size_t n=strnlen(p,512);if(!n||n==512||p[n-1]=='/')return 0;
    const char *part=p+1;
    for(const char *s=part;;s++) {
        if(*s&&(unsigned char)*s<32)return 0;
        if(*s&&*s!='/')continue;
        size_t length=(size_t)(s-part);
        if(!length||(length==1&&part[0]=='.')||(length==2&&part[0]=='.'&&part[1]=='.'))return 0;
        if(!*s)return 1;part=s+1;
    }
}
static int range(const struct dl_phdr_info *p,uintptr_t rva,size_t n,unsigned flags) {
    if(rva+n<rva)return 0;
    for(unsigned i=0;i<p->dlpi_phnum;i++) {
        const ElfW(Phdr) *s=&p->dlpi_phdr[i];
        if(s->p_type==PT_LOAD&&(s->p_flags&flags)==flags&&rva>=s->p_vaddr&&
            rva+n<=s->p_vaddr+s->p_memsz)return 1;
    }
    return 0;
}
struct ap_search {uintptr_t base;const char *name;unsigned matches,menu_only;};
static int find_ap(struct dl_phdr_info *p,size_t bytes,void *opaque) {
    (void)bytes;struct ap_search *s=opaque;
    if(!range(p,PC_AP_FINISH_RVA,sizeof(pc_ap_finish_words),PF_R|PF_X))return 0;
    const void *code=(void *)((uintptr_t)p->dlpi_addr+PC_AP_FINISH_RVA);
    if(memcmp(code,pc_ap_finish_words,sizeof(pc_ap_finish_words)))return 0;
    if(PC_AP_MR_SLOT_RVA&&!range(p,PC_AP_MR_SLOT_RVA,8,PF_R|PF_X))return 0;
    if(!s->menu_only&&PC_AP_MENU_SLOT_RVA) {
        if(!range(p,PC_AP_MENU_SLOT_RVA,8,PF_R|PF_X)||!range(p,PC_AP_MENU_CALL_RVA,4,PF_R|PF_X)||
           !range(p,PC_AP_SENDER_RVA,sizeof(pc_ap_sender_words),PF_R|PF_X)||
           !range(p,PC_AP_GET_SWITCH_RVA,sizeof(pc_ap_get_switch_words),PF_R|PF_X)||
           !range(p,PC_AP_SET_SWITCH_RVA,sizeof(pc_ap_set_switch_words),PF_R|PF_X))return 0;
        uintptr_t base=(uintptr_t)p->dlpi_addr;
        if(*(const uint32_t *)(base+PC_AP_MENU_CALL_RVA)!=PC_AP_MENU_CALL_WORD||
           memcmp((void *)(base+PC_AP_SENDER_RVA),pc_ap_sender_words,sizeof(pc_ap_sender_words))||
           memcmp((void *)(base+PC_AP_GET_SWITCH_RVA),pc_ap_get_switch_words,sizeof(pc_ap_get_switch_words))||
           memcmp((void *)(base+PC_AP_SET_SWITCH_RVA),pc_ap_set_switch_words,sizeof(pc_ap_set_switch_words)))return 0;
    }
    if(!s->menu_only&&PC_AP_RECORD_SLOT_RVA) {
        if(!range(p,PC_AP_RECORD_SLOT_RVA,8,PF_R|PF_X)||
           !range(p,PC_AP_RECORD_CALL_RVA,4,PF_R|PF_X)||
           !range(p,PC_AP_RECORD_ORIGINAL_RVA,16,PF_R|PF_X)||
           !range(p,PC_AP_RECORD_GOT_RVA,8,PF_R)||!range(p,PC_AP_RECORD_LAZY_RVA,32,PF_R|PF_X)||
           memcmp((void *)((uintptr_t)p->dlpi_addr+PC_AP_RECORD_LAZY_RVA),pc_ap_record_lazy_words,32)||
           *(const u32 *)((uintptr_t)p->dlpi_addr+PC_AP_RECORD_CALL_RVA)!=PC_AP_RECORD_CALL_WORD||
           memcmp((void *)((uintptr_t)p->dlpi_addr+PC_AP_RECORD_ORIGINAL_RVA),pc_ap_record_plt_words,16))return 0;
    }
    if(!s->menu_only&&PC_AP_MENU_BRIDGE_RVA&&(!range(p,PC_AP_MENU_BRIDGE_RVA,52,PF_R|PF_X)||
       memcmp((void *)((uintptr_t)p->dlpi_addr+PC_AP_MENU_BRIDGE_RVA),pc_ap_menu_bridge_words,52)))return 0;
    if(!s->menu_only&&PC_AP_RECORD_BRIDGE_RVA&&(!range(p,PC_AP_RECORD_BRIDGE_RVA,52,PF_R|PF_X)||
       memcmp((void *)((uintptr_t)p->dlpi_addr+PC_AP_RECORD_BRIDGE_RVA),pc_ap_record_bridge_words,52)))return 0;
    const uintptr_t addresses[]={PC_AP_MYMENU_GET_RVA,PC_AP_MYMENU_SET_RVA,PC_AP_MYMENU_MAP_RVA,PC_AP_GET_TIME_RVA,PC_AP_GET_TRIGGER_RVA};
    const u32 *prefixes[]={pc_ap_mymenu_get_words,pc_ap_mymenu_set_words,pc_ap_mymenu_map_words,pc_ap_get_time_words,pc_ap_get_trigger_words};
    const unsigned lengths[]={64,176,64,64,64};
    for(unsigned i=0;i<5;i++)if(!range(p,addresses[i],lengths[i],PF_R|PF_X)||
        memcmp((void *)((uintptr_t)p->dlpi_addr+addresses[i]),prefixes[i],lengths[i]))return 0;
    s->base=(uintptr_t)p->dlpi_addr;s->name=p->dlpi_name;s->matches++;return 0;
}
static int symbol_owner(void *module,void *symbol) {
    struct link_map *map=0;Dl_info info;
    return symbol&&!dlinfo(module,RTLD_DI_LINKMAP,&map)&&map&&dladdr(symbol,&info)&&
        (uintptr_t)info.dli_fbase==(uintptr_t)map->l_addr;
}
static int nodelete(void *module) {
    struct link_map *map=0;if(dlinfo(module,RTLD_DI_LINKMAP,&map)||!map)return 0;
    for(unsigned i=0;i<256&&map->l_ld[i].d_tag!=DT_NULL;i++)
        if(map->l_ld[i].d_tag==DT_FLAGS_1)return !!(map->l_ld[i].d_un.d_val&DF_1_NODELETE);
    return 0;
}
static int open_core_file(const char *path) {
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);if(fd<0)return -1;
    struct stat st;
    if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_nlink!=1||st.st_size!=PC_CORE_BYTES) {
        close(fd);return -1;
    }
    return fd;
}
static int attach_slot(const char *path,uint64_t nonce,event_fn *slot,event_fn original) {
    if(!slot||((uintptr_t)slot&7)||!original)return BAD;
    if(__atomic_load_n(slot,__ATOMIC_ACQUIRE)!=original)return CONFLICT;
    int fd=open_core_file(path);if(fd<0)return FILE_ERROR;
    char fdpath[64];snprintf(fdpath,sizeof(fdpath),"/proc/self/fd/%d",fd);
    /* Keep the open descriptor for this permanent module. Closing it can
     * reuse its proc-fd pathname for another DSO while ld.so retains the old
     * name. The descriptor and mapping intentionally last until AP exit. */
    state.core_fd=fd;
    state.core=dlopen(fdpath,RTLD_NOW|RTLD_LOCAL);
    if(!state.core)return LOAD_ERROR;
    void *entry=dlsym(state.core,"precapture_module_call");
    if(!entry||!symbol_owner(state.core,entry)||!nodelete(state.core))return SYMBOL_ERROR;
    memcpy(&state.invoke,&entry,sizeof(entry));
    struct pc_module_finish_binding binding={(uintptr_t)original,nonce,PC_FINISH_SOURCE_TAG,0};
    if(state.invoke(PC_MODULE_ABI,PC_MODULE_FINISH_BIND,&binding,sizeof(binding),0,0)!=1)return CORE_ERROR;
    struct pc_module_menu_callback callback;
    if(state.invoke(PC_MODULE_ABI,PC_MODULE_FINISH_CALLBACK,0,0,&callback,sizeof(callback))!=1||
        callback.abi!=1||callback.reserved||!symbol_owner(state.core,(void *)(uintptr_t)callback.code))return CORE_ERROR;
    if(pc_trace_begin(&state.trace,nonce)!=1)return CORE_ERROR;
    state.core_finish=(event_fn)(uintptr_t)callback.code;
    event_fn installed=finish_observe;
    state.slot=slot;state.expected=original;state.installed=installed;
    event_fn expected=original;
    if(!__atomic_compare_exchange_n(slot,&expected,installed,0,__ATOMIC_SEQ_CST,__ATOMIC_ACQUIRE))return CONFLICT;
    return 0;
}
static int start(const char *path,uint64_t nonce,event_fn *test_slot,event_fn test_original,struct pc_binding_report *out) {
    if(!out||!path_valid(path)||!nonce)return BAD;
    pthread_mutex_lock(&mutex);
    int status=0;
    if(state.report.phase) {
        status=state.report.phase!=PC_BIND_REVIEW&&state.report.phase!=PC_BIND_ATTACHING&&state.report.finish_hooked&&state.report.nonce==nonce&&!strcmp(state.path,path)&&
            __atomic_load_n(state.slot,__ATOMIC_ACQUIRE)==state.installed?1:STATE;
        *out=state.report;out->status=status;pthread_mutex_unlock(&mutex);return status;
    }
    state.report.abi=2;state.report.nonce=nonce;state.report.old_switch=state.report.current_switch=0xffffffffu;strcpy(state.path,path);
    state.report.phase=PC_BIND_ATTACHING;
    /* Never take the dynamic loader lock while holding our report mutex.
     * A service constructor may hold the loader lock and query this report. */
    pthread_mutex_unlock(&mutex);
    event_fn *slot=test_slot;event_fn original=test_original;
    if(!slot) {
        struct ap_search ap={0};dl_iterate_phdr(find_ap,&ap);
        if(ap.matches!=1)status=PROFILE;
        if(!status) {
            state.ap_base=ap.base;
            if(PC_AP_MENU_SLOT_RVA) {
                state.menu_slot=(void *)(ap.base+PC_AP_MENU_SLOT_RVA);state.menu_rx=1;
                state.sender=ap.base+PC_AP_SENDER_RVA;
                state.get_switch=ap.base+PC_AP_GET_SWITCH_RVA;
                state.set_switch=ap.base+PC_AP_SET_SWITCH_RVA;
            }
            if(PC_AP_RECORD_SLOT_RVA) {
                state.record_slot=(void *)(ap.base+PC_AP_RECORD_SLOT_RVA);
                state.record_original=ap.base+PC_AP_RECORD_ORIGINAL_RVA;
            }
            if(PC_AP_MR_SLOT_RVA)state.mr_slot=(void *)(ap.base+PC_AP_MR_SLOT_RVA);
            state.ap=dlopen(ap.name&&*ap.name?ap.name:NULL,RTLD_NOW|RTLD_NOLOAD);
            if(!state.ap&&(!ap.name||!*ap.name))state.ap=dlopen(NULL,RTLD_NOW);
            if(!state.ap)status=OWNER;
        }
        if(!status) {
            state.mpr=dlopen("libmpr.so",RTLD_NOW|RTLD_NOLOAD|RTLD_LOCAL);
            if(!state.mpr)status=LOAD_ERROR;
        }
        if(!status) {
            void *symbol=dlsym(state.mpr,"_ZN3mpr28gp_evtStillWriteFinishedFuncE");
            if(!symbol_owner(state.mpr,symbol))status=OWNER;
            else {slot=symbol;original=(event_fn)(ap.base+PC_AP_FINISH_RVA);}
            if(!status&&state.record_slot) {
                void *record=dlsym(state.mpr,"_ZN3mpr11RecordStillERKNS_18recordStillInParamEPNS_19recordStillOutParamE");
                uintptr_t actual=(uintptr_t)__atomic_load_n((void **)(ap.base+PC_AP_RECORD_GOT_RVA),__ATOMIC_ACQUIRE);
                if(!symbol_owner(state.mpr,record)||!pc_record_target_valid(actual,(uintptr_t)record,
                    ap.base+PC_AP_RECORD_LAZY_RVA,(void *)(ap.base+PC_AP_RECORD_LAZY_RVA),pc_ap_record_lazy_words))status=OWNER;
            }
        }
    }
    if(!status)status=attach_slot(path,nonce,slot,original);
    pthread_mutex_lock(&mutex);
    if(!status)state.report.finish_hooked=1;
    state.report.status=status;state.report.phase=status?PC_BIND_REVIEW:PC_BIND_BOUND;
    /* Every acquired handle remains retained,including failures. No callback
     * can outlive its core/original image;never hot-replace or auto-rollback.
     */
    *out=state.report;pthread_mutex_unlock(&mutex);return status;
}
int precapture_binding_attach(const char *p,uint64_t nonce,struct pc_binding_report *out) {
    return start(p,nonce,0,0,out);
}
#ifdef PC_BIND_AUTOSTART
/* Wait for the ORIGINAL AP/MPR registration, not just a loaded library.
 * No configuration or callback write occurs during this readiness probe. */
int precapture_binding_boot_ready(void){
    struct ap_search ap={0};dl_iterate_phdr(find_ap,&ap);
    if(!ap.matches)return 0;
    if(ap.matches!=1)return PROFILE;
    void *mpr=dlopen("libmpr.so",RTLD_NOW|RTLD_NOLOAD|RTLD_LOCAL);
    if(!mpr)return 0;
    event_fn *slot=dlsym(mpr,"_ZN3mpr28gp_evtStillWriteFinishedFuncE");
    uintptr_t value=slot?(uintptr_t)__atomic_load_n(slot,__ATOMIC_ACQUIRE):0;
    dlclose(mpr);
    return value==ap.base+PC_AP_FINISH_RVA?1:0;
}
/* PREPARE records the original setting before temporarily synchronizing OFF.
 * Reapply an existing ON preference via the SAME native menu/control path.
 * Restored RAM never calls this constructor again or resets retained state. */
int precapture_binding_boot_preferences(void){
    static const u32 times[]={5,10,20,30,40,50,60,70,80,90,100,200,300,400,500,600,700,800,900,1000};
    if(state.report.old_switch==1)return 0;
    u32 (*time_get)(void)=(void*)(state.ap_base+PC_AP_GET_TIME_RVA);
    u32 (*trigger_get)(void)=(void*)(state.ap_base+PC_AP_GET_TRIGGER_RVA);
    u32 t=time_get(),trigger=trigger_get();
    if(t>=20||trigger>=3)return PROFILE;
    struct pc_module_native_menu_event event={0x6c,0,{0}};
    u32 ms=times[t];event.payload[0]=ms;event.payload[1]=ms>>8;
    event.payload[2]=trigger?trigger:3;
    int status=state.invoke(1,PC_MODULE_NATIVE_MENU_EVENT,&event,sizeof(event),0,0);
    if(status<0)return status;
    void (*set)(u32)=(void*)(uintptr_t)state.set_switch;set(state.report.old_switch);
    return 0;
}
#endif
uint64_t precapture_binding_profile(void){return PC_BIND_PROFILE_TOKEN;}
int precapture_binding_query(struct pc_binding_report *out) {
    if(!out)return BAD;
    pthread_mutex_lock(&mutex);
    /* Passive trace faults remain visible through precapture_binding_trace.
     * They do not invalidate the installed functional menu callback. */
    if(state.report.finish_hooked&&__atomic_load_n(state.slot,__ATOMIC_ACQUIRE)!=state.installed) {
        state.report.phase=PC_BIND_REVIEW;state.report.status=CONFLICT;
    }
    if(state.report.menu_published&&__atomic_load_n(state.menu_slot,__ATOMIC_ACQUIRE)!=state.menu_installed) {
        state.report.phase=PC_BIND_REVIEW;state.report.status=CONFLICT;
    }
    if(__atomic_load_n(&state.trace_gate,__ATOMIC_ACQUIRE)&&state.record_slot&&
       __atomic_load_n(state.record_slot,__ATOMIC_ACQUIRE)!=(wf_tick)(uintptr_t)record_observe) {
        state.report.phase=PC_BIND_REVIEW;state.report.status=CONFLICT;
    }
    *out=state.report;pthread_mutex_unlock(&mutex);return 0;
}
int precapture_binding_trace(struct pc_trace_view *v,struct pc_trace_record *records,uint32_t capacity) {
    pthread_mutex_lock(&mutex);
    int r=pc_trace_snapshot(&state.trace,v,records,capacity);
    pthread_mutex_unlock(&mutex);return r;
}
static void *menu_worker(void *argument){
    unsigned operation=(unsigned)(uintptr_t)argument;
    pthread_mutex_lock(&mutex);struct pc_menu_entry_report local=state.my_menu;pthread_mutex_unlock(&mutex);
    struct ap_search ap={0};struct pc_menu_entry_api api={0};int result=PROFILE;
    wf_tick get_switch=0,get_time=0,get_trigger=0;
#ifdef PC_BIND_TEST_PORTS
    if(state.my_api.get){api=state.my_api;get_switch=state.get_switch;get_time=state.my_time;get_trigger=state.my_trigger;}
#endif
    if(!api.get){ap.menu_only=1;dl_iterate_phdr(find_ap,&ap);}
    if(!api.get&&ap.matches==1){
        void *pin=dlopen(ap.name&&*ap.name?ap.name:NULL,RTLD_NOW|RTLD_NOLOAD);
        if(!pin&&(!ap.name||!*ap.name))pin=dlopen(NULL,RTLD_NOW);
        if(pin){
            state.my_ap=pin;
            api=(struct pc_menu_entry_api){(void *)(ap.base+PC_AP_MYMENU_GET_RVA),(void *)(ap.base+PC_AP_MYMENU_SET_RVA),
                (void *)(ap.base+PC_AP_MYMENU_MAP_RVA),&state.my_proxy};
            get_switch=ap.base+PC_AP_GET_SWITCH_RVA;get_time=ap.base+PC_AP_GET_TIME_RVA;get_trigger=ap.base+PC_AP_GET_TRIGGER_RVA;
        }
    }
    if(api.get){
        if(operation==0)result=pc_menu_snapshot(&local,&api,local.nonce);
        else {
                struct pc_native_view view;
                if(!state.invoke||state.invoke(1,PC_MODULE_NATIVE_VIEW,0,0,&view,sizeof(view))!=1||
                    view.phase!=PC_NATIVE_OFF||view.stage||view.error)result=STATE;
                else if(operation==2)result=pc_menu_restore(&local,&api,local.nonce);
                else {
                    u32 (*sw_fn)(void)=(void *)(uintptr_t)get_switch;
                    u32 (*time_fn)(void)=(void *)(uintptr_t)get_time;
                    u32 (*trigger_fn)(void)=(void *)(uintptr_t)get_trigger;
                    u32 sw=sw_fn(),time=time_fn(),trigger=trigger_fn();
                    if(sw!=1||time>=20||trigger>=3)result=PROFILE;
                    else {u32 ids[]={PC_MENU_SWITCH_INDEX,PC_MENU_TIME_INDEX,PC_MENU_TRIGGER_INDEX};
                        result=pc_menu_install(&local,&api,ids,local.nonce);}
                }
        }
    }
    pthread_mutex_lock(&mutex);
    if(result!=1){local.phase=PC_MENU_REVIEW;local.status=result;}
    state.my_menu=local;pthread_mutex_unlock(&mutex);return NULL;
}
int precapture_binding_menu(uint64_t nonce,uint32_t operation,struct pc_menu_entry_report *out){
    if(!out||!nonce||operation>3)return BAD;
    pthread_mutex_lock(&mutex);
    if(operation==3){
        int r=state.my_menu.nonce==nonce?0:STATE;*out=state.my_menu;pthread_mutex_unlock(&mutex);return r;
    }
    int status=0;
    if(state.my_menu.phase==PC_MENU_READING||state.my_menu.phase==PC_MENU_ADDING||state.my_menu.phase==PC_MENU_REMOVING)status=STATE;
    else if(operation==0&&state.my_menu.phase!=PC_MENU_IDLE)status=STATE;
    else if(operation==1&&(state.report.phase!=PC_BIND_ARMED||state.report.nonce!=nonce||
        (state.my_menu.phase!=PC_MENU_IDLE&&state.my_menu.phase!=PC_MENU_SNAPSHOT)))status=STATE;
    else if(operation==2&&(state.report.phase!=PC_BIND_ARMED||state.report.nonce!=nonce||state.my_menu.phase!=PC_MENU_INSTALLED))status=STATE;
    if(status){*out=state.my_menu;pthread_mutex_unlock(&mutex);return status;}
    state.my_menu.abi=1;state.my_menu.nonce=nonce;state.my_menu.operation=operation;
    state.my_menu.phase=operation==0?PC_MENU_READING:operation==1?PC_MENU_ADDING:PC_MENU_REMOVING;
    pthread_mutex_unlock(&mutex);
    pthread_t thread;int created=pthread_create(&thread,0,menu_worker,(void *)(uintptr_t)operation);
    int detached=created?0:pthread_detach(thread);
    pthread_mutex_lock(&mutex);
    if(created||detached){state.my_menu.phase=PC_MENU_REVIEW;state.my_menu.status=status=UNCERTAIN;}
    *out=state.my_menu;pthread_mutex_unlock(&mutex);return status;
}
static int publish_pointer(wf_tick *slot,wf_tick code,unsigned rx) {
    long page_bytes=sysconf(_SC_PAGESIZE);
    if(!slot||page_bytes<=0||(page_bytes&(page_bytes-1))||((uintptr_t)slot&7))return PROFILE;
    uintptr_t page=(uintptr_t)slot&~((uintptr_t)page_bytes-1u);
    if(rx&&mprotect((void *)page,(size_t)page_bytes,PROT_READ|PROT_WRITE|PROT_EXEC))return OWNER;
    wf_tick expected=0;
    int changed=__atomic_compare_exchange_n(slot,&expected,code,0,__ATOMIC_SEQ_CST,__ATOMIC_ACQUIRE);
    if(rx&&mprotect((void *)page,(size_t)page_bytes,PROT_READ|PROT_EXEC))return UNCERTAIN;
    return changed?0:CONFLICT;
}
static int publish_menu(wf_tick code) {
    long page_bytes=sysconf(_SC_PAGESIZE);
    if(page_bytes<=0||(page_bytes&(page_bytes-1))||((uintptr_t)state.menu_slot&7))return PROFILE;
    uintptr_t page=(uintptr_t)state.menu_slot&~((uintptr_t)page_bytes-1u);
    if(state.menu_rx&&mprotect((void *)page,(size_t)page_bytes,PROT_READ|PROT_WRITE|PROT_EXEC))return OWNER;
    wf_tick expected=0;
    int changed=__atomic_compare_exchange_n(state.menu_slot,&expected,code,0,__ATOMIC_SEQ_CST,__ATOMIC_ACQUIRE);
    if(changed){state.menu_installed=code;state.report.menu_published=1;}
    if(state.menu_rx&&mprotect((void *)page,(size_t)page_bytes,PROT_READ|PROT_EXEC))return UNCERTAIN;
    return changed?0:CONFLICT;
}
static void *control_worker(void *argument) {
    uintptr_t operation=(uintptr_t)argument;int result;
    if(operation==PC_MODULE_NATIVE_PREPARE) {
        uint32_t (*get)(void)=(void *)(uintptr_t)state.get_switch;
        void (*set)(uint32_t)=(void *)(uintptr_t)state.set_switch;
        uint32_t old=get();
        pthread_mutex_lock(&mutex);state.report.old_switch=old;pthread_mutex_unlock(&mutex);
        if(old>1)result=PROFILE;
        else {
            if(!old)set(1);
            uint32_t now=get();
            pthread_mutex_lock(&mutex);state.report.current_switch=now;pthread_mutex_unlock(&mutex);
            struct pc_native_binding config={state.sender,state.report.nonce,PC_NATIVE_SOURCE_TAG,0};
            result=now==1?state.invoke(1,PC_MODULE_NATIVE_PREPARE,&config,sizeof(config),0,0):PROFILE;
        }
    } else {
        wf_tick nonce=state.report.nonce;
        result=state.invoke(1,PC_MODULE_NATIVE_CONFIRM,&nonce,sizeof(nonce),0,0);
    }
    /* dlinfo/dladdr and core calls stay outside the report mutex. */
    wf_tick menu_code=0;
    if(result==1&&operation==PC_MODULE_NATIVE_CONFIRM) {
        struct pc_native_view view;
        struct pc_module_menu_callback callback;
        if(state.invoke(1,PC_MODULE_NATIVE_VIEW,0,0,&view,sizeof(view))!=1||view.phase!=PC_NATIVE_OFF||
            view.stage||view.error||state.invoke(1,PC_MODULE_MENU_CALLBACK,0,0,&callback,sizeof(callback))!=1||
            callback.abi!=1||callback.reserved||!symbol_owner(state.core,(void *)(uintptr_t)callback.code)||
            __atomic_load_n(state.slot,__ATOMIC_ACQUIRE)!=state.installed)result=CORE_ERROR;
        else menu_code=callback.code;
        if(result==1&&state.record_slot) {
            do {
                result=lifetime_query();
                if(result!=-16)break;
                /* A typed read-only BUSY reply is not an unknown write.
                 * Retain CONFIRMING and reobserve without resending config. */
                struct timespec pause={0,50000000};nanosleep(&pause,0);
                pthread_mutex_lock(&mutex);int pending=state.report.phase==PC_BIND_CONFIRMING;
                pthread_mutex_unlock(&mutex);if(!pending){result=STATE;break;}
            }while(result==-16);
        }
    }
#if PC_BIND_NATIVE_TIMESHIFT_RECEIVE
    if(result==1&&operation==PC_MODULE_NATIVE_CONFIRM&&state.ap){
        int installed=precapture_ap_timeshift_install(state.ap_base);
        if(installed)result=installed;
    }
#endif
    pthread_mutex_lock(&mutex);
    unsigned expected_phase=operation==PC_MODULE_NATIVE_PREPARE?PC_BIND_PREPARING:PC_BIND_CONFIRMING;
    if(state.report.phase==expected_phase) {
        if(result==1&&operation==PC_MODULE_NATIVE_CONFIRM) {
            if(state.record_slot) {
                __atomic_store_n(&state.trace_gate,1,__ATOMIC_RELEASE);
                int r=publish_pointer(state.record_slot,(wf_tick)(uintptr_t)record_observe,state.menu_rx);
                if(r)result=r;
            }
        }
        if(result==1&&operation==PC_MODULE_NATIVE_CONFIRM) {
            if(state.mr_slot) {
                int r=publish_pointer(state.mr_slot,(wf_tick)(uintptr_t)pc_ap_mr_send,state.menu_rx);
                if(r)result=r;
            }
        }
        if(result==1&&operation==PC_MODULE_NATIVE_CONFIRM) {
            int r=publish_menu(menu_code);result=r?r:1;
        }
        state.report.status=result==1?0:result;
        state.report.phase=result==1?(operation==PC_MODULE_NATIVE_PREPARE?PC_BIND_PREPARED:PC_BIND_ARMED):PC_BIND_REVIEW;
        state.report.worker_stage=0;
    }
    pthread_mutex_unlock(&mutex);
    if(operation!=PC_MODULE_NATIVE_CONFIRM||result!=1)return NULL;
    for(;;) {
        pthread_mutex_lock(&mutex);
        int armed=state.report.phase==PC_BIND_ARMED;
        pthread_mutex_unlock(&mutex);
        if(!armed)return NULL;
        pthread_mutex_lock(&mutex);
        int trace_fault=__atomic_load_n(&state.trace.fault,__ATOMIC_ACQUIRE);
        int trace=trace_fault?0:pc_trace_pump(&state.trace);
        trace_fault=__atomic_load_n(&state.trace.fault,__ATOMIC_ACQUIRE);
        u32 lifetime_interval=10;
        if(state.trace.cp_total!=state.trace.cp_discarded+state.trace.cp_acknowledged)lifetime_interval=1;
        for(u32 i=0;i<state.trace.count;i++)if(state.trace.records[i].raw_count&&!state.trace.records[i].complete)lifetime_interval=1;
        if(trace<0&&trace!=-11&&!trace_fault){state.report.phase=PC_BIND_REVIEW;state.report.status=UNCERTAIN;}
        pthread_mutex_unlock(&mutex);
        if(trace<0&&trace!=-11&&!trace_fault)return NULL;
        if(!trace_fault&&state.record_slot&&++state.lifetime_ticks>=lifetime_interval) {
            state.lifetime_ticks=0;
            pthread_mutex_lock(&mutex);
            int pending=state.trace.cp_end_serial!=0xffffffffu;for(u32 i=0;i<state.trace.count;i++)
                if(state.trace.records[i].raw_count&&!state.trace.records[i].complete)pending=1;
            pthread_mutex_unlock(&mutex);
            struct pc_native_view control;
            if(state.invoke(1,PC_MODULE_NATIVE_VIEW,0,0,&control,sizeof(control))==1&&
                (control.phase==PC_NATIVE_ON||control.phase==PC_NATIVE_DRAINING))pending=1;
            if(pending){
                int r=lifetime_query();
                if(r!=1&&r!=-16){
                    pthread_mutex_lock(&mutex);
                    int diagnostic_fault=__atomic_load_n(&state.trace.fault,__ATOMIC_ACQUIRE);
                    if(!diagnostic_fault){state.report.phase=PC_BIND_REVIEW;state.report.status=r;}
                    pthread_mutex_unlock(&mutex);if(!diagnostic_fault)return NULL;
                }
            }
        }
        /* A contended/unpublished parent remains queued. No IPC is retried:
         * unknown results freeze the core and retain all bindings. */
        int receipts=state.invoke(1,PC_MODULE_FINISH_PUMP,0,0,0,0);
        int menus=state.invoke(1,PC_MODULE_MENU_PUMP,0,0,0,0);
        if((receipts<0&&receipts!=-16&&receipts!=-11)||(menus<0&&menus!=-16&&menus!=-11)) {
            pthread_mutex_lock(&mutex);
            state.report.phase=PC_BIND_REVIEW;
            state.report.status=receipts<0&&receipts!=-16&&receipts!=-11?receipts:menus;
            pthread_mutex_unlock(&mutex);return NULL;
        }
        struct timespec pause={0,10000000};nanosleep(&pause,0);
    }
}
static int launch(uint64_t nonce,uintptr_t operation,struct pc_binding_report *out) {
    if(!out||!(u32)nonce)return BAD;
    pthread_mutex_lock(&mutex);
    unsigned required=operation==PC_MODULE_NATIVE_PREPARE?PC_BIND_BOUND:PC_BIND_PREPARED;
    int status=0;
    if(state.report.phase!=required||state.report.nonce!=nonce||!state.menu_slot||!state.sender||
        !state.get_switch||!state.set_switch||__atomic_load_n(state.slot,__ATOMIC_ACQUIRE)!=state.installed)status=STATE;
    if(!status&&__atomic_load_n(state.menu_slot,__ATOMIC_ACQUIRE)!=0)status=CONFLICT;
    if(!status&&state.record_slot&&__atomic_load_n(state.record_slot,__ATOMIC_ACQUIRE)!=0)status=CONFLICT;
    if(!status) {
        state.report.phase=operation==PC_MODULE_NATIVE_PREPARE?PC_BIND_PREPARING:PC_BIND_CONFIRMING;
        state.report.worker_stage=(uint32_t)operation;state.report.status=0;
    }
    if(status) {
        *out=state.report;out->status=status;pthread_mutex_unlock(&mutex);return status;
    }
    /* pthread_create may take the loader lock for TLS allocation too. The
     * published transition reserves this operation before releasing mutex. */
    pthread_mutex_unlock(&mutex);
    pthread_t thread;int created=pthread_create(&thread,0,control_worker,(void *)operation);
    int detached=created?0:pthread_detach(thread);
    pthread_mutex_lock(&mutex);
    if(!created)state.report.worker_started++;
    if(created||detached){state.report.phase=PC_BIND_REVIEW;state.report.status=status=UNCERTAIN;}
    *out=state.report;out->status=status?status:out->status;
    pthread_mutex_unlock(&mutex);return status;
}
int precapture_binding_prepare(uint64_t nonce,struct pc_binding_report *out) {
    return launch(nonce,PC_MODULE_NATIVE_PREPARE,out);
}
int precapture_binding_confirm(uint64_t nonce,struct pc_binding_report *out) {
    return launch(nonce,PC_MODULE_NATIVE_CONFIRM,out);
}
#ifdef PC_BIND_TEST_PORTS
int precapture_binding_attach_test(const char *p,uint64_t nonce,event_fn *slot,event_fn original,struct pc_binding_report *out) {
    return start(p,nonce,slot,original,out);
}
int precapture_binding_pipeline_test(const struct pc_binding_test_pipeline *p) {
    if(!p||!p->menu_slot||!p->sender||!p->get_switch||!p->set_switch||p->reserved)return BAD;
    pthread_mutex_lock(&mutex);
    if(state.report.phase!=PC_BIND_BOUND||state.menu_slot){pthread_mutex_unlock(&mutex);return STATE;}
    state.menu_slot=p->menu_slot;state.sender=p->sender;state.get_switch=p->get_switch;state.set_switch=p->set_switch;state.menu_rx=p->slot_is_RX;
    state.record_slot=p->record_slot;state.record_original=p->record_original;
    pthread_mutex_unlock(&mutex);return 0;
}
int precapture_binding_menu_test(const struct pc_menu_entry_api *api,uint64_t time,uint64_t trigger){
    if(!api||!api->get||!api->set||!api->map||!time||!trigger)return BAD;
    pthread_mutex_lock(&mutex);
    if(state.my_menu.phase!=PC_MENU_IDLE){pthread_mutex_unlock(&mutex);return STATE;}
    state.my_api=*api;state.my_time=time;state.my_trigger=trigger;pthread_mutex_unlock(&mutex);return 0;
}
#endif
