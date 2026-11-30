/* Real module/ABI under original Linux/libc,EXPLICIT virtual CP peer. This
 * validates ordering/error retention,not an original Sony sender or hardware.
 */
#include "../precapture_module.h"
#include "../native_pipeline_driver.h"
#include "../precapture_query_wire.h"
#include <dlfcn.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>
typedef int (*module_fn)(u32,u32,const void *,u32,void *,u32);
typedef int (*menu_fn)(u32,const u8 *,void(*)(u32,const u8 *));
static module_fn invoke;
static menu_fn callback;
static struct {u32 enabled,bits,ms,generation,calls,forwards,bad;} peer;
static u32 get(const u8 *p){u32 v;memcpy(&v,p,4);return v;}
static void put(u8 *p,u32 v){memcpy(p,&v,4);}
static void check(int yes,const char *what){if(!yes){printf("PIPELINE_FAIL %s\n",what);fflush(stdout);exit(1);}}
static void sender(u32 route,const void *data,wf_tick bytes,unsigned short cmd,void *out,wf_tick count) {
    const u8 *p=data;u8 *r=out;peer.calls++;check(route==PC_NATIVE_S1_ROUTE,"native route");
    u32 code=p[2]|(u32)p[3]<<8,context=get(p+4);
    if(code==0x4172&&bytes==16) {
        check(!peer.enabled&&!cmd&&!out&&!count,"configuration only while off");
        peer.bits=get(p+8);peer.ms=get(p+12);return;
    }
    if(code==0x4172&&bytes==12) {
        check(cmd==0x4172&&count==32&&get(p+8)==PRECAPTURE_QUERY_REQUEST_MAGIC,"typed snapshot");
        put(r,0x41720001);put(r+4,context);put(r+8,PRECAPTURE_QUERY_REPLY_MAGIC);
        put(r+12,peer.bad?0:PC_NATIVE_SOURCE_TAG);put(r+16,peer.generation);
        put(r+20,peer.enabled*0x11|(peer.bits<<8));put(r+24,0);put(r+28,peer.ms);return;
    }
    check(code==0x4173&&bytes==12&&cmd==0x4173&&count==12,"typed start/stop");
    peer.enabled=get(p+8);peer.generation++;
    if(peer.enabled){u32 phase=0;
        check(invoke(1,PC_MODULE_NATIVE_PHASE_FAST,0,0,&phase,sizeof(phase))==1&&phase==PC_NATIVE_STARTING,
            "callback scope sees STARTING without waiting for the held driver lock");}
    check(!peer.enabled||(peer.bits&&peer.ms),"enable needs confirmed configuration");
    put(r,0x41730001);put(r+4,context);put(r+8,0xf000);
}
static void original(u32 cmd,const u8 *p){check(cmd==0x6c&&p,"original menu sender");peer.forwards++;}
static struct pc_native_view view(void) {
    struct pc_native_view v;check(invoke(1,PC_MODULE_NATIVE_VIEW,0,0,&v,sizeof(v))==1,"driver view");return v;
}
static int menu(u32 ms,u32 bits) {
    u8 p[8]={ms,ms>>8,bits,2,6,5,0,0};
    u32 before=peer.calls;
    int r=callback(0x6c,p,original);
    check(peer.calls==before,"menu ingress never waits for CP");
    if(r!=1)return r;
    r=invoke(1,PC_MODULE_MENU_PUMP,0,0,0,0);
    return r==0?1:r;
}
static void begin(void) {
    struct pc_native_binding b={(uintptr_t)sender,7,PC_NATIVE_SOURCE_TAG,0};
    struct pc_native_binding invalid=b;invalid.nonce=0;
    check(invoke(1,PC_MODULE_NATIVE_PREPARE,&invalid,sizeof(invalid),0,0)==-22&&!peer.calls,"invalid prepare does not mutate");
    check(invoke(1,PC_MODULE_NATIVE_PREPARE,&b,sizeof(b),0,0)==1&&peer.calls==1&&!peer.enabled,"asynchronous OFF only");
    check(view().phase==PC_NATIVE_PREPARED,"not confirmed by submission");
    check(invoke(1,PC_MODULE_NATIVE_PREPARE,&b,sizeof(b),0,0)==-16&&peer.calls==1,"prepare not repeated");
    wf_tick nonce=8;check(invoke(1,PC_MODULE_NATIVE_CONFIRM,&nonce,sizeof(nonce),0,0)==-22&&peer.calls==1,"foreign nonce refused");
    nonce=7;check(invoke(1,PC_MODULE_NATIVE_CONFIRM,&nonce,sizeof(nonce),0,0)==1&&peer.calls==2,"OFF snapshot confirms initialization");
    struct pc_module_menu_callback c;check(invoke(1,PC_MODULE_MENU_CALLBACK,0,0,&c,sizeof(c))==1,"menu entry");
    callback=(menu_fn)(uintptr_t)c.code;
    struct pc_module_begin session={7,0,8,1,9,20,0,0};
    check(invoke(1,PC_MODULE_BEGIN,&session,sizeof(session),0,0)==-16,"cannot start duplicate AP controller");
}
static void normal(void) {
    begin();check(menu(500,3)==1&&peer.enabled&&peer.calls==6,"configure-query-enable-query");
    check(view().phase==PC_NATIVE_ON&&view().duration==500,"native control confirmed");
    check(menu(500,3)==1&&peer.calls==6,"same native menu event no duplicate control");
    check(menu(1000,1)==-16&&!peer.enabled&&peer.calls==8&&view().phase==PC_NATIVE_DRAINING,"disable waits for actual terminal before reconfiguration");
    struct pc_native_terminal proof={7,view().generation,PC_NATIVE_SOURCE_TAG,1,0,1,0};
    check(invoke(1,PC_MODULE_NATIVE_TERMINAL,&proof,sizeof(proof),0,0)==-16&&peer.calls==8,"unresolved CP reference retains pending setting");
    proof.unresolved=0;proof.end_serial=0x80000001u;proof.ap_outstanding=1;
    check(invoke(1,PC_MODULE_NATIVE_TERMINAL,&proof,sizeof(proof),0,0)==-16,"outstanding file retains pending setting");
    proof.ap_outstanding=0;
    check(invoke(1,PC_MODULE_NATIVE_TERMINAL,&proof,sizeof(proof),0,0)==1,"typed derived terminal accepted");
    check(invoke(1,PC_MODULE_MENU_PUMP,0,0,0,0)==0&&peer.enabled&&peer.calls==12&&peer.bits==1,"retained setting applied after terminal");
    check(menu(0,0)==-16&&!peer.enabled&&peer.calls==14,"OFF awaits terminal");
    proof.generation=view().generation;proof.total=0;proof.end_serial=0xffffffffu;
    check(invoke(1,PC_MODULE_NATIVE_TERMINAL,&proof,sizeof(proof),0,0)==1&&invoke(1,PC_MODULE_MENU_PUMP,0,0,0,0)==0,"no-start terminal releases OFF event");
    check(peer.calls==16&&!peer.bits&&!peer.ms,"verified disable and zero config");
    check(menu(0,0)==1&&peer.calls==16,"duplicate OFF no writes");
    check(menu(500,2)==1&&peer.calls==20&&peer.enabled,"confirmed repeat enable");
    puts("NATIVE_PIPELINE_PASS OFF_confirmed=1 configure_query_enable=1 no_duplicate=1 reconfigure=1 repeat=1");fflush(stdout);
}
static void bad_reply(void) {
    begin();peer.bad=1;check(menu(500,3)==-5&&!peer.enabled&&peer.calls==4,"foreign CP snapshot blocks enable");
    check(view().phase==PC_NATIVE_UNCERTAIN,"unknown retained");
    check(invoke(1,PC_MODULE_MENU_PUMP,0,0,0,0)==-5&&peer.calls==4,"no automatic query/control retry");
    puts("NATIVE_PIPELINE_ERROR_PASS foreign_source_blocks_enable=1 UNKNOWN_no_retry=1");fflush(stdout);
}
int main(void) {
    void *h=dlopen("/simulation/a7c2-precapture.so",RTLD_NOW|RTLD_LOCAL);check(h!=0,"module loads");
    invoke=(module_fn)dlsym(h,"precapture_module_call");check(invoke!=0,"module export");
    void (*cases[])(void)={normal,bad_reply};
    for(unsigned i=0;i<2;i++) {
        pid_t child=fork();check(child>=0,"fork isolated driver case");
        if(!child){cases[i]();_exit(0);}
        int status;check(waitpid(child,&status,0)==child&&WIFEXITED(status)&&!WEXITSTATUS(status),"driver child completed");
    }
    puts("NATIVE_PIPELINE_SCOPE virtual_CP_no_Sony_sender_no_camera");return 0;
}
