/* Test executable only. Include the CURRENT production callback source so
 * no imitation of record_observe/finish_observe/lifetime_query is tested.
 * Native library resolution/installation and control-ON are fixture inputs.
 * External RecordStill/file and CP transport are explicit bidirectional actors.
 */
#include "native_ap_binding.c"
#include <stdlib.h>
static unsigned record_calls,finish_calls,file_key;
static char line[4096];
static unsigned get32(const unsigned char *p){unsigned v;memcpy(&v,p,4);return v;}
static void set32(unsigned char *p,unsigned v){memcpy(p,&v,4);}
static int from_hex(const char *s,unsigned char *p,unsigned n){
    for(unsigned i=0;i<n;i++){unsigned v;if(sscanf(s+2*i,"%2x",&v)!=1)return -1;p[i]=(unsigned char)v;}return 0;
}
static int core_actor(u32 abi,u32 op,const void *in,u32 n,void *out,u32 m){
    (void)in;(void)n;if(abi!=1)return -22;
    if(op==PC_MODULE_NATIVE_PHASE_FAST&&m==4){*(u32*)out=PC_NATIVE_ON;return 1;}
    if(op==PC_MODULE_NATIVE_VIEW&&m==sizeof(struct pc_native_view)){
        memset(out,0,m);((struct pc_native_view*)out)->phase=PC_NATIVE_ON;return 1;
    }return -22;
}
static int writer_actor(const u8 *request,u8 *output){
    uintptr_t raw;memcpy(&raw,request+0x18,8);
    printf("W %u %u\n",get32((void*)(raw+0x120)),file_key);fflush(stdout);
    if(!fgets(line,sizeof line,stdin)||atoi(line))return -5;
    memset(output,0,40);set32(output,PC_WRITER_RECORDSTILL_OUT_TAG);
    set32(output+4,1);set32(output+8,1);set32(output+12,file_key);record_calls++;return 0;
}
static void finish_actor(void *payload){(void)payload;finish_calls++;}
static void sender_actor(u32 route,const void *packet,wf_tick n,unsigned short command,void *out,wf_tick m){
    if(route!=PC_NATIVE_S1_ROUTE||n!=20||command!=0x4172||m!=72)exit(20);
    const unsigned char *p=packet;fputs("Q ",stdout);
    for(unsigned i=0;i<n;i++)printf("%02x",p[i]);putchar('\n');fflush(stdout);
    if(!fgets(line,sizeof line,stdin)||strlen(line)<144||from_hex(line,out,72))exit(21);
}
static void snapshot(void){
    struct pc_trace_view v;struct pc_trace_record rows[PC_TRACE_CAPACITY];
    int r=pc_trace_snapshot(&state.trace,&v,rows,PC_TRACE_CAPACITY);
    printf("S %d %u %u %u %u %u %u %u %u %u %u %u\n",r,v.fault,v.record_count,v.completed,
        v.terminal,v.cp_total,v.cp_discarded,v.cp_end_serial,v.cp_unresolved,v.cp_acknowledged,record_calls,finish_calls);
    fflush(stdout);
}
int main(void){
    state.report.nonce=7;state.report.phase=PC_BIND_ARMED;state.invoke=core_actor;
    state.record_original=(wf_tick)(uintptr_t)writer_actor;state.core_finish=finish_actor;
    state.sender=(wf_tick)(uintptr_t)sender_actor;state.lifetime_summary_next=1;
    state.trace_gate=1;if(pc_trace_begin(&state.trace,7)!=1)return 2;
    puts("READY");fflush(stdout);
    char command[4096];
    while(fgets(command,sizeof command,stdin)){
        if(command[0]=='R'){
            unsigned char raw[0x150],request[0x150]={0},output[40]={0};char hex[0x150*2+8];
            if(sscanf(command+1,"%u %679s",&file_key,hex)!=2||strlen(hex)!=0x150*2||from_hex(hex,raw,sizeof raw))return 3;
            uintptr_t pointer=(uintptr_t)raw;memcpy(request+0x18,&pointer,8);
            int r=record_observe(request,output,writer_actor);printf("R %d\n",r);fflush(stdout);
        }else if(command[0]=='F'){
            unsigned key;unsigned char event[88]={0};if(sscanf(command+1,"%u",&key)!=1)return 4;
            set32(event,0x100d);set32(event+4,1);set32(event+8,1);set32(event+12,key);
            finish_observe(event);printf("F %d\n",pc_trace_pump(&state.trace));fflush(stdout);
        }else if(command[0]=='L'){
            int r=lifetime_query();printf("L %d\n",r);fflush(stdout);
        }else if(command[0]=='S'){
            int r=pc_trace_pump(&state.trace);if(r)return 5;snapshot();
        }else if(command[0]=='X')return 0;
        else return 6;
    }return 0;
}
