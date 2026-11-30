/* A1 ReleaseIF 4BD9F4/4BDB74 decisions, on C2's existing native owner.
 * The per-invocation result lives in the original S2 stack, never a table.
 * Ordinary/unowned Frames retain C2 477194 exactly. */
#include "cp_parameter_bindings.h"
typedef __UINTPTR_TYPE__ P;
typedef unsigned long long U64;
extern struct pc_parameter_bindings *precapture_feature_parameters(void);
struct native_credit { u32 unused[2],pending,limit; u8 held; };
static volatile struct native_credit *const credit=(void*)(P)0x1a3ab44u;
static const char fatal_format[] __attribute__((section(".rodata.pc_release_fatal_format")))="FW: FATAL! %s:%d";
static const char fatal_file[] __attribute__((section(".rodata.pc_release_fatal_file")))="CaptureManager_ReleaseIF.cpp";
static const char empty_credit_message[] __attribute__((section(".rodata.pc_release_empty_credit")))="FW: InnerRP decremented with 0 state.";
static void give(u32 n){ ((void(*)(u32))(P)0xae297bu)(n); }
static void clear(void){
    ((void(*)(void*,u32))(P)0x61ed00u)((void*)credit,17);
}
static void fatal(u32 line){
    ((void(*)(const char*,const char*,u32))(P)0xb4457bu)(
        fatal_format,fatal_file,line);
}
static u32 owned(const u8 *f){
    u32 marker=*(const u32*)(f+0x66e8);
    return *(const u32*)(f+0xbb4)==4u&&(marker==2u||marker==3u)&&
        pc_parameter_header_enabled(precapture_feature_parameters(),f+0x20);
}
/* Return original branch result in R0, already-returned byte in R1. */
U64 pc_native_s2_release_early(const u8 *f,u32 phase,u32 id,u32 special){
    u32 done=0,result=0,pre=1;
    if(!owned(f))return ((u32(*)(u32,u32))(P)0x477195u)(phase,special);
    if(!credit->pending)return 0;
    if((!credit->limit&&!pre)||(!phase&&!id&&pre)){
        if(phase)fatal(0xacu);
        ((void(*)(u32))(P)0xae2bc9u)(special?0:credit->pending);
        clear();done=1;
    }else if(!phase){
        give(1);credit->pending--;done=1;
    }else if(phase==3u){
        if(credit->pending>credit->limit){
            give(credit->pending-credit->limit);done=1;
        }
    }else if(phase==2u&&!credit->held){
        if(credit->limit){
            if(credit->pending!=credit->limit)fatal(0xe9u);
            if(credit->limit){
                u32 i=0;
                do{((void(*)(u32))(P)0xae29d1u)(1);i++;}while(i<credit->limit);
            }
            result=1;
        }else give(credit->pending);
        clear();done=1;
    }
    return ((U64)done<<32)|result;
}
void pc_native_s2_release_late(const u8 *f,u32 done){
    /* A1 byte68D8 corresponds to C2 byte6710, proven from both original
     * selection producers;6718 is the following capture ID, not this byte. */
    if(!owned(f)||done||f[0x6710])return;
    if(!credit->pending)
        ((void(*)(const char*))(P)0xb4457bu)(empty_credit_message);
    give(1);
    if(credit->pending)credit->pending--;
}
