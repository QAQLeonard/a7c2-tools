#include "cp_timeshift_sequence_policy.h"
#include "cp_flight_recorder.h"
#include "cp_native_timeshift_auxiliary.h"
typedef __UINTPTR_TYPE__ P;

void precapture_native_timeshift_notify(u32 kind,u32 id,u32 frame){
        u32 packet[2]={(kind<<16)|4u,id};
        int (*send)(const void*,u32)=(void*)(P)0xb1fb5du;
        precapture_flight_record(kind>=0x1021u?PC_FLIGHT_MAINCAP_NOTIFY_BEGIN:PC_FLIGHT_PRECAP_NOTIFY_BEGIN,frame,id,kind,0);
        int status=send(packet,sizeof(packet));
        precapture_flight_record(kind>=0x1021u?PC_FLIGHT_MAINCAP_NOTIFY_RETURN:PC_FLIGHT_PRECAP_NOTIFY_RETURN,frame,id,kind,(u32)status);
        void (*log)(const char*,...)=(void*)(P)0xb4457bu;
        if(status)log("FW: %s err:%d",kind==0x101fu?"NotifyStartPreCap":kind==0x1020u?"NotifyEndPreCap":
            kind==0x1021u?"NotifyStartMainCap":"NotifyEndMainCap",status);
        if(*(const volatile u8*)(P)0x1a53494u&1u)
            log(kind==0x101fu?"FW: NID_TIMESHIFT_START_PRECAP_NOTIFY  %03d":
                kind==0x1020u?"FW: NID_TIMESHIFT_END_PRECAP_NOTIFY    %03d":
                kind==0x1021u?"FW: NID_TIMESHIFT_START_MAINCAP_NOTIFY %03d":
                "FW: NID_TIMESHIFT_END_MAINCAP_NOTIFY   %03d",id);
}
/* Original alpha1 II baba44, using C2's own corresponding error leaf and
 * native notification transport. No image reference or pixel access.
 * The native marker2 selector attaches this stage through its first-frame
 * callbacks; descriptor/invoke tests do not establish physical capture. */
int precapture_native_pre_cap_stage(u32 holder){
    u32 frame=*(const u32*)(P)holder;
    u32 (*error)(u32)=(void*)(P)0xb19b91u;
    if(error(frame)!=1u){
        u32 id=*(const u32*)(P)(frame+0x5c04u);
        precapture_native_timeshift_notify(0x101fu,id,frame);
    }
    return 0;
}
/* Caller has already evaluated the late native cache flag. No invented
 * "start seen" state suppresses the donor's end-notification decision. */
void precapture_native_pre_cap_end(u32 id){precapture_native_timeshift_notify(0x1020u,id,0);}
static int phase(u32 target,u32 holder){
    int (*original)(u32)=(void*)(P)(target|1u);
    return original(holder);
}
/* alpha1 II descriptor6: existing C2 descriptor6 leaves plus its missing
 * notification. Phase is selected once; no caller/Frame read after a leaf
 * that may return the holder or Frame to its pool. */
int precapture_native_first_single_sequence(u32 holder){
    switch(*(const u8*)(P)(holder+0x27u)){
    case 0:return phase(0x487214u,holder);
    case 1:return phase(0x49a970u,holder);
    case 2:return phase(0x4875d0u,holder);
    case 3:return precapture_native_pre_cap_stage(holder);
    case 4:return phase(0x49ae14u,holder);
    case 5:return phase(0x487e60u,holder);
    default:return 5;
    }
}
/* alpha1 II descriptor13: existing C2 descriptor11 leaves, preserving its
 * additional original b158ee step before the missing notification. */
int precapture_native_first_multi_sequence(u32 holder){
    switch(*(const u8*)(P)(holder+0x27u)){
    case 0:return phase(0x487214u,holder);
    case 1:return phase(0x49a970u,holder);
    case 2:return phase(0x4875d0u,holder);
    case 3:return phase(0xb158eeu,holder);
    case 4:return precapture_native_pre_cap_stage(holder);
    case 5:return phase(0x49ae14u,holder);
    case 6:return phase(0x487e60u,holder);
    default:return 5;
    }
}
/* Donor descriptor15 has wait + five ordinary leaves, NOT wait + the
 * six-leaf multi path: its extra b158ee counterpart is deliberately absent.
 * Retain C2's own wait-stage annotation (original b180ba calls b1e732),
 * then run only the donor's missing wait decision using C2 services.
 * The holder/Frame are never reread after forwarding a processing leaf. */
int precapture_native_special_sequence(u32 holder){
    switch(*(const u8*)(P)(holder+0x27u)){
    case 0:{
        void *frame=(void*)(P)*(const u32*)(P)holder;
        void (*annotate)(u32)=(void*)(P)0xb1e733u;
        annotate(holder);
        return pc_timeshift_special_wait(frame);
    }
    case 1:return phase(0x487214u,holder);
    case 2:return phase(0x49a970u,holder);
    case 3:return phase(0x4875d0u,holder);
    case 4:return phase(0x49ae14u,holder);
    case 5:return phase(0x487e60u,holder);
    default:return 5;
    }
}
