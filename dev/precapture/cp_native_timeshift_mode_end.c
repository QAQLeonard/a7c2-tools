#include "cp_control_state.h"
#include "cp_timeshift_sequence_policy.h"
#include "cp_flight_recorder.h"
typedef __UINTPTR_TYPE__ P;

/* Same point as alpha1 II4bd2b8: snapshot normal count-notify eligibility
 * before native cleanup. This is a local predicate, not a Frame/mode edit. */
u32 pc_native_mode_end_snapshot(const u8 *cache){
    return *(const u32*)(cache+8)!=0u||cache[0xd8f]!=0u;
}
/* The C2 native block476ad0..476b26 constructs NID_CONT_COUNT_NOTIFY1007.
 * It is count/status metadata, not a card-write receipt. */
static void native_count_notify(u32 sequence,u32 context,u32 phase){
    void (*trace)(u32,u32,u32,u32)=(void*)(P)0xb4361du;
    trace(2u,0x22u,(sequence<<24)|((phase<<8)&0x00ffff00u),context);
    u32 packet[4]={0x10070004u,sequence,0xf000u,context};
    int (*send)(const void*,u32)=(void*)(P)0xb1fb5du;
    precapture_flight_record(PC_FLIGHT_CONT_COUNT_NOTIFY_BEGIN,0,sequence,0x1007u,context);
    int status=send(packet,sizeof(packet));
    precapture_flight_record(PC_FLIGHT_CONT_COUNT_NOTIFY_RETURN,0,sequence,0x1007u,(u32)status);
    if(status){
        void (*log)(const char*,const char*,int)=(void*)(P)0xb4457bu;
        log((const char*)(P)0xfbeb69u,(const char*)(P)0x476bbcu,status);
    }
}
/* Normal eligibility is the EARLY snapshot. The cache flag for1020 is read
 * LATE, after the C2 shared cleanup. Both can be true, as in the donor. */
void pc_native_mode_end_notifications(u32 suppressed,const u8 *cache,u32 sequence,u32 context,u32 phase){
    if(!suppressed)native_count_notify(sequence,context,phase);
    if(cache[0xd8f])precapture_native_pre_cap_end(sequence);
}
