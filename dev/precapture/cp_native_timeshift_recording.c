#include "cp_native_timeshift_recording.h"
#include "cp_timeshift_sequence_policy.h"
typedef __UINTPTR_TYPE__ P;

/* alpha1 II ba5b22/ba5bf8 add a sequence argument and notification after
 * the native recording/history transition. C2 owns all original state. */
u32 precapture_native_main_record_start(u32 sequence,u32 timestamp){
    u32 (*original)(u32)=(void*)(P)0xb11b7du;
    u32 changed=original(timestamp);
    if(changed==1u)precapture_native_timeshift_notify(0x1021u,sequence,0);
    return changed;
}
u32 precapture_native_main_record_stop(u32 sequence){
    u32 (*original)(void)=(void*)(P)0xb11c45u;
    u32 changed=original();
    if(changed==1u)precapture_native_timeshift_notify(0x1022u,sequence,0);
    return changed;
}
static u32 recording_start_callback(u32 sequence,u32 timestamp){
    if(precapture_native_main_record_start(sequence,timestamp)==1u){
        void (*trace)(u32,u32,u32,u32)=(void*)(P)0xb4361du;
        trace(4u,0x8000u,sequence,timestamp);
        if(*(const volatile u8*)(P)0x1a53494u&1u){
            u32 (*log)(const char*,...)=(void*)(P)0xb4457bu;
            return log((const char*)(P)0x474fecu,sequence,timestamp);
        }
    }
    return 0;
}
static u32 recording_stop_callback(u32 sequence){
    if(precapture_native_main_record_stop(sequence)==1u){
        void (*trace)(u32,u32,u32,u32)=(void*)(P)0xb4361du;
        trace(4u,0x8001u,sequence,0u);
        if(*(const volatile u8*)(P)0x1a53494u&1u){
            u32 (*log)(const char*,...)=(void*)(P)0xb4457bu;
            return log((const char*)(P)0x475050u,sequence);
        }
    }
    return 0;
}
/* Exact C2 b22392/b223ee queue/duplicate/history ordering. Only the frozen
 * callback target changes; original50ff1c copies28 bytes and original
 * 805dcc/870878 invokes the bound arguments. There is no early notification
 * or invented completion on enqueue. READY code lives until cold boot. */
int precapture_native_record_request_start(u8 *context,u32 sequence,u32 timestamp){
    if(!context[0x2d]){
        void *(*owner)(void)=(void*)(P)0xb0d85bu;
        int (*enqueue)(void*,const u32*,u32,u32)=(void*)(P)0x50ff1du;
        void (*history)(u32,u32,u32,u32)=(void*)(P)0xb20dc5u;
        u32 job[5]={0x805dcdu,0,0,0,0};
        job[2]=(u32)(P)recording_start_callback;
        enqueue(owner(),job,sequence,timestamp);
        context[0x2d]=1;
        history(sequence,12u,timestamp,0u);
    }
    return 0;
}
int precapture_native_record_request_stop(u8 *context,u32 sequence){
    if(context[0x2d]){
        void *(*owner)(void)=(void*)(P)0xb0d85bu;
        int (*enqueue)(void*,const u32*,u32,u32)=(void*)(P)0x50ff1du;
        void (*history)(u32,u32,u32,u32)=(void*)(P)0xb20dc5u;
        u32 job[5]={0x870879u,0,0,0,0};
        job[2]=(u32)(P)recording_stop_callback;
        enqueue(owner(),job,sequence,0u);
        context[0x2d]=0;
        history(sequence,13u,0u,0u);
    }
    return 0;
}
