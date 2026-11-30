#ifndef PC_CP_FLIGHT_RECORDER_H
#define PC_CP_FLIGHT_RECORDER_H
#include "cp_control_state.h"
enum pc_flight_event {
    PC_FLIGHT_S1_BEFORE=1, PC_FLIGHT_S1_AFTER=2,
    PC_FLIGHT_SEND_BEGIN=3, PC_FLIGHT_SEND_RETURN=4,
    PC_FLIGHT_QUEUE=5, PC_FLIGHT_RETENTION_BEGIN=6,
    PC_FLIGHT_RETENTION_RETURN=7, PC_FLIGHT_SELECT=8,
    PC_FLIGHT_REFERENCE=9, PC_FLIGHT_CONTROL=10,
    PC_FLIGHT_COMPLETE=11, PC_FLIGHT_CAP_RECEIVE=12, PC_FLIGHT_CONFIG_SOURCE=13,
    PC_FLIGHT_PARAMETER=14, PC_FLIGHT_FRAME_ROUTE=15, PC_FLIGHT_FRAME_CLASS=16,
    PC_FLIGHT_RAW_KEYS_A=17,PC_FLIGHT_RAW_KEYS_B=18,
    PC_FLIGHT_RESOURCE_BEFORE=19,PC_FLIGHT_RESOURCE_AFTER=20,
    PC_FLIGHT_DROP_BEFORE=21,PC_FLIGHT_DROP_AFTER=22,
    PC_FLIGHT_S1_CONTEXT=23,PC_FLIGHT_STAGE_BEGIN=24,PC_FLIGHT_STAGE_RETURN=25,
    PC_FLIGHT_PARAMETER_HEADER=26,PC_FLIGHT_QUEUE_CONFIG=27,PC_FLIGHT_QUEUE_CONFIG_BEGIN=28,
    PC_FLIGHT_PRECAP_NOTIFY_BEGIN=29,PC_FLIGHT_PRECAP_NOTIFY_RETURN=30,
    PC_FLIGHT_MAINCAP_NOTIFY_BEGIN=31,PC_FLIGHT_MAINCAP_NOTIFY_RETURN=32,
    PC_FLIGHT_CONT_COUNT_NOTIFY_BEGIN=33,PC_FLIGHT_CONT_COUNT_NOTIFY_RETURN=34,
    PC_FLIGHT_AUX_CONSTRUCTOR=35,PC_FLIGHT_AUX_STORE=36,PC_FLIGHT_TIMESHIFT_SEQUENCE=37
};
#if PRECAPTURE_FLIGHT_RECORDER
__attribute__((visibility("hidden")))
void precapture_flight_record(u32,u32,u32,u32,u32);
__attribute__((visibility("hidden"))) void precapture_flight_arm(void);
__attribute__((visibility("hidden"))) int precapture_flight_attach_frames(void);
__attribute__((visibility("hidden"))) int precapture_flight_detach_frames(void);
__attribute__((visibility("hidden"))) int precapture_flight_private_message(const u8*);
#else
static inline int precapture_flight_private_message(const u8*p){(void)p;return 0;}
static inline int precapture_flight_attach_frames(void){return 0;}
static inline int precapture_flight_detach_frames(void){return 0;}
static inline void precapture_flight_arm(void){}
static inline void precapture_flight_record(u32 e,u32 a,u32 b,u32 c,u32 d){
    (void)e;(void)a;(void)b;(void)c;(void)d;
}
#endif
#endif
