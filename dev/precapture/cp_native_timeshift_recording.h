#ifndef PC_CP_NATIVE_TIMESHIFT_RECORDING_H
#define PC_CP_NATIVE_TIMESHIFT_RECORDING_H
#include "cp_control_state.h"
u32 precapture_native_main_record_start(u32,u32);
u32 precapture_native_main_record_stop(u32);
int precapture_native_record_request_start(u8*,u32,u32);
int precapture_native_record_request_stop(u8*,u32);
#endif
