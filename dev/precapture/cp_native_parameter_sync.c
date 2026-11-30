#include "cp_parameter_bindings.h"
typedef __UINTPTR_TYPE__ P;
/* The same context-dependent critical section used by original
 * Frame Add/DropReference at 473d56..473d84 / 473dfe..473e2c.
 * No allocator or original callback runs while this section is held. */
u32 pc_parameter_native_enter(void){
    u32 (*context)(void)=(void*)(P)0x5f267cu;
    u32 token=context();
    void (*lock)(u32)=(void*)(P)(token==1u?0x5ee5a0u:0x5ee450u);
    lock(0x36u);return token;
}
void pc_parameter_native_leave(u32 token){
    void (*unlock)(u32)=(void*)(P)(token==1u?0x5ee988u:0x5ee8a8u);
    unlock(0x36u);
}
void pc_parameter_native_sync_initialize(struct pc_parameter_sync *s){
    s->enter=pc_parameter_native_enter;s->leave=pc_parameter_native_leave;
}
