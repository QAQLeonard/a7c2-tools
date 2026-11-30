#ifndef PRECAPTURE_NATIVE_PIPELINE_DRIVER_H
#define PRECAPTURE_NATIVE_PIPELINE_DRIVER_H
#include "capture_workflow.h"
#define PC_NATIVE_DRIVER_MAGIC 0x31444e50u
#define PC_NATIVE_SOURCE_TAG 0x58389855u
#define PC_NATIVE_S1_ROUTE 0x900302d9u
enum pc_native_phase {PC_NATIVE_FRESH,PC_NATIVE_PREPARED,PC_NATIVE_OFF,PC_NATIVE_ON,PC_NATIVE_UNCERTAIN,PC_NATIVE_DRAINING,PC_NATIVE_STARTING};
struct pc_native_terminal {wf_tick nonce;u32 generation,source_tag,total,end_serial,unresolved,ap_outstanding;};
struct pc_native_binding {wf_tick sender,nonce;u32 source_tag,reserved;};
struct pc_native_driver {
    u32 magic,phase,stage,context;
    wf_tick sender,nonce;
    u32 generation,flags,trigger,duration;
    int error;u32 submitted,reserved0,reserved1;
    u8 request[16],reply[32];
};
struct pc_native_view {u32 phase,stage,generation,flags,trigger,duration;int error;u32 submitted;wf_tick nonce;u32 context,reserved;};
_Static_assert(sizeof(struct pc_native_driver)==112,"native pipeline driver storage");
_Static_assert(sizeof(struct pc_native_view)==48,"native pipeline driver view");
/* PREPARE only submits default-OFF configuration with no reply waiter. Host
 * must qualify boot publication AND initialized CP runtime before CONFIRM.
 * Run on a retained worker after loader constructor return,never while the
 * dynamic loader lock is held. Original sender can block awaiting its reply.
 */
int pc_native_prepare(struct pc_native_driver *,const struct pc_native_binding *);
int pc_native_prepare_check(const struct pc_native_driver *,const struct pc_native_binding *);
int pc_native_confirm(struct pc_native_driver *,wf_tick nonce);
int pc_native_menu(struct pc_native_driver *,const u8 *,u32);
int pc_native_view(const struct pc_native_driver *,struct pc_native_view *);
int pc_native_terminal(struct pc_native_driver *,const struct pc_native_terminal *);
#endif
