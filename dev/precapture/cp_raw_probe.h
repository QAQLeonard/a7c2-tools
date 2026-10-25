/* Scoped ordinary-frame test,uninstalled. Layout/source/boot/hook/storage and
 * a concrete install/inverse still require independent qualification.
 */
#ifndef PRECAPTURE_CP_RAW_PROBE_H
#define PRECAPTURE_CP_RAW_PROBE_H
#include "cp_raw_lease.h"
#define PC_RAW_PROBE_MAGIC 0x31545250u
enum pc_raw_probe_phase { PC_PROBE_OFF,PC_PROBE_ARMED,PC_PROBE_RUNNING,
    PC_PROBE_FINISHED,PC_PROBE_FAILED };
struct pc_raw_probe_state { u32 magic,phase,nonce,handle,status,lease; };
_Static_assert(sizeof(struct pc_raw_probe_state)==24,"ordinary RAW test state ABI");
/* Disabled zero state is inert. A distinct arm action publishes magic/nonce
 * before ARMED. Exactly the first hook attempt consumes ARMED; no retry/reset.
 * The224-byte lease is allocated through the original heap and retained until
 * reviewed recovery/cold reload,never freed on an unknown ownership outcome.
 */
void precapture_raw_probe_frame(u32 handle);
#endif
