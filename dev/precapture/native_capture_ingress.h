/* Passive original AP capture ingress, separate from retired control DSOs.
 * No hook installation, menu override, CP request, save or release action. */
#ifndef PC_NATIVE_CAPTURE_INGRESS_H
#define PC_NATIVE_CAPTURE_INGRESS_H
#include "native_trace.h"
typedef int (*pc_original_record)(const u8 *,u8 *);
typedef void (*pc_original_finished)(void *);
struct pc_capture_identity {u32 ticket,ready;wf_tick raw_info[2];u32 area_keys[2][6];};
struct pc_capture_ingress {
    struct pc_trace trace;
    u32 observing,inflight,records_forwarded,finished_forwarded,logging_error;
    u32 identity_count;struct pc_capture_identity identities[8];
};
void pc_capture_identity_snapshot(const struct pc_capture_ingress *,struct pc_capture_identity [8]);
int pc_capture_ingress_begin(struct pc_capture_ingress *,wf_tick);
int pc_capture_ingress_stop(struct pc_capture_ingress *);
int pc_capture_ingress_record(struct pc_capture_ingress *,const u8 *,u8 *,pc_original_record);
/* Bind only to the qualified gp_evtStillWriteFinishedFunc slot. An object
 * tag inside payload is not the dispatch source and cannot classify it. */
void pc_capture_ingress_finished(struct pc_capture_ingress *,void *,pc_original_finished);
#endif
