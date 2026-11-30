#ifndef PC_CP_ARBITRATION_POLICY_H
#define PC_CP_ARBITRATION_POLICY_H
#include "cp_control_state.h"
struct precapture_request_edge {u32 enabled,request,context,parameter;};
struct precapture_request_plan {u32 mask,count;struct precapture_request_edge edges[14];};
u32 precapture_arbitration_preserve(u32,u32,u32);
/* Exact target request table:14 rows/16 bytes at object+14(hex). This only
 * plans notifications; it neither sends them nor installs a live hook. */
int precapture_arbitration_edges(u32,const u8 *,u32,struct precapture_request_plan *);
#endif
