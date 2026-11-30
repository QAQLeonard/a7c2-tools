#ifndef CP_NATIVE_MR_RUNTIME_H
#define CP_NATIVE_MR_RUNTIME_H
#include "cp_native_mr_parameters.h"

/* Extra donor MR state lives in the independently allocated controller.
 * Neither the C2 parameter image sizes nor native completion slots grow. */
struct pc_native_mr_runtime {
    struct pc_mr_parameter_state parameters;
    u32 input_forced;
    u8 mode_pending,padding[3];
    u8 reply[12];
    u32 reply_origin;
    /* Captured at the actual first producer's result store, before later
     * producers can overwrite its diagnostic object. One byte per native
     * parameter slot; no RAW/pixel allocation is owned here. */
    u8 first_result[3],result_padding;
};
void pc_native_mr_initialize(struct pc_native_mr_runtime *state);
void pc_native_mr_request_reply(const u8 *reply,u32 bytes,u32 origin,
    const u8 *request);
void pc_native_mr_mode_begin(u32 reason);
void pc_native_mr_mode_clear(u32 reason);

/* Hooks must provide the native parameter producer's enable snapshot and
 * original live owner, not reconstruct the first result from diagnostics. */
void pc_native_mr_parameter_applied(struct pc_native_mr_runtime *state,
    u32 latched_enabled);
void pc_native_mr_parameter_latch(struct pc_mr_parameter_state *state,
    const u8 *owner);
#endif
