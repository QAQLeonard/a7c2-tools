#ifndef PRECAPTURE_CP_TYPE_POLICY_H
#define PRECAPTURE_CP_TYPE_POLICY_H
#include "cp_control_state.h"
/* Raw arguments at the native type-decision boundary. UI names are unbound.
 * Apply before C2's existing profile/debug overrides, never after its return. */
struct precapture_type_inputs {
    u32 primary, secondary, context, enabled, model_halfword;
};
/* Returns one only when the donor's missing branch was taken. That branch
 * also clears a native latch; cp_native_type_policy.c binds that side effect.
 * The call-site/input-owner bridge still requires separate qualification.
 * Otherwise leaves the native candidate untouched. */
u32 precapture_type_missing_decision(const struct precapture_type_inputs *,u32 *);
struct precapture_native_type_inputs {
    u32 primary, secondary, context, enabled;
};
u32 precapture_native_type_missing_decision(const struct precapture_native_type_inputs *,u32 model_halfword,u32 *);
#endif
