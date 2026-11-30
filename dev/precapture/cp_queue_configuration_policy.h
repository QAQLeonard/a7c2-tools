#ifndef PC_CP_QUEUE_CONFIGURATION_POLICY_H
#define PC_CP_QUEUE_CONFIGURATION_POLICY_H
#include "cp_control_state.h"
/* Native C2 queue coordinates; only the missing alpha1 II configuration
 * decision is ported. The native queue owns image storage and references.
 * 1: configured, 0: nonempty/equal duration (native no-op), -16: native
 * nonempty/different duration assertion boundary. No source flags are edited.
 * Caller owns serialization and preserves the original assertion behavior. */
int precapture_queue_configuration_policy(u32 *,u32,u8,u8,u8);
#endif
