#ifndef PRECAPTURE_CP_PARAMETER_POLICY_H
#define PRECAPTURE_CP_PARAMETER_POLICY_H
#include "cp_control_state.h"
/* parameter_enabled is the original enable decision associated with the
 * parameter object. A controller generation or a forced Frame class is not
 * a substitute. Source flags are the original byte fields at the caller. */
u32 precapture_parameter_skip_initialization(u32 parameter_enabled,
    u8 source_flag,u8 processing_present);
#endif
