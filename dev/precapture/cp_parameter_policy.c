#include "cp_parameter_policy.h"
/* alpha1 II 920754..920774 and 92124a..92125c. The C2 counterparts
 * 8b5530..8b5540 and 8b5fb0..8b5fbe lack the parameter enable input.
 * Return the native helper's guard; its original initialization remains
 * responsible for all control fields and downstream processing calls.
 * Call-site publication is qualified separately; no device hook here. */
u32 precapture_parameter_skip_initialization(u32 parameter_enabled,
    u8 source_flag,u8 processing_present){
    return processing_present!=0u&&!(parameter_enabled||source_flag);
}
